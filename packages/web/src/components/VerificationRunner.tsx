'use client';

/**
 * Live verification runner.
 *
 * `POST /api/findings/:id/verify` enqueues the FAIL → PATCH → PASS job, then
 * `GET /api/verifications/:jobId/events` streams `SSEProgressEvent`s. When the
 * stream ends (or reports `done`/`error`) the job is fetched once to show the
 * step logs and the patch diff exactly as the API returned them.
 *
 * Nothing is simulated: if the API answers 403, has no sandbox, or closes the
 * stream without events, that is what the UI shows.
 */

import { useCallback, useRef, useState } from 'react';
import type { VerificationStatus } from '@proofgate/types';
import { ApiError, toApiError, type VerificationJob } from '../lib/api';
import { createBrowserApi, modeGuardedFetch, type DataMode } from '../lib/browser-api';
import { readSseStream } from '../lib/sse-client';
import {
  initialVerificationStreamState,
  isTerminalPhase,
  parseSSEProgressEvent,
  reduceRawSSEData,
  type VerificationStreamState,
} from '../lib/sse';
import {
  formatDateTime,
  formatDuration,
  phaseLabel,
  verificationJobStatusLabel,
  verificationStatusLabel,
  verificationStepLabel,
} from '../lib/format';

export interface VerificationRunnerProps {
  mode: DataMode;
  findingId: string;
  /** Status the scan already reported for this finding, when any. */
  initialStatus?: VerificationStatus | null;
  /** Committed sample job for this finding (demo mode only). */
  demoJob?: VerificationJob | null;
}

type RunState =
  | { kind: 'idle' }
  | { kind: 'starting' }
  | { kind: 'streaming'; jobId: string }
  | {
      kind: 'finished';
      jobId: string;
      job: VerificationJob | null;
      jobError: string | null;
      streamError: string | null;
    }
  | { kind: 'error'; code: string; status: number; message: string };

function describeError(err: unknown): { code: string; status: number; message: string } {
  if (err instanceof ApiError) {
    return { code: err.code, status: err.status, message: err.message };
  }
  if (err instanceof DOMException && err.name === 'AbortError') {
    return { code: 'internal', status: 0, message: 'the stream was closed by the client' };
  }
  return { code: 'internal', status: 0, message: err instanceof Error ? err.message : String(err) };
}

function DiffBlock({ diff }: { diff: string }) {
  const lines = diff.split('\n');
  return (
    <pre className="pg-diff" aria-label="Patch diff">
      <code>
        {lines.map((line, index) => {
          const className = line.startsWith('+++') || line.startsWith('---')
            ? 'pg-diff__meta'
            : line.startsWith('diff ') || line.startsWith('index ') || line.startsWith('@@')
              ? 'pg-diff__meta'
              : line.startsWith('+')
                ? 'pg-diff__add'
                : line.startsWith('-')
                  ? 'pg-diff__del'
                  : undefined;
          return (
            <span key={index} className={className}>
              {line}
              {'\n'}
            </span>
          );
        })}
      </code>
    </pre>
  );
}

function JobView({ job }: { job: VerificationJob }) {
  return (
    <div className="pg-job">
      <p className="pg-job__status">
        <span className={`pg-badge pg-badge--job-${job.status.toLowerCase()}`}>
          {verificationJobStatusLabel(job.status)}
        </span>
        <span className="pg-muted">
          {' '}
          attempts: {job.attempts} · job <code className="pg-mono">{job.jobId}</code>
        </span>
      </p>
      <p>{job.summary}</p>

      {job.logs.length > 0 ? (
        <>
          <h4>Step log</h4>
          <ol className="pg-steplog">
            {job.logs.map((entry, index) => (
              <li key={`${entry.step}-${index}`} className={entry.ok ? 'is-ok' : 'is-failed'}>
                <p className="pg-steplog__head">
                  <span aria-hidden="true">{entry.ok ? '✔' : '✖'}</span>{' '}
                  <strong>{verificationStepLabel(entry.step)}</strong>{' '}
                  <span className="pg-muted">
                    ({entry.ok ? 'ok' : 'not ok'} · {formatDuration(entry.durationMs)})
                  </span>
                </p>
                {entry.output ? <pre className="pg-pre">{entry.output}</pre> : null}
              </li>
            ))}
          </ol>
        </>
      ) : (
        <p className="pg-muted">The API returned no step logs for this job.</p>
      )}

      {job.exploitTest ? (
        <>
          <h4>Exploit test</h4>
          <pre className="pg-pre">
            <code>{job.exploitTest}</code>
          </pre>
        </>
      ) : null}

      {job.patchDiff ? (
        <>
          <h4>Patch diff</h4>
          <DiffBlock diff={job.patchDiff} />
        </>
      ) : (
        <p className="pg-muted">The API returned no patch diff for this job.</p>
      )}
    </div>
  );
}

export default function VerificationRunner({
  mode,
  findingId,
  initialStatus,
  demoJob,
}: VerificationRunnerProps) {
  const [state, setState] = useState<RunState>({ kind: 'idle' });
  const [stream, setStream] = useState<VerificationStreamState>(initialVerificationStreamState);
  const controllerRef = useRef<AbortController | null>(null);

  const run = useCallback(async () => {
    setStream(initialVerificationStreamState());
    setState({ kind: 'starting' });
    const api = createBrowserApi(mode);

    let jobId: string;
    try {
      const started = await api.startVerification(findingId);
      jobId = started.jobId;
    } catch (err) {
      const described = describeError(err);
      setState({ kind: 'error', ...described });
      return;
    }

    setState({ kind: 'streaming', jobId });

    const controller = new AbortController();
    controllerRef.current = controller;
    let streamError: string | null = null;
    let terminal = false;

    try {
      const response = await modeGuardedFetch(mode)(api.verificationEventsUrl(jobId), {
        method: 'GET',
        headers: { accept: 'text/event-stream' },
        signal: controller.signal,
      });
      if (!response.ok) throw await toApiError(response, api.verificationEventsUrl(jobId));

      await readSseStream(
        response,
        (frame) => {
          const event = parseSSEProgressEvent(frame.data);
          setStream((previous) => reduceRawSSEData(previous, frame.data));
          if (event && isTerminalPhase(event.phase) && !terminal) {
            terminal = true;
            controller.abort();
          }
        },
        controller.signal,
      );
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        streamError = describeError(err).message;
      }
    }

    let job: VerificationJob | null = null;
    let jobError: string | null = null;
    try {
      job = await api.getVerification(jobId);
    } catch (err) {
      const described = describeError(err);
      jobError = `${described.code} (${described.status}): ${described.message}`;
    }

    setState({ kind: 'finished', jobId, job, jobError, streamError });
  }, [findingId, mode]);

  const cancel = useCallback(() => {
    controllerRef.current?.abort();
  }, []);

  return (
    <section className="pg-verify" aria-label="Fix verification">
      <h3>Propose &amp; Verify Fix</h3>

      {mode === 'demo' ? (
        <p className="pg-muted">
          Sample data: no sandbox is started from the browser and nothing is executed. The job below
          is the committed sample record for this finding.
        </p>
      ) : (
        <p className="pg-muted">
          Enqueues the exploit-verified loop (exploit must fail before the patch and pass after it)
          and streams its progress from <code className="pg-mono">/api/verifications/:id/events</code>.
        </p>
      )}

      {initialStatus ? (
        <p>
          Reported verification status:{' '}
          <span className={`pg-badge pg-badge--job-${initialStatus.toLowerCase()}`}>
            {verificationStatusLabel(initialStatus)}
          </span>
        </p>
      ) : (
        <p className="pg-muted">The scan reported no verification status for this finding.</p>
      )}

      <div className="pg-verify__actions">
        <button
          type="button"
          className="pg-button"
          onClick={run}
          disabled={mode === 'demo' || state.kind === 'starting' || state.kind === 'streaming'}
        >
          {state.kind === 'starting' || state.kind === 'streaming' ? 'Running…' : 'Propose & Verify Fix'}
        </button>
        {mode === 'demo' ? (
          <span className="pg-muted">disabled in demo mode</span>
        ) : null}
        {state.kind === 'streaming' ? (
          <button type="button" className="pg-button pg-button--ghost" onClick={cancel}>
            Stop watching
          </button>
        ) : null}
      </div>

      {state.kind === 'error' ? (
        <p className="pg-error" role="alert">
          The API refused the verification: <code className="pg-mono">{state.code}</code> (
          {state.status}) — {state.message}
        </p>
      ) : null}

      {state.kind === 'starting' || state.kind === 'streaming' || state.kind === 'finished' ? (
        <div className="pg-stream">
          <p className="pg-muted">
            job <code className="pg-mono">{state.kind === 'starting' ? '…' : state.jobId}</code>
          </p>
          <div
            className="pg-progress"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(stream.progress)}
            aria-valuetext={`${phaseLabel(stream.phase ?? 'queued')} — ${Math.round(stream.progress)}%`}
          >
            <span className="pg-progress__bar" style={{ width: `${Math.min(100, stream.progress)}%` }} />
          </div>
          <p>
            <strong>{stream.phase ? phaseLabel(stream.phase) : 'waiting for the first event'}</strong>
            {stream.message ? <span> — {stream.message}</span> : null}
          </p>

          {stream.events.length > 0 ? (
            <ol className="pg-events">
              {stream.events.map((event, index) => (
                <li key={`${event.ts}-${index}`}>
                  <span className="pg-mono">{formatDateTime(event.ts)}</span>{' '}
                  <strong>{phaseLabel(event.phase)}</strong> ({Math.round(event.progress)}%) —{' '}
                  {event.message}
                </li>
              ))}
            </ol>
          ) : null}

          {stream.unparsed.length > 0 ? (
            <details>
              <summary>{stream.unparsed.length} payload(s) that are not SSEProgressEvent</summary>
              <pre className="pg-pre">{stream.unparsed.join('\n---\n')}</pre>
            </details>
          ) : null}

          {state.kind === 'finished' ? (
            <>
              {state.streamError ? (
                <p className="pg-error" role="alert">
                  Stream error: {state.streamError}
                </p>
              ) : null}
              {stream.events.length === 0 ? (
                <p className="pg-muted">
                  The server closed the stream without sending any progress events.
                </p>
              ) : null}
              {state.jobError ? (
                <p className="pg-error" role="alert">
                  Could not read the finished job: {state.jobError}
                </p>
              ) : null}
              {state.job ? <JobView job={state.job} /> : null}
              {!state.job && !state.jobError ? (
                <p className="pg-muted">No job record was returned.</p>
              ) : null}
            </>
          ) : null}

          {state.kind === 'streaming' && isTerminalPhase(stream.phase ?? 'queued') ? (
            <p className="pg-muted">Fetching the finished job…</p>
          ) : null}
        </div>
      ) : null}

      {mode === 'demo' && demoJob ? (
        <div className="pg-demo-job">
          <h4>Sample job</h4>
          <JobView job={demoJob} />
        </div>
      ) : null}
      {mode === 'demo' && !demoJob ? (
        <p className="pg-muted">The demo fixtures contain no verification job for this finding.</p>
      ) : null}
    </section>
  );
}
