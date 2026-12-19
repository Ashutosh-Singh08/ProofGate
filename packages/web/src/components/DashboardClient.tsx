'use client';

/**
 * Tab 1 — PR scan list, selected scan detail, findings table, attack-path
 * graph, context budget trace and the live verification runner.
 *
 * The first page is rendered on the server; pagination, scan selection and
 * verification run through the same-origin proxy.
 */

import { useCallback, useMemo, useRef, useState } from 'react';
import type { FindingDTO, ScanDetailResponse, ScanSummary, VerificationJob } from '../lib/api';
import { ApiError } from '../lib/api';
import { createBrowserApi, PROXY_BASE_URL, type DataMode } from '../lib/browser-api';
import {
  findingStatusLabel,
  formatDateTime,
  formatDuration,
  formatRelativeTime,
  gateActionLabel,
  gateStatusLabel,
  severityLabel,
  shortSha,
  sortForDisplay,
  verificationStatusLabel,
} from '../lib/format';
import AttackPathGraph from './AttackPathGraph';
import VerificationRunner from './VerificationRunner';

export interface DashboardClientProps {
  mode: DataMode;
  repoId: string | null;
  initialScans: ScanSummary[];
  initialNextCursor: string | null;
  initialDetail: ScanDetailResponse | null;
  /** Committed sample jobs, demo mode only. */
  demoJobs?: VerificationJob[];
}

interface ErrorState {
  code: string;
  status: number;
  message: string;
}

function toErrorState(err: unknown): ErrorState {
  if (err instanceof ApiError) {
    return { code: err.code, status: err.status, message: err.message };
  }
  return { code: 'internal', status: 0, message: err instanceof Error ? err.message : String(err) };
}

function ScanListItem({
  scan,
  selected,
  onSelect,
}: {
  scan: ScanSummary;
  selected: boolean;
  onSelect: (id: string) => void;
}) {
  return (
    <li>
      <button
        type="button"
        className={`pg-scanitem${selected ? ' is-selected' : ''}`}
        aria-pressed={selected}
        onClick={() => onSelect(scan.id)}
      >
        <span className={`pg-badge pg-badge--gate-${scan.gateStatus.toLowerCase()}`}>
          {gateStatusLabel(scan.gateStatus)}
        </span>
        <span className="pg-scanitem__main">
          {scan.prNumber !== null ? `PR #${scan.prNumber}` : 'No PR'} ·{' '}
          <code className="pg-mono">{shortSha(scan.commitSha)}</code>
        </span>
        <span className="pg-scanitem__meta">
          {scan.countBlock} block · {scan.countWarn} warn · {formatDuration(scan.durationMs)} ·{' '}
          {formatRelativeTime(scan.createdAt)}
        </span>
      </button>
    </li>
  );
}

function ContextTraceTable({ finding }: { finding: FindingDTO }) {
  const rows = [...finding.contextTrace].sort(
    (a, b) => a.distance - b.distance || (a.filePath < b.filePath ? -1 : 1),
  );
  if (rows.length === 0) {
    return <p className="pg-muted">The API returned no context trace for this finding.</p>;
  }
  return (
    <table className="pg-table">
      <caption>Context budget trace — which files were analysed and why</caption>
      <thead>
        <tr>
          <th scope="col">File</th>
          <th scope="col">Why</th>
          <th scope="col">Distance</th>
          <th scope="col">Direction</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((item) => (
          <tr key={item.filePath}>
            <th scope="row" className="pg-mono">
              {item.filePath}
            </th>
            <td>{item.reason}</td>
            <td>{item.distance}</td>
            <td>{item.direction}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function FindingDetail({
  finding,
  mode,
  demoJob,
}: {
  finding: FindingDTO;
  mode: DataMode;
  demoJob: VerificationJob | null;
}) {
  return (
    <section className="pg-finding" aria-label={`Finding ${finding.title}`}>
      <header className="pg-finding__head">
        <h3>{finding.title}</h3>
        <p className="pg-finding__badges">
          <span className={`pg-badge pg-badge--sev-${finding.severity.toLowerCase()}`}>
            {severityLabel(finding.severity)}
          </span>
          <span className={`pg-badge pg-badge--gate-${finding.gateAction.toLowerCase()}`}>
            {gateActionLabel(finding.gateAction)}
          </span>
          <span className="pg-badge">{finding.cwe}</span>
          <span className="pg-badge">{findingStatusLabel(finding.status)}</span>
          <span className="pg-badge">CVSS {finding.cvssScore.toFixed(1)}</span>
        </p>
        <p className="pg-muted pg-mono">
          {finding.filePath}:{finding.startLine}
          {finding.endLine !== finding.startLine ? `-${finding.endLine}` : ''} · symbol{' '}
          {finding.symbolName || '—'} · rule {finding.ruleId} · id {finding.id}
        </p>
        <p className="pg-muted pg-mono">
          {finding.cvssVector} · astHash {shortSha(finding.astHash, 12)}
          {finding.sinkType ? ` · sink ${finding.sinkType}` : ''}
          {finding.routeId ? ` · route ${finding.routeId}` : ''}
          {finding.decisionId ? ` · decision ${finding.decisionId}` : ''}
        </p>
      </header>

      <AttackPathGraph
        steps={finding.attackPath}
        ariaLabel={`Attack path for ${finding.title}`}
        title="Attack path — click a node or a step"
      />

      <h4>Evidence</h4>
      {finding.evidence.length > 0 ? (
        <ul className="pg-list">
          {finding.evidence.map((line, index) => (
            <li key={index}>{line}</li>
          ))}
        </ul>
      ) : (
        <p className="pg-muted">No evidence lines were returned.</p>
      )}

      <h4>Remediation</h4>
      <p>{finding.remediation || 'The API returned no remediation hint.'}</p>

      <h4>Context budget</h4>
      <ContextTraceTable finding={finding} />

      <VerificationRunner
        key={finding.id}
        mode={mode}
        findingId={finding.id}
        initialStatus={finding.verificationStatus ?? null}
        demoJob={demoJob}
      />
    </section>
  );
}

export default function DashboardClient({
  mode,
  repoId,
  initialScans,
  initialNextCursor,
  initialDetail,
  demoJobs = [],
}: DashboardClientProps) {
  const [scans, setScans] = useState<ScanSummary[]>(initialScans);
  const [nextCursor, setNextCursor] = useState<string | null>(initialNextCursor);
  const [loadingMore, setLoadingMore] = useState(false);
  const [listError, setListError] = useState<ErrorState | null>(null);

  const [selectedScanId, setSelectedScanId] = useState<string | null>(
    initialDetail?.scan.id ?? initialScans[0]?.id ?? null,
  );
  const [detail, setDetail] = useState<ScanDetailResponse | null>(initialDetail);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<ErrorState | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    initialDetail?.findings[0]?.id ?? null,
  );

  const loadedScanIds = useRef<Set<string>>(
    new Set(initialDetail ? [initialDetail.scan.id] : []),
  );

  const selectScan = useCallback(
    async (scanId: string) => {
      setSelectedScanId(scanId);
      setSelectedFindingId(null);
      if (loadedScanIds.current.has(scanId)) return;
      setDetailLoading(true);
      setDetailError(null);
      try {
        const api = createBrowserApi(mode);
        const next = await api.getScan(scanId);
        loadedScanIds.current.add(scanId);
        setDetail(next);
        setSelectedFindingId(next.findings[0]?.id ?? null);
      } catch (err) {
        setDetail(null);
        setDetailError(toErrorState(err));
      } finally {
        setDetailLoading(false);
      }
    },
    [mode],
  );

  const loadMore = useCallback(async () => {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setListError(null);
    try {
      const api = createBrowserApi(mode);
      const page = await api.listScans({
        repoId: repoId ?? undefined,
        limit: 20,
        cursor: nextCursor,
      });
      setScans((previous) => [...previous, ...page.items]);
      setNextCursor(page.nextCursor);
    } catch (err) {
      setListError(toErrorState(err));
    } finally {
      setLoadingMore(false);
    }
  }, [mode, nextCursor, repoId, loadingMore]);

  const findings = useMemo(
    () => (detail ? sortForDisplay(detail.findings) : ([] as FindingDTO[])),
    [detail],
  );
  const selectedFinding = useMemo(
    () => findings.find((finding) => finding.id === selectedFindingId) ?? findings[0] ?? null,
    [findings, selectedFindingId],
  );
  const demoJob = useMemo(
    () =>
      selectedFinding
        ? (demoJobs.find((job) => job.findingId === selectedFinding.id) ?? null)
        : null,
    [demoJobs, selectedFinding],
  );

  return (
    <div className="pg-dashboard">
      <section className="pg-scans" aria-label="PR scans">
        <h2>Scans</h2>
        {scans.length === 0 ? (
          <p className="pg-muted">The API returned no scans for this repository.</p>
        ) : (
          <ul className="pg-scanlist">
            {scans.map((scan) => (
              <ScanListItem
                key={scan.id}
                scan={scan}
                selected={scan.id === selectedScanId}
                onSelect={selectScan}
              />
            ))}
          </ul>
        )}

        {nextCursor ? (
          <button type="button" className="pg-button pg-button--ghost" onClick={loadMore} disabled={loadingMore}>
            {loadingMore ? 'Loading…' : 'Load older scans'}
          </button>
        ) : (
          <p className="pg-muted">No more scans (keyset cursor is null).</p>
        )}

        {listError ? (
          <p className="pg-error" role="alert">
            Could not load more scans: <code className="pg-mono">{listError.code}</code> (
            {listError.status}) — {listError.message}
          </p>
        ) : null}
      </section>

      <section className="pg-scandetail" aria-label="Selected scan">
        {detailLoading ? <p className="pg-muted">Loading scan…</p> : null}
        {detailError ? (
          <p className="pg-error" role="alert">
            Could not load the scan: <code className="pg-mono">{detailError.code}</code> (
            {detailError.status}) — {detailError.message}
          </p>
        ) : null}

        {!detail && !detailLoading && !detailError ? (
          <p className="pg-muted">Select a scan to see its findings.</p>
        ) : null}

        {detail ? (
          <>
            <header className="pg-scandetail__head">
              <h2>
                {detail.scan.prNumber !== null ? `PR #${detail.scan.prNumber}` : 'Scan'} ·{' '}
                <code className="pg-mono">{shortSha(detail.scan.commitSha)}</code>
              </h2>
              <p className="pg-finding__badges">
                <span className={`pg-badge pg-badge--gate-${detail.scan.gateStatus.toLowerCase()}`}>
                  {gateStatusLabel(detail.scan.gateStatus)}
                </span>
                <span className="pg-badge">{detail.scan.triggerType}</span>
                <span className="pg-badge">{detail.findings.length} findings</span>
                <span className="pg-badge">{detail.scan.filesRead} files read</span>
                <span className="pg-badge">{formatDuration(detail.scan.durationMs)}</span>
              </p>
              <p className="pg-muted">
                {formatDateTime(detail.scan.createdAt)} · scan{' '}
                <code className="pg-mono">{detail.scan.id}</code> ·{' '}
                <a
                  href={`${PROXY_BASE_URL}/api/scans/${encodeURIComponent(detail.scan.id)}/sarif`}
                  rel="noreferrer"
                >
                  Download SARIF
                </a>
              </p>
            </header>

            {detail.warnings.length > 0 ? (
              <div className="pg-warnings">
                <h3>Scanner warnings</h3>
                <ul className="pg-list">
                  {detail.warnings.map((warning, index) => (
                    <li key={index}>{warning}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            <h3>Findings</h3>
            {findings.length === 0 ? (
              <p className="pg-muted">This scan reported no findings.</p>
            ) : (
              <table className="pg-table">
                <caption>
                  Findings for scan <code className="pg-mono">{detail.scan.id}</code>
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Severity</th>
                    <th scope="col">Finding</th>
                    <th scope="col">CWE</th>
                    <th scope="col">Gate</th>
                    <th scope="col">Status</th>
                    <th scope="col">Verification</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((finding) => {
                    const selected = selectedFinding?.id === finding.id;
                    return (
                      <tr key={finding.id} className={selected ? 'is-selected' : undefined}>
                        <td>
                          <span className={`pg-badge pg-badge--sev-${finding.severity.toLowerCase()}`}>
                            {severityLabel(finding.severity)}
                          </span>
                        </td>
                        <th scope="row">
                          <button
                            type="button"
                            className="pg-linkbutton"
                            aria-pressed={selected}
                            onClick={() => setSelectedFindingId(finding.id)}
                          >
                            {finding.title}
                          </button>
                          <span className="pg-muted pg-mono pg-block">
                            {finding.filePath}:{finding.startLine}
                          </span>
                        </th>
                        <td>{finding.cwe}</td>
                        <td>{gateActionLabel(finding.gateAction)}</td>
                        <td>{findingStatusLabel(finding.status)}</td>
                        <td>
                          {finding.verificationStatus
                            ? verificationStatusLabel(finding.verificationStatus)
                            : '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}

            {selectedFinding ? (
              <FindingDetail finding={selectedFinding} mode={mode} demoJob={demoJob} />
            ) : null}
          </>
        ) : null}
      </section>
    </div>
  );
}
