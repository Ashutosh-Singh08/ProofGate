import type { LoadError } from '../lib/server-data';

interface StateNoticeProps {
  title: string;
  children: React.ReactNode;
  tone?: 'error' | 'info' | 'warn';
}

/** Explicit state block — used instead of ever falling back to fake data. */
export function StateNotice({ title, children, tone = 'info' }: StateNoticeProps) {
  return (
    <section className={`pg-notice pg-notice--${tone}`} role="status">
      <h2 className="pg-notice__title">{title}</h2>
      <div className="pg-notice__body">{children}</div>
    </section>
  );
}

/** Renders the documented `{ error: { code, message } }` failure. */
export function ApiErrorNotice({
  error,
  apiUrl,
  what,
}: {
  error: LoadError;
  apiUrl: string;
  what: string;
}) {
  if (error.unreachable) {
    return (
      <StateNotice title={`API unreachable — ${what} could not be loaded`} tone="error">
        <p>
          No ProofGate API answered at <code className="pg-mono">{apiUrl}</code>. Nothing is shown
          instead: the dashboard never falls back to sample data unless{' '}
          <code className="pg-mono">PROOFGATE_DEMO=1</code> is set.
        </p>
        <p className="pg-mono pg-muted">{error.message}</p>
      </StateNotice>
    );
  }

  if (error.unauthorized) {
    return (
      <StateNotice title="Not signed in" tone="warn">
        <p>
          The API answered <code className="pg-mono">401 unauthorized</code> for {what}. Sign in with
          GitHub to continue.
        </p>
        <p>
          <a className="pg-button" href="/login">
            Go to sign in
          </a>
        </p>
      </StateNotice>
    );
  }

  return (
    <StateNotice title={`${what} could not be loaded`} tone="error">
      <p className="pg-mono">
        {error.code} ({error.status}): {error.message}
      </p>
    </StateNotice>
  );
}
