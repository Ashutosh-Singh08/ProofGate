import { resolveApiUrl } from '../../lib/api';

export const dynamic = 'force-dynamic';

/**
 * GitHub OAuth entry point.
 *
 * The redirect itself happens on the API server (it owns the client id, the
 * state cookie and the callback), so this page only links to it and states
 * what the server stores.
 */
export default function LoginPage() {
  const apiUrl = resolveApiUrl();
  const loginUrl = `${apiUrl}/api/auth/github/login`;

  return (
    <div className="pg-login">
      <h1>Sign in with GitHub</h1>
      <p>
        ProofGate stores your GitHub identity (<code className="pg-mono">id</code>,{' '}
        <code className="pg-mono">username</code>, <code className="pg-mono">avatarUrl</code>, the
        shape of <code className="pg-mono">GET /api/auth/me</code>) and issues an HttpOnly,
        SameSite=Lax <code className="pg-mono">pg_session</code> cookie. Repository access is scoped
        by the role the server records for you: <strong>viewer</strong> (read),{' '}
        <strong>reviewer</strong> (read, decisions, verification, manual scans) or{' '}
        <strong>admin</strong> (reviewer plus repository configuration).
      </p>
      <p>
        The requested OAuth scopes are configured on the API server itself; this page does not ask
        GitHub for anything directly — it links to the server, which owns the client id, the{' '}
        <code className="pg-mono">pg_oauth_state</code> cookie and the callback.
      </p>
      <p>
        <a className="pg-button" href={loginUrl} rel="noreferrer">
          Continue with GitHub
        </a>
      </p>
      <p className="pg-muted pg-mono">{loginUrl}</p>
      <p className="pg-muted">
        The API base URL comes from <code className="pg-mono">PROOFGATE_API_URL</code>. After a
        successful callback the server redirects to <code className="pg-mono">/dashboard</code>.
      </p>
    </div>
  );
}
