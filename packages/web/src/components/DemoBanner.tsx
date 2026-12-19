import { DEMO_BANNER_TEXT } from '../lib/demo';

/** Visible on every page that renders committed sample data. */
export default function DemoBanner({ detail }: { detail?: string }) {
  return (
    <p className="pg-banner pg-banner--demo" role="status">
      <strong>{DEMO_BANNER_TEXT}</strong>
      {detail ? <span className="pg-banner__detail"> {detail}</span> : null}
    </p>
  );
}
