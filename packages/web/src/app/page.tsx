import AttackPathGraph from '../components/AttackPathGraph';
import DemoBanner from '../components/DemoBanner';
import { benchmarkCards, demoFindingSample } from '../lib/demo';
import { severityLabel, gateActionLabel, findingStatusLabel } from '../lib/format';

export default function HomePage() {
  const finding = demoFindingSample();
  const benchmarks = benchmarkCards();

  return (
    <div className="pg-home">
      <section className="pg-hero">
        <h1>Prove the bug. Prove the fix.</h1>
        <p className="pg-hero__lead">
          ProofGate is a deterministic, context-aware security gate for JavaScript and TypeScript
          backends. It follows request data from route to sink, proves the vulnerability with a
          failing exploit test, and only accepts a patch that turns that test green.
        </p>
        <div className="pg-install">
          <h2>Install</h2>
          <pre className="pg-pre">
            <code>npx proofgate</code>
          </pre>
          <p className="pg-muted">or add it to a repository:</p>
          <pre className="pg-pre">
            <code>pnpm add -D @proofgate/cli</code>
          </pre>
          <p className="pg-muted">
            In this repository the CLI package is <code className="pg-mono">proofgate</code>{' '}
            (private, with the <code className="pg-mono">proofgate</code> bin);{' '}
            <code className="pg-mono">@proofgate/cli</code> is the name it is published under.
          </p>
        </div>
      </section>

      <section className="pg-explorer" aria-labelledby="explorer-heading">
        <h2 id="explorer-heading">Attack-path explorer</h2>
        <DemoBanner detail="This pre-loaded finding comes from a real engine run on a throw-away copy of the express-vuln fixture." />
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
        <h3>{finding.title}</h3>
        <p className="pg-muted pg-mono">
          {finding.filePath}:{finding.startLine} · {finding.cvssVector}
        </p>

        <AttackPathGraph
          steps={finding.attackPath}
          ariaLabel={`Attack path for the sample finding ${finding.title}`}
          title="Route → source → call chain → sink — click a node or a step"
        />

        <details className="pg-details">
          <summary>Evidence and remediation</summary>
          <ul className="pg-list">
            {finding.evidence.map((line, index) => (
              <li key={index}>{line}</li>
            ))}
          </ul>
          <p>{finding.remediation}</p>
        </details>
      </section>

      <section className="pg-benchmarks" aria-labelledby="benchmarks-heading">
        <h2 id="benchmarks-heading">Measured</h2>
        <p className="pg-muted">
          Every number below is copied from <code className="pg-mono">{benchmarks.source}</code>;
          anything that has not been measured says so.
        </p>
        <ul className="pg-cards">
          {benchmarks.cards.map((card) => (
            <li key={card.id} className={`pg-card${card.measured ? '' : ' pg-card--unmeasured'}`}>
              <h3>{card.title}</h3>
              <p className="pg-card__value">{card.value}</p>
              <p className="pg-card__detail">{card.detail}</p>
              <p className="pg-card__source">{card.source}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
