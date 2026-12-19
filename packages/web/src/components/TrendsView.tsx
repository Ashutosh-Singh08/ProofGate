import type { ScanSummary, TrendsResponse } from '../lib/api';
import { PROXY_BASE_URL } from '../lib/proxy';
import {
  formatCount,
  formatDuration,
  formatPercent,
  gateStatusLabel,
  shortSha,
} from '../lib/format';
import { fillMissingDays, maxDailyTotal, totalScans } from '../lib/trends';

export interface TrendsViewProps {
  trends: TrendsResponse;
  scans: ScanSummary[];
  days: number;
}

/**
 * Tab 3 — trends. Everything on this page is what `GET /api/trends` returned;
 * the bar heights are relative to the busiest day in the window.
 */
export default function TrendsView({ trends, scans, days }: TrendsViewProps) {
  const series = fillMissingDays(trends.scansPerDay, {
    days,
    endDay: trends.scansPerDay[trends.scansPerDay.length - 1]?.day,
  });
  const peak = Math.max(1, maxDailyTotal(series));
  const totals = totalScans(series);
  const cwePeak = Math.max(1, ...trends.cweDistribution.map((entry) => entry.count));

  return (
    <div className="pg-trends">
      <section aria-label="Scans per day">
        <h2>Scans per day</h2>
        <p className="pg-muted">
          {formatCount(totals.total)} scans in the window — {formatCount(totals.block)} block,{' '}
          {formatCount(totals.warn)} warn, {formatCount(totals.pass)} pass. Days with no scan are
          shown empty.
        </p>
        {series.length === 0 ? (
          <p className="pg-muted">The API returned no scans for this window.</p>
        ) : (
          <div className="pg-chart" role="img" aria-label={`Stacked bars of scans per day over ${days} days`}>
            {series.map((point) => {
              const total = point.block + point.warn + point.pass;
              return (
                <div className="pg-chart__day" key={point.day}>
                  <div className="pg-chart__stack" title={`${point.day}: ${total} scan(s)`}>
                    {point.pass > 0 ? (
                      <span
                        className="pg-chart__bar pg-chart__bar--pass"
                        style={{ height: `${(point.pass / peak) * 100}%` }}
                      />
                    ) : null}
                    {point.warn > 0 ? (
                      <span
                        className="pg-chart__bar pg-chart__bar--warn"
                        style={{ height: `${(point.warn / peak) * 100}%` }}
                      />
                    ) : null}
                    {point.block > 0 ? (
                      <span
                        className="pg-chart__bar pg-chart__bar--block"
                        style={{ height: `${(point.block / peak) * 100}%` }}
                      />
                    ) : null}
                  </div>
                  <span className="pg-chart__label">{point.day.slice(5)}</span>
                  <span className="pg-muted">{total}</span>
                </div>
              );
            })}
          </div>
        )}
        <p className="pg-muted">
          legend: <span className="pg-legend pg-chart__bar--block" /> block{' '}
          <span className="pg-legend pg-chart__bar--warn" /> warn{' '}
          <span className="pg-legend pg-chart__bar--pass" /> pass
        </p>
      </section>

      <section aria-label="Scan latency">
        <h2>Latency</h2>
        <dl className="pg-metrics">
          <div>
            <dt>p50</dt>
            <dd>{formatDuration(trends.latency.p50)}</dd>
          </div>
          <div>
            <dt>p95</dt>
            <dd>{formatDuration(trends.latency.p95)}</dd>
          </div>
          <div>
            <dt>scans measured</dt>
            <dd>{formatCount(trends.latency.count)}</dd>
          </div>
        </dl>
      </section>

      <section aria-label="CWE distribution">
        <h2>CWE distribution</h2>
        {trends.cweDistribution.length === 0 ? (
          <p className="pg-muted">No findings were returned for this window.</p>
        ) : (
          <table className="pg-table">
            <caption>Findings by CWE</caption>
            <thead>
              <tr>
                <th scope="col">CWE</th>
                <th scope="col">Findings</th>
                <th scope="col">Share</th>
              </tr>
            </thead>
            <tbody>
              {trends.cweDistribution.map((entry) => (
                <tr key={entry.cwe}>
                  <th scope="row">{entry.cwe}</th>
                  <td>{formatCount(entry.count)}</td>
                  <td>
                    <span className="pg-meter" aria-hidden="true">
                      <span
                        className="pg-meter__bar"
                        style={{ width: `${(entry.count / cwePeak) * 100}%` }}
                      />
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section aria-label="Verification">
        <h2>Exploit-verified fixes</h2>
        <dl className="pg-metrics">
          <div>
            <dt>pass rate (fully VERIFIED)</dt>
            <dd>{formatPercent(trends.verification.passRate)}</dd>
          </div>
          <div>
            <dt>VERIFIED</dt>
            <dd>{formatCount(trends.verification.verified)}</dd>
          </div>
          <div>
            <dt>typecheck + rescan only</dt>
            <dd>{formatCount(trends.verification.typeAndRescan)}</dd>
          </div>
          <div>
            <dt>rejected</dt>
            <dd>{formatCount(trends.verification.rejected)}</dd>
          </div>
          <div>
            <dt>failed to reproduce</dt>
            <dd>{formatCount(trends.verification.failedToReproduce)}</dd>
          </div>
        </dl>
        <p className="pg-muted">
          Only a fully VERIFIED run (exploit failed before the patch, tests and rescan clean after
          it) counts towards the pass rate; the weaker label is reported separately.
        </p>
      </section>

      <section aria-label="SARIF export">
        <h2>SARIF export</h2>
        {scans.length === 0 ? (
          <p className="pg-muted">No scans are available to export.</p>
        ) : (
          <ul className="pg-list">
            {scans.map((scan) => (
              <li key={scan.id}>
                <a
                  href={`${PROXY_BASE_URL}/api/scans/${encodeURIComponent(scan.id)}/sarif`}
                  rel="noreferrer"
                >
                  {scan.prNumber !== null ? `PR #${scan.prNumber}` : 'Scan'} ·{' '}
                  <code className="pg-mono">{shortSha(scan.commitSha)}</code> ·{' '}
                  {gateStatusLabel(scan.gateStatus)}
                </a>{' '}
                <span className="pg-muted">
                  (<code className="pg-mono">/api/scans/{scan.id}/sarif</code>)
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
