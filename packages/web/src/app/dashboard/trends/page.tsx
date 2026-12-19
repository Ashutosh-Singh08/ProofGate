import DemoBanner from '../../../components/DemoBanner';
import { ApiErrorNotice } from '../../../components/StateNotice';
import TrendsView from '../../../components/TrendsView';
import { DEMO_REPO_ID, demoScans, demoTrends } from '../../../lib/demo';
import { loadData } from '../../../lib/server-data';
import type { ScanSummary, TrendsResponse } from '../../../lib/api';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

interface TrendsData {
  repoId: string | null;
  days: number;
  trends: TrendsResponse;
  scans: ScanSummary[];
}

function firstValue(value: string | string[] | undefined): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function parseDays(raw: string | undefined): number {
  const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
  if (!Number.isFinite(parsed) || parsed < 1) return 30;
  return Math.min(parsed, 365);
}

export default async function TrendsPage({ searchParams }: PageProps) {
  const params = await searchParams;
  const repoParam = firstValue(params.repoId);
  const days = parseDays(firstValue(params.days));

  const state = await loadData<TrendsData>({
    live: async (api) => {
      let repoId = repoParam ?? null;
      if (!repoId) {
        const repos = await api.listRepos({ limit: 1 });
        repoId = repos.items[0]?.id ?? null;
      }
      if (!repoId) {
        return {
          repoId: null,
          days,
          trends: {
            scansPerDay: [],
            latency: { p50: 0, p95: 0, count: 0 },
            cweDistribution: [],
            verification: {
              verified: 0,
              typeAndRescan: 0,
              rejected: 0,
              failedToReproduce: 0,
              passRate: 0,
            },
          },
          scans: [],
        };
      }
      const [trends, scans] = await Promise.all([
        api.getTrends({ repoId, days }),
        api.listScans({ repoId, limit: 20 }),
      ]);
      return { repoId, days, trends, scans: scans.items };
    },
    demo: () => {
      const repoId = repoParam ?? DEMO_REPO_ID;
      return {
        repoId,
        days,
        trends: demoTrends({ repoId, days }),
        scans: demoScans({ repoId, limit: 20 }).items,
      };
    },
  });

  if (state.error) {
    return <ApiErrorNotice error={state.error} apiUrl={state.apiUrl} what="trends" />;
  }

  const data = state.data;
  if (!data) return <p className="pg-muted">Nothing was returned.</p>;

  return (
    <>
      {state.mode === 'demo' ? (
        <DemoBanner detail="Aggregated from the three sample scans in src/demo; the SARIF export below is built from those same sample findings." />
      ) : null}
      <p className="pg-muted">
        Window: {data.days} days · repository <code className="pg-mono">{data.repoId ?? '—'}</code>
      </p>
      <TrendsView trends={data.trends} scans={data.scans} days={data.days} />
    </>
  );
}
