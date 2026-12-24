import DemoBanner from '../../../components/DemoBanner';
import { ApiErrorNotice } from '../../../components/StateNotice';
import TrendsBrowser from '../../../components/TrendsBrowser';
import TrendsView from '../../../components/TrendsView';
import { DEMO_REPO_ID, demoScans, demoTrends } from '../../../lib/demo';
import { loadTrendsData, parseDays, type TrendsData } from '../../../lib/loaders';
import { loadData } from '../../../lib/server-data';
import { browserDataEnabled } from '../../../lib/static-mode';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

function firstValue(value: string | string[] | undefined): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export default async function TrendsPage({ searchParams }: PageProps) {
  // The static export has no server to read the cookie: load in the browser.
  if (browserDataEnabled()) return <TrendsBrowser />;

  const params = await searchParams;
  const repoParam = firstValue(params.repoId);
  const days = parseDays(firstValue(params.days));

  const state = await loadData<TrendsData>({
    live: (api) => loadTrendsData(api, { repoId: repoParam, days }),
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
