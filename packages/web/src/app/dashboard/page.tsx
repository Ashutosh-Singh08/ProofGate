import DashboardBrowser from '../../components/DashboardBrowser';
import DashboardClient from '../../components/DashboardClient';
import DemoBanner from '../../components/DemoBanner';
import { ApiErrorNotice } from '../../components/StateNotice';
import { DEMO_REPO_ID, demoScanDetail, demoScans, demoVerifications } from '../../lib/demo';
import { loadDashboardData, type DashboardData } from '../../lib/loaders';
import { loadData } from '../../lib/server-data';
import { browserDataEnabled } from '../../lib/static-mode';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

function firstValue(value: string | string[] | undefined): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export default async function DashboardPage({ searchParams }: PageProps) {
  // The static export has no server to read the cookie: load in the browser.
  if (browserDataEnabled()) return <DashboardBrowser />;

  const params = await searchParams;
  const repoParam = firstValue(params.repoId);
  const scanParam = firstValue(params.scan);

  const state = await loadData<DashboardData>({
    live: (api) => loadDashboardData(api, { repoId: repoParam, scan: scanParam }),
    demo: () => {
      const repoId = repoParam ?? DEMO_REPO_ID;
      const page = demoScans({ repoId, limit: 20 });
      // The vulnerable PR scan is the one worth reading first.
      const scanId = scanParam ?? 'scan-demo-1';
      return {
        repoId,
        scans: page.items,
        nextCursor: page.nextCursor,
        detail: demoScanDetail(scanId) ?? demoScanDetail(page.items[0]?.id ?? ''),
      };
    },
  });

  if (state.error) {
    return <ApiErrorNotice error={state.error} apiUrl={state.apiUrl} what="the scan list" />;
  }

  const data = state.data;
  if (!data) {
    return <p className="pg-muted">Nothing was returned.</p>;
  }

  return (
    <>
      {state.mode === 'demo' ? (
        <DemoBanner detail="Set PROOFGATE_DEMO=0 (or unset it) to read your own repository from the API." />
      ) : null}
      <DashboardClient
        mode={state.mode}
        repoId={data.repoId}
        initialScans={data.scans}
        initialNextCursor={data.nextCursor}
        initialDetail={data.detail}
        demoJobs={state.mode === 'demo' ? demoVerifications() : []}
      />
    </>
  );
}
