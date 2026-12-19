import DashboardClient from '../../components/DashboardClient';
import DemoBanner from '../../components/DemoBanner';
import { ApiErrorNotice } from '../../components/StateNotice';
import { DEMO_REPO_ID, demoScanDetail, demoScans, demoVerifications } from '../../lib/demo';
import { loadData } from '../../lib/server-data';
import type { ScanDetailResponse, ScanSummary } from '../../lib/api';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

interface DashboardData {
  repoId: string | null;
  scans: ScanSummary[];
  nextCursor: string | null;
  detail: ScanDetailResponse | null;
}

function firstValue(value: string | string[] | undefined): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export default async function DashboardPage({ searchParams }: PageProps) {
  const params = await searchParams;
  const repoParam = firstValue(params.repoId);
  const scanParam = firstValue(params.scan);

  const state = await loadData<DashboardData>({
    live: async (api) => {
      let repoId = repoParam ?? null;
      if (!repoId) {
        const repos = await api.listRepos({ limit: 1 });
        repoId = repos.items[0]?.id ?? null;
      }
      if (!repoId) {
        return { repoId: null, scans: [], nextCursor: null, detail: null };
      }
      const page = await api.listScans({ repoId, limit: 20 });
      const scanId = scanParam ?? page.items[0]?.id;
      const detail = scanId ? await api.getScan(scanId) : null;
      return { repoId, scans: page.items, nextCursor: page.nextCursor, detail };
    },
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
