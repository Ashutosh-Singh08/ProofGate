import DemoBanner from '../../../components/DemoBanner';
import MemoryBrowser from '../../../components/MemoryBrowser';
import MemoryClient from '../../../components/MemoryClient';
import { ApiErrorNotice } from '../../../components/StateNotice';
import { DEMO_REPO_ID, demoDecisions } from '../../../lib/demo';
import { loadMemoryData, type MemoryData } from '../../../lib/loaders';
import { loadData } from '../../../lib/server-data';
import { browserDataEnabled } from '../../../lib/static-mode';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

function firstValue(value: string | string[] | undefined): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export default async function MemoryPage({ searchParams }: PageProps) {
  // The static export has no server to read the cookie: load in the browser.
  if (browserDataEnabled()) return <MemoryBrowser />;

  const params = await searchParams;
  const repoParam = firstValue(params.repoId);

  const state = await loadData<MemoryData>({
    live: (api) => loadMemoryData(api, { repoId: repoParam }),
    demo: () => {
      const repoId = repoParam ?? DEMO_REPO_ID;
      return {
        repoId,
        decisions: demoDecisions(repoId).items,
        driftQueue: demoDecisions(repoId, 'suspended_drift').items,
      };
    },
  });

  if (state.error) {
    return <ApiErrorNotice error={state.error} apiUrl={state.apiUrl} what="decision memory" />;
  }

  const data = state.data;
  if (!data) return <p className="pg-muted">Nothing was returned.</p>;

  return (
    <>
      {state.mode === 'demo' ? (
        <DemoBanner detail="These decision records are hand-written samples, not your repository's memory." />
      ) : null}
      <MemoryClient
        mode={state.mode}
        repoId={data.repoId}
        initialDecisions={data.decisions}
        initialDriftQueue={data.driftQueue}
      />
    </>
  );
}
