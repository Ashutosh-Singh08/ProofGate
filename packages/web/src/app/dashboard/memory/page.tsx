import DemoBanner from '../../../components/DemoBanner';
import MemoryClient from '../../../components/MemoryClient';
import { ApiErrorNotice } from '../../../components/StateNotice';
import { DEMO_REPO_ID, demoDecisions } from '../../../lib/demo';
import { loadData } from '../../../lib/server-data';
import type { DecisionRecord } from '@proofgate/types';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

interface MemoryData {
  repoId: string | null;
  decisions: DecisionRecord[];
  driftQueue: DecisionRecord[];
}

function firstValue(value: string | string[] | undefined): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

export default async function MemoryPage({ searchParams }: PageProps) {
  const params = await searchParams;
  const repoParam = firstValue(params.repoId);

  const state = await loadData<MemoryData>({
    live: async (api) => {
      let repoId = repoParam ?? null;
      if (!repoId) {
        const repos = await api.listRepos({ limit: 1 });
        repoId = repos.items[0]?.id ?? null;
      }
      if (!repoId) return { repoId: null, decisions: [], driftQueue: [] };
      const [all, drift] = await Promise.all([
        api.listDecisions(repoId),
        api.listDecisions(repoId, 'suspended_drift'),
      ]);
      return { repoId, decisions: all.items, driftQueue: drift.items };
    },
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
