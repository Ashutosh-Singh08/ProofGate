import type { Metadata } from 'next';

import LoadingScreen from '../../components/LoadingScreen';

export const metadata: Metadata = {
  title: 'Loading — ProofGate',
  description: 'The screen ProofGate shows while a page is being prepared.',
};

/**
 * The loading screen on its own, at `/loading`.
 *
 * `src/app/loading.tsx` only shows it while a route is loading, which is too
 * brief to look at on a fast connection; this page keeps it on screen.
 */
export default function LoadingPage() {
  return <LoadingScreen label="Loading ProofGate…" />;
}
