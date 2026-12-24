import LoadingScreen from '../components/LoadingScreen';

/** Shown by Next.js while any route under this layout is loading. */
export default function Loading() {
  return <LoadingScreen label="Loading ProofGate…" />;
}
