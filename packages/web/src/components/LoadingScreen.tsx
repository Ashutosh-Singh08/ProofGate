import ProofGateLogo from './ProofGateLogo';

interface LoadingScreenProps {
  /** What is being waited for; announced to assistive tech as a status. */
  label?: string;
}

/**
 * What the site shows while a page is being prepared: the shield mark drawing
 * itself, the name, the reason for the wait and an indeterminate bar.
 *
 * The bar is decorative (`aria-hidden`): the status text is the accessible
 * signal, and the animation stops under `prefers-reduced-motion`.
 */
export default function LoadingScreen({ label = 'Loading…' }: LoadingScreenProps) {
  return (
    <section className="pg-load" role="status" aria-busy="true">
      <ProofGateLogo className="pg-logo--hero" title="ProofGate" />
      <p className="pg-load__word">ProofGate</p>
      <p className="pg-load__label">{label}</p>
      <span className="pg-load__bar" aria-hidden="true">
        <span className="pg-load__bar-fill" />
      </span>
    </section>
  );
}
