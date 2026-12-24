interface LoadingScreenProps {
  /** What is being waited for; announced to assistive tech as a status. */
  label?: string;
}

/**
 * What the site shows while a page is being prepared: the shield mark, the
 * name, the reason for the wait and an indeterminate bar.
 *
 * The mark is the supplied artwork (`public/proofgate-mark.png`, the paper
 * background removed). The bar is decorative (`aria-hidden`): the status text
 * is the accessible signal, and the animation stops under
 * `prefers-reduced-motion`.
 */
export default function LoadingScreen({ label = 'Loading…' }: LoadingScreenProps) {
  return (
    <section className="pg-load" role="status" aria-busy="true">
      {/* eslint-disable-next-line @next/next/no-img-element -- a small static asset, no optimisation needed */}
      <img
        className="pg-load__mark"
        src="/proofgate-mark.png"
        width={400}
        height={477}
        alt="ProofGate"
        decoding="async"
      />
      <p className="pg-load__word">ProofGate</p>
      <p className="pg-load__label">{label}</p>
      <span className="pg-load__bar" aria-hidden="true">
        <span className="pg-load__bar-fill" />
      </span>
    </section>
  );
}
