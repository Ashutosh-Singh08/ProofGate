interface LoadingScreenProps {
  /** What is being waited for; announced to assistive tech as a status. */
  label?: string;
}

/**
 * The screen shown while a page is being prepared.
 *
 * The supplied shield artwork arrives in parts: the two halves of the band
 * slide in from the sides and snap together, the mark settles with a small
 * squash, the green check pops in and the "click" marks flash around it. The
 * name then sits under it with a progress track that fills and keeps
 * shimmering while the wait goes on.
 *
 * The artwork is `public/proofgate-mark.png` split into `proofgate-band.png`
 * and `proofgate-check.png`; the two layers together are that image pixel for
 * pixel, so the finished mark is exactly the supplied one. Everything here is
 * decorative except the status text, and `prefers-reduced-motion` shows the
 * finished screen without any movement.
 */
export default function LoadingScreen({ label = 'Loading…' }: LoadingScreenProps) {
  return (
    <section className="pg-load" role="status" aria-busy="true" aria-label="Loading ProofGate">
      <div className="pg-load__brand">
        <div className="pg-load__mark" aria-hidden="true">
          <div className="pg-load__settle">
            <div className="pg-load__float">
              {/* eslint-disable-next-line @next/next/no-img-element -- static artwork, no optimisation needed */}
              <img
                className="pg-load__band pg-load__band--left"
                src="/proofgate-band.png"
                width={400}
                height={477}
                alt=""
                decoding="async"
              />
              {/* eslint-disable-next-line @next/next/no-img-element -- static artwork, no optimisation needed */}
              <img
                className="pg-load__band pg-load__band--right"
                src="/proofgate-band.png"
                width={400}
                height={477}
                alt=""
                decoding="async"
              />
              {/* eslint-disable-next-line @next/next/no-img-element -- static artwork, no optimisation needed */}
              <img
                className="pg-load__check"
                src="/proofgate-check.png"
                width={400}
                height={477}
                alt=""
                decoding="async"
              />
            </div>
          </div>
          <svg className="pg-load__click" viewBox="-100 0 600 477" focusable="false">
            <path d="M-20 238h-34M-12 190l-26-20M-12 286l-26 20M420 238h34M412 190l26-20M412 286l26 20" />
          </svg>
        </div>
        <p className="pg-load__word">ProofGate</p>
        <span className="pg-load__track" aria-hidden="true">
          <span className="pg-load__fill" />
          <span className="pg-load__shimmer" />
        </span>
        <p className="pg-load__label">{label}</p>
      </div>
    </section>
  );
}
