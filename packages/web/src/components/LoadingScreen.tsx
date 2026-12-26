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
 * name then rises under it, the track fills, and the whole screen fades away.
 * If the page is still loading, the story starts again.
 *
 * The artwork is `public/proofgate-mark.png` split into `proofgate-band.png`
 * and `proofgate-check.png`; the two layers together are that image pixel for
 * pixel, so the finished mark is exactly the supplied one. Everything here is
 * decorative except the status text, and `prefers-reduced-motion` shows the
 * finished screen without any movement or fade.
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
                width={541}
                height={647}
                alt=""
                decoding="async"
              />
              {/* eslint-disable-next-line @next/next/no-img-element -- static artwork, no optimisation needed */}
              <img
                className="pg-load__band pg-load__band--right"
                src="/proofgate-band.png"
                width={541}
                height={647}
                alt=""
                decoding="async"
              />
              {/* eslint-disable-next-line @next/next/no-img-element -- static artwork, no optimisation needed */}
              <img
                className="pg-load__check"
                src="/proofgate-check.png"
                width={541}
                height={647}
                alt=""
                decoding="async"
              />
            </div>
          </div>
          <svg className="pg-load__click" viewBox="-135 0 812 645" focusable="false">
            <path d="M-27 322h-46M-16 257l-35-27M-16 387l-35 27M568 322h46M557 257l35-27M557 387l35 27" />
          </svg>
        </div>
        <p className="pg-load__word">ProofGate</p>
        <span className="pg-load__track" aria-hidden="true">
          <span className="pg-load__fill" />
        </span>
        <p className="pg-load__label">{label}</p>
      </div>
    </section>
  );
}
