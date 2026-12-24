import { LOGO, logoHalfClips, logoPaths } from '../lib/logo';

interface ProofGateLogoProps {
  /** Unique per instance: the halves are clipped by referenced ids. */
  idPrefix?: string;
  className?: string;
  /** Announced name; without it the mark is decorative and hidden from assistive tech. */
  title?: string;
}

/**
 * The ProofGate shield mark: a band split into two halves with a check inside.
 *
 * Colours come from the page theme (`--pg-logo-left`, `--pg-logo-right` and
 * `--pg-logo-check`), and the entry animation lives in the stylesheet, so the
 * mark is plain markup here.
 */
export default function ProofGateLogo({ idPrefix = 'pg-logo', className, title }: ProofGateLogoProps) {
  const { outer, inner, check } = logoPaths();
  const clips = logoHalfClips();
  const leftId = `${idPrefix}-left`;
  const rightId = `${idPrefix}-right`;
  const outline = `${outer} ${inner}`;

  return (
    <svg
      className={className ? `pg-logo ${className}` : 'pg-logo'}
      viewBox={`0 0 ${LOGO.width} ${LOGO.height}`}
      xmlns="http://www.w3.org/2000/svg"
      focusable="false"
      role={title ? 'img' : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
    >
      <defs>
        <clipPath id={leftId}>
          <rect x={clips.left.x} y={0} width={clips.left.width} height={LOGO.height} />
        </clipPath>
        <clipPath id={rightId}>
          <rect x={clips.right.x} y={0} width={clips.right.width} height={LOGO.height} />
        </clipPath>
      </defs>

      <g className="pg-logo__half pg-logo__half--left" clipPath={`url(#${leftId})`}>
        <path className="pg-logo__shape pg-logo__shape--left" d={outline} fillRule="evenodd" />
      </g>
      <g className="pg-logo__half pg-logo__half--right" clipPath={`url(#${rightId})`}>
        <path className="pg-logo__shape pg-logo__shape--right" d={outline} fillRule="evenodd" />
      </g>

      {/* `pathLength` normalises the dash maths so one unit covers the whole stroke. */}
      <path className="pg-logo__check" d={check} pathLength={1} strokeWidth={LOGO.check.strokeWidth} />
    </svg>
  );
}
