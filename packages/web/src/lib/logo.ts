/**
 * Geometry of the ProofGate shield mark.
 *
 * One set of numbers is the single source for the drawn paths and for the
 * invariants the tests check: the band has the same thickness on the sides,
 * top and bottom, the two halves are separated by a gap centred on the mark,
 * and the check stays inside the cut-out.
 */

export const LOGO = {
  width: 200,
  height: 196,
  /** `x` of the vertical axis the mark is mirrored around. */
  centreX: 100,
  /** Half the distance between the two halves. */
  halfGap: 12,
  /** Thickness of the shield band at the sides. */
  band: 22,
  sideHalfWidth: 70,
  innerSideHalfWidth: 48,
  outerPeakY: 14,
  outerShoulderY: 52,
  outerSideY: 100,
  outerBottomY: 186,
  innerPeakY: 38,
  innerShoulderY: 66,
  innerSideY: 100,
  innerBottomY: 164,
  check: { startX: 74, startY: 104, vertexX: 95, vertexY: 122, endX: 120, endY: 93, strokeWidth: 18 },
} as const;

/** A closed shield outline, mirrored around `centreX`. */
function shield(halfWidth: number, peakY: number, shoulderY: number, sideY: number, bottomY: number): string {
  const { centreX } = LOGO;
  const right = centreX + halfWidth;
  const left = centreX - halfWidth;
  const tailY = sideY + (bottomY - sideY) * 0.48;
  const tailX = centreX + halfWidth * 0.56;
  const tailEndY = bottomY - 8;
  return [
    `M${centreX} ${peakY}`,
    `L${right} ${shoulderY}`,
    `V${sideY}`,
    `C${right} ${tailY} ${tailX} ${tailEndY} ${centreX} ${bottomY}`,
    `C${centreX - halfWidth * 0.56} ${tailEndY} ${left} ${tailY} ${left} ${sideY}`,
    `V${shoulderY}`,
    'Z',
  ].join(' ');
}

export interface LogoPaths {
  /** Outer shield outline. */
  outer: string;
  /** Inner shield: drawn with `evenodd` over the outer path, it cuts the band out. */
  inner: string;
  /** Centre line of the check; it is stroked, not filled. */
  check: string;
}

/** The three paths the mark is drawn from. */
export function logoPaths(): LogoPaths {
  const { sideHalfWidth, innerSideHalfWidth, outerPeakY, outerShoulderY, outerSideY, outerBottomY } = LOGO;
  const { innerPeakY, innerShoulderY, innerSideY, innerBottomY, check } = LOGO;
  return {
    outer: shield(sideHalfWidth, outerPeakY, outerShoulderY, outerSideY, outerBottomY),
    inner: shield(innerSideHalfWidth, innerPeakY, innerShoulderY, innerSideY, innerBottomY),
    check: `M${check.startX} ${check.startY} L${check.vertexX} ${check.vertexY} L${check.endX} ${check.endY}`,
  };
}

/** The `x` range each half is clipped to, so both are cut vertically at the gap. */
export function logoHalfClips(): { left: { x: number; width: number }; right: { x: number; width: number } } {
  const { centreX, halfGap, width } = LOGO;
  return {
    left: { x: 0, width: centreX - halfGap },
    right: { x: centreX + halfGap, width: width - (centreX + halfGap) },
  };
}
