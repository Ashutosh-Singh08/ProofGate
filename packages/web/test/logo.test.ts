import { describe, expect, it } from 'vitest';
import { LOGO, logoHalfClips, logoPaths } from '../src/lib/logo';

describe('shield logo geometry', () => {
  const { outer, inner, check } = logoPaths();

  it('builds two closed shield paths', () => {
    for (const path of [outer, inner]) {
      expect(path.startsWith(`M${LOGO.centreX} `)).toBe(true);
      expect(path.endsWith('Z')).toBe(true);
    }
  });

  it('keeps the band the same thickness on the sides, top and bottom', () => {
    expect(LOGO.sideHalfWidth - LOGO.innerSideHalfWidth).toBe(LOGO.band);
    expect(LOGO.innerPeakY - LOGO.outerPeakY).toBeGreaterThanOrEqual(LOGO.band);
    expect(LOGO.outerBottomY - LOGO.innerBottomY).toBeGreaterThanOrEqual(LOGO.band);
  });

  it('cuts both halves vertically around a gap that is centred on the mark', () => {
    const clips = logoHalfClips();
    expect(clips.left.x + clips.left.width).toBe(LOGO.centreX - LOGO.halfGap);
    expect(clips.right.x).toBe(LOGO.centreX + LOGO.halfGap);
    expect(clips.left.width + clips.right.width).toBe(LOGO.width - LOGO.halfGap * 2);
    // The gap cuts through the band and shows the pointed ends.
    expect(LOGO.halfGap * 2).toBeLessThan(LOGO.band * 2);
  });

  it('keeps the check inside the cut-out', () => {
    const { check: c } = LOGO;
    const reach = c.strokeWidth / 2;
    const left = LOGO.centreX - LOGO.innerSideHalfWidth;
    const right = LOGO.centreX + LOGO.innerSideHalfWidth;
    expect(c.startX - reach).toBeGreaterThan(left);
    expect(c.endX + reach).toBeLessThan(right);
    expect(Math.min(c.startY, c.vertexY, c.endY) - reach).toBeGreaterThan(LOGO.innerPeakY);
    expect(Math.max(c.startY, c.vertexY, c.endY) + reach).toBeLessThan(LOGO.innerBottomY);
    expect(check).toBe(`M${c.startX} ${c.startY} L${c.vertexX} ${c.vertexY} L${c.endX} ${c.endY}`);
  });
});
