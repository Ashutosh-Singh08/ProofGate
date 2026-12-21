import type { Finding } from '@proofgate/types';

/**
 * Inputs shared by `proofgate decide` and the console's accept-with-reason.
 *
 * Both write into the same `.proofgate/decisions.json`, so they parse their
 * arguments the same way: one definition, no second copy to drift.
 */

/**
 * `2026-12-31`, `in 90d`, `in 6h`, or `never`.
 *
 * Returns an ISO timestamp, `null` for "never", or a message explaining what
 * could not be understood.
 */
export function parseExpiry(value: string | undefined, now: Date): { at: string | null; error?: string } {
  if (!value || value === 'never') return { at: null };

  const relative = /^in\s+(\d+)\s*([dhw])$/i.exec(value.trim());
  if (relative) {
    const amount = Number(relative[1]);
    const unit = relative[2]!.toLowerCase();
    const ms = unit === 'h' ? 3_600_000 : unit === 'd' ? 86_400_000 : 604_800_000;
    return { at: new Date(now.getTime() + amount * ms).toISOString() };
  }

  const absolute = new Date(value);
  if (Number.isNaN(absolute.getTime())) {
    return { at: null, error: `could not understand the expiry "${value}" (use 2026-12-31, "in 90d" or "never")` };
  }
  return { at: absolute.toISOString() };
}

/** Find a finding by id, or by a prefix that matches exactly one finding. */
export function findFinding(findings: Finding[], id: string): { finding?: Finding; ambiguous?: Finding[] } {
  const exact = findings.find((finding) => finding.id === id);
  if (exact) return { finding: exact };
  const matches = findings.filter((finding) => finding.id.endsWith(`:${id}`) || finding.id.includes(id));
  if (matches.length === 1) return { finding: matches[0] };
  return { ambiguous: matches };
}
