/**
 * Generic Cell Rate Algorithm (GCRA): a token bucket stored as ONE number per
 * key, the Theoretical Arrival Time (TAT): the moment the key's bucket would be
 * completely refilled.
 *
 * - emissionIntervalMs: time to earn one unit back (60_000 / units per minute).
 * - burst: units that may be spent at once from a full bucket.
 *
 * A request costing n units moves TAT forward by n intervals. It is allowed if
 * the new TAT is no more than `burst` intervals ahead of now. Otherwise it is
 * refused and nothing changes, and the exact wait is known.
 *
 * Pure: no clock, no storage. The caller passes `now` and keeps the TAT.
 */
export interface GcraPolicy {
  readonly emissionIntervalMs: number;
  readonly burst: number;
}

export type GcraResult =
  | { readonly allowed: true; readonly tat: number }
  | { readonly allowed: false; readonly retryAfterMs: number };

export function gcraPolicy(unitsPerMinute: number, burst: number): GcraPolicy {
  return { emissionIntervalMs: 60_000 / unitsPerMinute, burst };
}

export function gcra(tat: number | undefined, now: number, cost: number, policy: GcraPolicy): GcraResult {
  if (!Number.isFinite(cost) || cost <= 0) throw new RangeError("cost must be a positive number");
  const newTat = Math.max(tat ?? now, now) + cost * policy.emissionIntervalMs;
  const allowAt = newTat - policy.burst * policy.emissionIntervalMs;
  if (allowAt > now) return { allowed: false, retryAfterMs: Math.ceil(allowAt - now) };
  return { allowed: true, tat: newTat };
}
