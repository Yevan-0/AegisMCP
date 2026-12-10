import { gcra, type GcraPolicy } from "./gcra.js";

export type LimitResult = { readonly allowed: true } | { readonly allowed: false; readonly retryAfterMs: number };

/**
 * GCRA state for many keys in a bounded Map.
 *
 * Memory: a key whose TAT is in the past holds no information (its bucket is
 * full), so it is dropped. If the Map is still full, the least recently used key
 * is evicted (Map keeps insertion order; each update re-inserts). Evicting an
 * active key resets its quota, which is why the cap is set far above the
 * expected number of analysts.
 */
export class KeyedGcra {
  readonly #tats = new Map<string, number>();

  constructor(
    private readonly policy: GcraPolicy,
    private readonly maxKeys: number,
  ) {}

  check(key: string, cost: number, now: number): LimitResult {
    const result = gcra(this.#tats.get(key), now, cost, this.policy);
    if (!result.allowed) return result;
    this.#tats.delete(key);
    if (this.#tats.size >= this.maxKeys) this.#evict(now);
    this.#tats.set(key, result.tat);
    return { allowed: true };
  }

  get size(): number {
    return this.#tats.size;
  }

  #evict(now: number): void {
    for (const [key, tat] of this.#tats) if (tat <= now) this.#tats.delete(key);
    while (this.#tats.size >= this.maxKeys) {
      const oldest = this.#tats.keys().next();
      if (oldest.done === true) break;
      this.#tats.delete(oldest.value);
    }
  }
}
