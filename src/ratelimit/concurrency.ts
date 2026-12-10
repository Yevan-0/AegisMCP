/**
 * Caps in-flight calls per key. A rate limit counts calls over time; it does not
 * stop a few slow calls from holding the upstream at once.
 */
export class ConcurrencyLimiter {
  readonly #inFlight = new Map<string, number>();

  constructor(private readonly maxConcurrent: number) {}

  /** Returns a release function, or undefined if the key is at its cap. Release is idempotent. */
  tryAcquire(key: string): (() => void) | undefined {
    const current = this.#inFlight.get(key) ?? 0;
    if (current >= this.maxConcurrent) return undefined;
    this.#inFlight.set(key, current + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const remaining = (this.#inFlight.get(key) ?? 1) - 1;
      if (remaining <= 0) this.#inFlight.delete(key);
      else this.#inFlight.set(key, remaining);
    };
  }

  inFlight(key: string): number {
    return this.#inFlight.get(key) ?? 0;
  }
}
