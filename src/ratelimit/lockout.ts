export interface LockoutPolicy {
  readonly threshold: number;
  readonly windowMs: number;
  readonly durationMs: number;
}

/**
 * Locks a key after `threshold` qualifying denials within `windowMs`.
 *
 * An honest agent working its own case almost never sends another customer's
 * id. Several such attempts in a short window are a strong signal that the
 * agent is following injected instructions, so the analyst's session is paused
 * and a human looks at the log. Trade-off: one poisoned case note can lock out
 * a legitimate analyst for the lockout duration.
 */
export class DenialLockout {
  readonly #denials = new Map<string, number[]>();
  readonly #lockedUntil = new Map<string, number>();

  constructor(
    private readonly policy: LockoutPolicy,
    private readonly maxKeys: number,
  ) {}

  /** Milliseconds left on an active lock, or 0 if the key is not locked. */
  remainingMs(key: string, now: number): number {
    const until = this.#lockedUntil.get(key);
    if (until === undefined) return 0;
    if (until <= now) {
      this.#lockedUntil.delete(key);
      return 0;
    }
    return until - now;
  }

  /** Records one qualifying denial. Returns true if this denial triggered a lock. */
  record(key: string, now: number): boolean {
    const recent = (this.#denials.get(key) ?? []).filter((t) => now - t < this.policy.windowMs);
    recent.push(now);
    if (recent.length >= this.policy.threshold) {
      this.#denials.delete(key);
      this.#lockedUntil.set(key, now + this.policy.durationMs);
      return true;
    }
    this.#denials.delete(key);
    if (this.#denials.size >= this.maxKeys) {
      const oldest = this.#denials.keys().next();
      if (oldest.done !== true) this.#denials.delete(oldest.value);
    }
    this.#denials.set(key, recent);
    return false;
  }
}
