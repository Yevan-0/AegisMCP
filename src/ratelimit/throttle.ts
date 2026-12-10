import type { LockoutDenyCode, RateLimitPolicy, ToolTag } from "../policy/schema.js";
import { ConcurrencyLimiter } from "./concurrency.js";
import { gcraPolicy } from "./gcra.js";
import { KeyedGcra, type LimitResult } from "./keyed-gcra.js";
import { DenialLockout } from "./lockout.js";

export type ThrottleDenial = "LOCKED_OUT" | "RATE_LIMITED" | "TOO_MANY_CONCURRENT";

export type ThrottleResult =
  | { readonly allowed: true; readonly release: () => void }
  | { readonly allowed: false; readonly reason: ThrottleDenial; readonly retryAfterMs: number };

/**
 * All consumption controls for the gateway, driven by the policy's rate_limits
 * and an injected clock (tests advance time without sleeping).
 *
 * - preAuth: per client address, checked before any JWT verification.
 * - admitCall / admitList: per analyst, checked before the request pipeline, so
 *   calls that end up denied still spend budget.
 * - recordDenial: feeds request-side denials into the lockout.
 */
export class Throttle {
  readonly #preAuth: KeyedGcra;
  readonly #perAnalyst: KeyedGcra;
  readonly #concurrency: ConcurrencyLimiter;
  readonly #lockout: DenialLockout;
  readonly #lockoutCodes: ReadonlySet<string>;

  constructor(
    private readonly limits: RateLimitPolicy,
    private readonly now: () => number = Date.now,
  ) {
    const maxKeys = limits.max_tracked_keys;
    this.#preAuth = new KeyedGcra(gcraPolicy(limits.per_client_pre_auth.requests_per_minute, limits.per_client_pre_auth.burst), maxKeys);
    this.#perAnalyst = new KeyedGcra(gcraPolicy(limits.per_analyst.units_per_minute, limits.per_analyst.burst), maxKeys);
    this.#concurrency = new ConcurrencyLimiter(limits.per_analyst.max_concurrent);
    this.#lockout = new DenialLockout(
      {
        threshold: limits.lockout.threshold,
        windowMs: limits.lockout.window_minutes * 60_000,
        durationMs: limits.lockout.duration_minutes * 60_000,
      },
      maxKeys,
    );
    this.#lockoutCodes = new Set(limits.lockout.deny_codes);
  }

  preAuth(clientKey: string): LimitResult {
    return this.#preAuth.check(clientKey, 1, this.now());
  }

  /** Cost of a tools/call: by the tool's tag, or the unknown-tool cost if it is not trusted. */
  callCost(tag: ToolTag | undefined): number {
    return tag === undefined ? this.limits.cost.unknown_tool : this.limits.cost[tag];
  }

  admitList(analystId: string): ThrottleResult {
    return this.#admit(analystId, this.limits.cost.list_tools, false);
  }

  /** On allow, the caller MUST call release() when the upstream call finishes. */
  admitCall(analystId: string, cost: number): ThrottleResult {
    return this.#admit(analystId, cost, true);
  }

  /** Returns true if this denial locked the analyst out. */
  recordDenial(analystId: string, code: string): boolean {
    if (!this.#lockoutCodes.has(code as LockoutDenyCode)) return false;
    return this.#lockout.record(analystId, this.now());
  }

  #admit(analystId: string, cost: number, holdsSlot: boolean): ThrottleResult {
    const now = this.now();
    const locked = this.#lockout.remainingMs(analystId, now);
    if (locked > 0) return { allowed: false, reason: "LOCKED_OUT", retryAfterMs: locked };

    const rate = this.#perAnalyst.check(analystId, cost, now);
    if (!rate.allowed) return { allowed: false, reason: "RATE_LIMITED", retryAfterMs: rate.retryAfterMs };

    if (!holdsSlot) return { allowed: true, release: () => undefined };
    const release = this.#concurrency.tryAcquire(analystId);
    if (release === undefined) return { allowed: false, reason: "TOO_MANY_CONCURRENT", retryAfterMs: 1_000 };
    return { allowed: true, release };
  }
}
