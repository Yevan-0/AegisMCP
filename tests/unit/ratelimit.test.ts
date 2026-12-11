import { describe, expect, it } from "vitest";
import { ConcurrencyLimiter } from "../../src/ratelimit/concurrency.js";
import { gcra, gcraPolicy } from "../../src/ratelimit/gcra.js";
import { KeyedGcra } from "../../src/ratelimit/keyed-gcra.js";
import { DenialLockout } from "../../src/ratelimit/lockout.js";
import { Throttle } from "../../src/ratelimit/throttle.js";
import { GENEROUS_LIMITS } from "../helpers/gateway-harness.js";

const policy = gcraPolicy(60, 20); // one unit per second, 20 at once

describe("gcra", () => {
  it("allows exactly the burst from a fresh key, then refuses", () => {
    let tat: number | undefined;
    for (let i = 0; i < 20; i += 1) {
      const r = gcra(tat, 0, 1, policy);
      expect(r.allowed).toBe(true);
      if (r.allowed) tat = r.tat;
    }
    expect(gcra(tat, 0, 1, policy)).toEqual({ allowed: false, retryAfterMs: 1000 });
  });

  it("refills at the sustained rate", () => {
    const full = 20_000; // TAT after spending the whole burst at t=0
    expect(gcra(full, 999, 1, policy).allowed).toBe(false);
    expect(gcra(full, 1000, 1, policy).allowed).toBe(true);
    expect(gcra(full, 5000, 5, policy).allowed).toBe(true);
    expect(gcra(full, 5000, 6, policy)).toEqual({ allowed: false, retryAfterMs: 1000 });
  });

  it("charges weighted costs", () => {
    const r = gcra(undefined, 0, 5, policy);
    expect(r).toEqual({ allowed: true, tat: 5000 });
  });

  it("never banks more than the burst after a long idle period", () => {
    const r = gcra(0, 10 * 60_000, 21, policy);
    expect(r.allowed).toBe(false);
  });

  it("does not change state on refusal", () => {
    // Refused calls return no tat, so the caller cannot accidentally push TAT forward.
    expect(gcra(20_000, 0, 1, policy)).not.toHaveProperty("tat");
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY])("rejects cost %s", (cost) => {
    expect(() => gcra(undefined, 0, cost, policy)).toThrow(RangeError);
  });
});

describe("KeyedGcra", () => {
  it("keeps keys independent", () => {
    const limiter = new KeyedGcra(gcraPolicy(60, 2), 100);
    expect(limiter.check("a", 2, 0).allowed).toBe(true);
    expect(limiter.check("a", 1, 0).allowed).toBe(false);
    expect(limiter.check("b", 2, 0).allowed).toBe(true);
  });

  it("never holds more than maxKeys entries", () => {
    const limiter = new KeyedGcra(gcraPolicy(60, 2), 3);
    for (let i = 0; i < 50; i += 1) limiter.check(`ip-${i}`, 1, 0);
    expect(limiter.size).toBeLessThanOrEqual(3);
  });

  it("evicts idle keys first", () => {
    const limiter = new KeyedGcra(gcraPolicy(60, 5), 2);
    limiter.check("busy", 5, 0); // TAT 5000: still active at t=1000
    limiter.check("idle", 1, 0); // TAT 1000: idle at t=1000
    limiter.check("new", 1, 1000);
    // One unit has refilled by t=1000; a cost of 2 is refused only if busy's state survived eviction.
    expect(limiter.check("busy", 2, 1000).allowed).toBe(false);
  });
});

describe("ConcurrencyLimiter", () => {
  it("caps in-flight calls and frees a slot on release", () => {
    const limiter = new ConcurrencyLimiter(2);
    const a = limiter.tryAcquire("k");
    const b = limiter.tryAcquire("k");
    expect(limiter.tryAcquire("k")).toBeUndefined();
    a?.();
    a?.(); // idempotent: a double release must not free two slots
    expect(limiter.inFlight("k")).toBe(1);
    expect(limiter.tryAcquire("k")).toBeDefined();
    b?.();
  });
});

describe("DenialLockout", () => {
  const lockout = () => new DenialLockout({ threshold: 5, windowMs: 600_000, durationMs: 900_000 }, 100);

  it("locks on the fifth denial inside the window, for the full duration", () => {
    const l = lockout();
    for (let i = 0; i < 4; i += 1) expect(l.record("an", i * 1000)).toBe(false);
    expect(l.record("an", 4000)).toBe(true);
    expect(l.remainingMs("an", 4000)).toBe(900_000);
    expect(l.remainingMs("an", 4000 + 899_999)).toBe(1);
    expect(l.remainingMs("an", 4000 + 900_000)).toBe(0);
  });

  it("forgets denials older than the window", () => {
    const l = lockout();
    for (let i = 0; i < 4; i += 1) l.record("an", i * 1000);
    expect(l.record("an", 700_000)).toBe(false);
    expect(l.remainingMs("an", 700_000)).toBe(0);
  });

  it("reports no time left once a lock has passed", () => {
    const l = lockout();
    for (let i = 0; i < 5; i += 1) l.record("an", 0);
    expect(l.remainingMs("an", 900_001)).toBe(0);
  });

  it("starts counting from zero after a lock", () => {
    const l = new DenialLockout({ threshold: 2, windowMs: 600_000, durationMs: 1_000 }, 100);
    l.record("an", 0);
    expect(l.record("an", 0)).toBe(true);
    expect(l.record("an", 2_000)).toBe(false);
  });

  it("a denial exactly one window old no longer counts", () => {
    const l = new DenialLockout({ threshold: 2, windowMs: 1_000, durationMs: 1_000 }, 100);
    l.record("an", 0);
    expect(l.record("an", 1_000)).toBe(false);
    expect(l.record("an", 1_999)).toBe(true);
  });

  describe("at capacity", () => {
    const small = () => new DenialLockout({ threshold: 3, windowMs: 600_000, durationMs: 900_000 }, 2);

    it("keeps counts for every key while there is room", () => {
      const l = small();
      for (const key of ["a", "b", "a", "b"]) expect(l.record(key, 0)).toBe(false);
      expect(l.record("a", 0)).toBe(true);
      expect(l.record("b", 0)).toBe(true);
    });

    it("forgets the key denied longest ago", () => {
      const l = small();
      for (const key of ["a", "a", "b", "c"]) l.record(key, 0);
      expect(l.record("a", 0)).toBe(false);
    });

    it("a repeat denial makes a key the newest, so a flood of other keys evicts those first", () => {
      const l = small();
      for (const key of ["a", "b", "a", "c"]) l.record(key, 0);
      expect(l.record("a", 0)).toBe(true);
    });
  });

  it("locks only the offending key", () => {
    const l = lockout();
    for (let i = 0; i < 5; i += 1) l.record("bad", i);
    expect(l.remainingMs("good", 10)).toBe(0);
  });
});

describe("Throttle", () => {
  const limits = { ...GENEROUS_LIMITS, per_analyst: { units_per_minute: 60, burst: 10, max_concurrent: 1 } };
  const make = (over: Partial<typeof GENEROUS_LIMITS> = {}) => new Throttle({ ...limits, ...over }, () => 0);

  it("names the limit that was hit", () => {
    const t = make({ lockout: { deny_codes: ["CASE_SCOPE_VIOLATION"], threshold: 1, window_minutes: 1, duration_minutes: 1 } });
    expect(t.admitCall("busy", 1).allowed).toBe(true);
    expect(t.admitCall("busy", 1)).toEqual({ allowed: false, reason: "TOO_MANY_CONCURRENT", retryAfterMs: 1_000 });
    expect(t.admitCall("fast", 10).allowed).toBe(true);
    expect(t.admitCall("fast", 1)).toEqual({ allowed: false, reason: "RATE_LIMITED", retryAfterMs: 1_000 });
    expect(t.recordDenial("bad", "CASE_SCOPE_VIOLATION")).toBe(true);
    expect(t.admitCall("bad", 1)).toEqual({ allowed: false, reason: "LOCKED_OUT", retryAfterMs: 60_000 });
  });

  it("listing tools never holds a concurrency slot", () => {
    const t = make();
    expect(t.admitList("an").allowed).toBe(true);
    expect(t.admitList("an").allowed).toBe(true);
    expect(t.admitCall("an", 1).allowed).toBe(true);
  });

  it("a denial code outside the policy's list does not count toward a lockout", () => {
    expect(make().recordDenial("an", "INVALID_ARGUMENTS")).toBe(false);
  });
});
