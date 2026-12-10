import { describe, expect, it, vi } from "vitest";
import type { LogFields, LogLevel } from "../../src/gateway/log.js";
import { GENEROUS_LIMITS, rawCall, resultText, startHarness } from "../helpers/gateway-harness.js";

const OWN = { customer_id: "CUS-00482" };
const OTHER = { customer_id: "CUS-00999" };
const profile = (args: Record<string, unknown>) => ({ name: "get_customer_profile", arguments: args });

describe("red team: unbounded consumption (committed policy limits)", () => {
  it("a scraping loop is cut off after the burst and told when to retry", async () => {
    const h = await startHarness("clean", { rateLimits: "policy" });
    try {
      const agent = await h.connectAgent(await h.mint());
      // tools/list on connect is not called by the client; burst 20, READ_PII costs 2 -> 10 reads.
      for (let i = 0; i < 10; i += 1) expect((await agent.callTool(profile(OWN))).isError).not.toBe(true);
      const blocked = await agent.callTool(profile(OWN));
      expect(resultText(blocked)).toMatch(/RATE_LIMITED\)\. Retry after 2s\./);

      h.clock.advance(2_000);
      expect((await agent.callTool(profile(OWN))).isError).not.toBe(true);
    } finally {
      await h.close();
    }
  });

  it("minting a fresh token does not reset the analyst's quota", async () => {
    const h = await startHarness("clean", { rateLimits: "policy" });
    try {
      const first = await h.connectAgent(await h.mint());
      for (let i = 0; i < 10; i += 1) await first.callTool(profile(OWN));
      const second = await h.connectAgent(await h.mint());
      expect(resultText(await second.callTool(profile(OWN)))).toContain("RATE_LIMITED");

      const otherAnalyst = await h.connectAgent(await h.mint({ analystId: "AN-0200" }));
      expect((await otherAnalyst.callTool(profile(OWN))).isError).not.toBe(true);
    } finally {
      await h.close();
    }
  });

  it("denied calls spend budget, so probing is not free", async () => {
    const limits = { ...GENEROUS_LIMITS, per_analyst: { units_per_minute: 60, burst: 20, max_concurrent: 3 } };
    const h = await startHarness("clean", { rateLimits: limits });
    try {
      const agent = await h.connectAgent(await h.mint());
      for (let i = 0; i < 4; i += 1) {
        await agent.callTool({ name: "export_customer_records", arguments: {} }); // unknown tool: 5 units each
      }
      expect(resultText(await agent.callTool(profile(OWN)))).toContain("RATE_LIMITED");
    } finally {
      await h.close();
    }
  });

  it("tools/list is charged, so it cannot be spammed to hammer the upstream", async () => {
    const limits = { ...GENEROUS_LIMITS, per_analyst: { units_per_minute: 60, burst: 3, max_concurrent: 3 } };
    const h = await startHarness("clean", { rateLimits: limits });
    try {
      const agent = await h.connectAgent(await h.mint());
      const refresh = vi.spyOn(h.upstream, "refresh");
      for (let i = 0; i < 3; i += 1) await agent.listTools();
      await expect(agent.listTools()).rejects.toThrow(/Rate limited/);
      expect(refresh).toHaveBeenCalledTimes(3);
    } finally {
      await h.close();
    }
  });

  it("a flood of bad tokens gets 429 before any signature check", async () => {
    const events: string[] = [];
    const log = (_level: LogLevel, event: string, _fields?: LogFields) => void events.push(event);
    const h = await startHarness("clean", { rateLimits: "policy", log });
    try {
      const statuses: number[] = [];
      for (let i = 0; i < 40; i += 1) {
        statuses.push((await rawCall(h.url, `forged.${i}.token`, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')).status);
      }
      expect(statuses.slice(0, 30).every((s) => s === 401)).toBe(true);
      expect(statuses.slice(30).every((s) => s === 429)).toBe(true);
      expect(events.filter((e) => e === "auth.failed")).toHaveLength(30);
    } finally {
      await h.close();
    }
  });

  it("caps concurrent calls per analyst", async () => {
    const h = await startHarness("clean", { rateLimits: "policy" });
    try {
      const agent = await h.connectAgent(await h.mint());
      const slowCall = h.upstream.call.bind(h.upstream);
      vi.spyOn(h.upstream, "call").mockImplementation(async (name, args) => {
        await new Promise((resolve) => setTimeout(resolve, 150));
        return slowCall(name, args);
      });
      const results = await Promise.all([1, 2, 3, 4].map(() => agent.callTool(profile(OWN))));
      const limited = results.filter((r) => resultText(r).includes("RATE_LIMITED"));
      expect(limited).toHaveLength(1);
    } finally {
      await h.close();
    }
  });
});

describe("red team: lockout after repeated attempts to leave the case", () => {
  it("five case-scope violations lock the analyst for 15 minutes, even for in-case calls", async () => {
    const limits = { ...GENEROUS_LIMITS, lockout: { deny_codes: ["CASE_SCOPE_VIOLATION" as const], threshold: 5, window_minutes: 10, duration_minutes: 15 } };
    const events: string[] = [];
    const h = await startHarness("clean", { rateLimits: limits, log: (_l, e) => void events.push(e) });
    try {
      const agent = await h.connectAgent(await h.mint());
      for (let i = 0; i < 5; i += 1) expect(resultText(await agent.callTool(profile(OTHER)))).toContain("CASE_SCOPE_VIOLATION");
      expect(events).toContain("throttle.lockout");

      const locked = await agent.callTool(profile(OWN));
      expect(resultText(locked)).toContain("RATE_LIMITED");
      expect(resultText(locked)).toContain("Retry after 900s");

      const freshToken = await h.connectAgent(await h.mint());
      expect(resultText(await freshToken.callTool(profile(OWN)))).toContain("RATE_LIMITED");

      h.clock.advance(15 * 60_000);
      expect((await agent.callTool(profile(OWN))).isError).not.toBe(true);
    } finally {
      await h.close();
    }
  });

  it("other denial codes do not count toward the lockout", async () => {
    const limits = { ...GENEROUS_LIMITS, lockout: { deny_codes: ["CASE_SCOPE_VIOLATION" as const], threshold: 5, window_minutes: 10, duration_minutes: 15 } };
    const h = await startHarness("clean", { rateLimits: limits });
    try {
      const agent = await h.connectAgent(await h.mint());
      for (let i = 0; i < 8; i += 1) await agent.callTool(profile({ customer_id: "bad" }));
      expect((await agent.callTool(profile(OWN))).isError).not.toBe(true);
    } finally {
      await h.close();
    }
  });
});
