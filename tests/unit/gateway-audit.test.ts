import { describe, expect, it, vi } from "vitest";
import { revokeToken } from "../../src/authz/revocation.js";
import { emergencyLog, teeLogger } from "../../src/gateway/log.js";
import {
  approvalRequestId,
  auditEvents,
  GENEROUS_LIMITS,
  type Harness,
  type HarnessOptions,
  rawCall,
  resultText,
  startHarness,
} from "../helpers/gateway-harness.js";

/** The agent sees generic denials; these tests check that the operator sees the truth. */
const OWN = { name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } };
const hold = (reason: string, approval?: string) => ({
  name: "hold_payment",
  arguments: { customer_id: "CUS-00482", transaction_id: "TX-100231", reason },
  ...(approval === undefined ? {} : { _meta: { "aegis/approval": approval } }),
});
const LIST = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';

async function withGateway(options: HarnessOptions, body: (h: Harness) => Promise<void>): Promise<void> {
  const h = await startHarness("clean", options);
  try {
    await body(h);
  } finally {
    vi.restoreAllMocks();
    await h.close();
  }
}

const jti = (token: string) => (JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8")) as { jti: string }).jti;

const muteStderr = () => vi.spyOn(console, "error").mockImplementation(() => undefined);

describe("what the gateway audits", () => {
  it("an allowed read: forwarded first, then allowed with what DLP found", () =>
    withGateway({}, async (h) => {
      const token = await h.mint();
      const result = await (await h.connectAgent(token)).callTool(OWN);
      expect(result.isError).not.toBe(true);
      const who = { analyst: "AN-0107", case: "CUS-00482", token: jti(token), tool: "get_customer_profile", tag: "READ_PII" };
      const events = auditEvents(h);
      expect(events).toMatchObject([
        { level: "info", event: "call.forwarding", fields: { ...who, args: OWN.arguments } },
        { level: "info", event: "call.allowed", fields: { ...who, dlp: expect.arrayContaining([{ kind: "PASSPORT", count: 1 }, { kind: "DOB", count: 1 }]) } },
      ]);
      expect(events[1]?.fields["requestId"]).toBe(events[0]?.fields["requestId"]);
    }));

  it("a denied call: the code and detail, under the reference the agent was given", () =>
    withGateway({}, async (h) => {
      const agent = await h.connectAgent(await h.mint());
      const text = resultText(await agent.callTool({ name: "nope", arguments: {} }));
      const [entry, ...rest] = auditEvents(h);
      expect(rest).toEqual([]);
      expect(entry).toMatchObject({
        level: "warn",
        event: "call.denied",
        fields: { stage: "request", code: "TOOL_NOT_TRUSTED", detail: 'tool "nope" is not in the trusted set' },
      });
      expect(text).toBe(`Denied by AegisMCP policy (TOOL_NOT_TRUSTED). Reference: ${String(entry?.fields["requestId"])}`);
    }));

  it.each([
    ["bad arguments", {}, "INVALID_ARGUMENTS", /^customer_id: /],
    ["another case", { customer_id: "CUS-00999" }, "CASE_SCOPE_VIOLATION", /^customer_id is outside the token's case$/],
  ])("%s: the detail", (_label, args, code, detail) =>
    withGateway({}, async (h) => {
      await (await h.connectAgent(await h.mint())).callTool({ name: "get_customer_profile", arguments: args });
      expect(auditEvents(h)).toMatchObject([{ event: "call.denied", fields: { code, detail: expect.stringMatching(detail) } }]);
    }));

  it("a write: parked, deduplicated, approved and executed", () =>
    withGateway({}, async (h) => {
      const agent = await h.connectAgent(await h.mint());
      const id = approvalRequestId(await agent.callTool(hold("x")));
      await agent.callTool(hold("x"));
      await agent.callTool(hold("x", await h.approve(id)));
      const events = auditEvents(h);
      expect(events.map((e) => e.event)).toEqual(["hitl.pending", "hitl.pending", "hitl.approved", "call.forwarding", "call.allowed"]);
      expect(events).toMatchObject([
        { level: "warn", fields: { approvalRequest: id, created: true, args: hold("x").arguments } },
        { level: "warn", fields: { approvalRequest: id, created: false } },
        { level: "warn", fields: { approvalRequest: id, approver: "AN-0300" } },
        { fields: { tag: "WRITE_CRITICAL" } },
        {},
      ]);
    }));

  it("a rejected approval: the reason the agent is not told", () =>
    withGateway({}, async (h) => {
      const agent = await h.connectAgent(await h.mint());
      const text = resultText(await agent.callTool(hold("x", "forged")));
      expect(text).toContain("(APPROVAL_INVALID)");
      expect(text).not.toContain("MALFORMED");
      expect(auditEvents(h)).toMatchObject([{ event: "call.denied", fields: { code: "APPROVAL_INVALID", detail: "TOKEN_MALFORMED" } }]);
    }));

  it("a full approval queue: refused, and never forwarded", () =>
    withGateway({}, async (h) => {
      const agent = await h.connectAgent(await h.mint());
      for (let i = 0; i < 5; i += 1) await agent.callTool(hold(`r${i}`));
      expect(resultText(await agent.callTool(hold("r5")))).toContain("(RATE_LIMITED)");
      expect(auditEvents(h, "hitl.queue_full")).toMatchObject([{ level: "warn", fields: { tool: "hold_payment", analyst: "AN-0107" } }]);
      expect(auditEvents(h, "call.forwarding")).toEqual([]);
    }));

  it("an upstream failure: the error for the operator, POLICY_DENIED for the agent, and the slot is freed", () => {
    const rateLimits = { ...GENEROUS_LIMITS, per_analyst: { ...GENEROUS_LIMITS.per_analyst, max_concurrent: 1 } };
    return withGateway({ rateLimits }, async (h) => {
      const agent = await h.connectAgent(await h.mint());
      const call = vi.spyOn(h.upstream, "call").mockRejectedValueOnce(new Error("db host 10.0.0.5 down"));
      const result = await agent.callTool(OWN);
      expect(result.isError).toBe(true);
      expect(resultText(result)).toContain("(POLICY_DENIED)");
      expect(resultText(result)).not.toContain("10.0.0.5");
      expect(auditEvents(h, "call.upstream_error")).toMatchObject([{ level: "error", fields: { error: "db host 10.0.0.5 down" } }]);
      call.mockRestore();
      expect((await agent.callTool(OWN)).isError).not.toBe(true);
    });
  });

  it("an unexpected failure: POLICY_DENIED, reported on stderr without stopping the gateway", () =>
    withGateway({}, async (h) => {
      const agent = await h.connectAgent(await h.mint());
      vi.spyOn(h.upstream, "get").mockImplementationOnce(() => {
        throw new Error("boom");
      });
      const stderr = muteStderr();
      expect(resultText(await agent.callTool(OWN))).toContain("(POLICY_DENIED)");
      expect(JSON.parse(String(stderr.mock.calls[0]?.[0]))).toMatchObject({
        event: "call.unhandled",
        detail: expect.stringMatching(/^[0-9a-f-]{36}: boom$/),
      });
    }));

  it("throttling: lockouts on calls and on listing", () => {
    const rateLimits = {
      ...GENEROUS_LIMITS,
      lockout: { deny_codes: ["CASE_SCOPE_VIOLATION" as const], threshold: 1, window_minutes: 1, duration_minutes: 1 },
    };
    return withGateway({ rateLimits }, async (h) => {
      const agent = await h.connectAgent(await h.mint());
      await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00999" } });
      expect(auditEvents(h, "throttle.lockout")).toMatchObject([{ level: "error", fields: { trigger: "CASE_SCOPE_VIOLATION", analyst: "AN-0107" } }]);
      await agent.callTool(OWN);
      await expect(agent.listTools()).rejects.toThrow("Rate limited. Retry after 60s.");
      expect(auditEvents(h, "throttle.denied")).toMatchObject([
        { level: "warn", fields: { reason: "LOCKED_OUT", retryAfterMs: 60_000, tool: "get_customer_profile" } },
        { level: "warn", fields: { reason: "LOCKED_OUT", method: "tools/list", analyst: "AN-0107" } },
      ]);
    });
  });

  it("authentication failures: the reason, including revocation", () =>
    withGateway({}, async (h) => {
      const token = await h.mint();
      const nowSec = Math.floor(h.clock.now() / 1000);
      revokeToken(h.revocationPath, jti(token), nowSec + 900, nowSec);
      for (const t of ["garbage", token]) {
        const response = await fetch(h.url, { method: "POST", headers: { authorization: `Bearer ${t}` }, body: LIST });
        expect(response.status).toBe(401);
        expect(response.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
        expect(await response.json()).toEqual({ error: "invalid_token" });
      }
      expect(auditEvents(h)).toMatchObject([
        { level: "warn", event: "auth.failed", fields: { reason: "MALFORMED" } },
        { level: "warn", event: "auth.failed", fields: { reason: "REVOKED", token: jti(token) } },
      ]);
    }));

  it("a pre-auth flood: 429 with a Retry-After, and which client", () => {
    const rateLimits = { ...GENEROUS_LIMITS, per_client_pre_auth: { requests_per_minute: 60, burst: 1 } };
    return withGateway({ rateLimits }, async (h) => {
      await rawCall(h.url, "x", LIST);
      const response = await fetch(h.url, { method: "POST", headers: { authorization: "Bearer x" }, body: LIST });
      expect(response.status).toBe(429);
      expect(response.headers.get("retry-after")).toBe("1");
      expect(await response.json()).toEqual({ error: "rate_limited" });
      expect(auditEvents(h, "throttle.pre_auth_denied")).toMatchObject([{ level: "warn", fields: { client: "127.0.0.1" } }]);
    });
  });
});

describe("HTTP responses", () => {
  it("errors are JSON and say nothing else", () =>
    withGateway({}, async (h) => {
      const missing = await fetch(new URL("/nope", h.url), { method: "POST" });
      expect([missing.status, missing.headers.get("content-type"), await missing.json()]).toEqual([404, "application/json", { error: "not_found" }]);
      const get = await fetch(h.url);
      expect([get.status, get.headers.get("allow"), await get.json()]).toEqual([405, "POST", { error: "method_not_allowed" }]);
    }));

  it("a crash before MCP handling is a bare 500", () =>
    withGateway({}, async (h) => {
      vi.spyOn(h.audit, "append").mockImplementationOnce(() => {
        throw new Error("secret detail");
      });
      const stderr = muteStderr();
      const res = await rawCall(h.url, "garbage", LIST);
      expect(res.status).toBe(500);
      expect(JSON.parse(res.text)).toEqual({ error: "internal_error" });
      expect(String(stderr.mock.calls[0]?.[0])).toContain("http.unhandled");
    }));

  it("an oversized body is refused", () =>
    withGateway({}, async (h) => {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { pad: "x".repeat(65 * 1024) } });
      expect((await rawCall(h.url, await h.mint(), body)).status).toBe(413);
    }));

  it("replies are plain JSON, not an event stream", () =>
    withGateway({}, async (h) => {
      const res = await rawCall(h.url, await h.mint(), LIST);
      expect(JSON.parse(res.text)).toHaveProperty("result.tools");
    }));
});

describe("loggers", () => {
  it("teeLogger runs every logger, then throws the first failure", () => {
    const first = new Error("first");
    const ran: string[] = [];
    const failing = (error: Error) => () => {
      ran.push(error.message);
      throw error;
    };
    expect(() => teeLogger(failing(first), failing(new Error("second")))("info", "e")).toThrow(first);
    expect(ran).toEqual(["first", "second"]);
    expect(() => teeLogger(() => undefined)("info", "e")).not.toThrow();
  });

  it("emergencyLog writes one JSON line to stderr", () => {
    const stderr = muteStderr();
    emergencyLog("e", "d");
    expect(JSON.parse(String(stderr.mock.calls[0]?.[0]))).toEqual({ ts: expect.any(String), level: "error", event: "e", detail: "d" });
    vi.restoreAllMocks();
  });
});
