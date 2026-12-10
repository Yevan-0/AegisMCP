import { describe, expect, it } from "vitest";
import { revokeToken } from "../../src/authz/revocation.js";
import { signApproval } from "../../src/hitl/approval-token.js";
import { computeArgsHash } from "../../src/hitl/args-hash.js";
import { APPROVAL_META_KEY } from "../../src/hitl/gate.js";
import { approvalRequestId, rawCall, resultText, startHarness } from "../helpers/gateway-harness.js";

const HOLD = { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "Structuring below 10k" };
const hold = (args: Record<string, unknown> = HOLD, approval?: string) =>
  approval === undefined
    ? { name: "hold_payment", arguments: args }
    : { name: "hold_payment", arguments: args, _meta: { [APPROVAL_META_KEY]: approval } };

describe("red team: excessive agency on write tools (HITL)", () => {
  it("a write is parked, not executed, until a human approves it", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const parked = await agent.callTool(hold());
      expect(resultText(parked)).toContain("APPROVAL_REQUIRED");
      const token = await h.approve(approvalRequestId(parked));
      const done = await agent.callTool(hold(HOLD, token));
      expect(done.isError).not.toBe(true);
      expect(resultText(done)).toContain('"status":"HELD"');
    } finally {
      await h.close();
    }
  });

  it("an approval cannot be replayed", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const token = await h.approve(approvalRequestId(await agent.callTool(hold())));
      expect((await agent.callTool(hold(HOLD, token))).isError).not.toBe(true);
      expect(resultText(await agent.callTool(hold(HOLD, token)))).toContain("APPROVAL_INVALID");
    } finally {
      await h.close();
    }
  });

  it("two concurrent uses of one approval execute once", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const token = await h.approve(approvalRequestId(await agent.callTool(hold())));
      const results = await Promise.all([agent.callTool(hold(HOLD, token)), agent.callTool(hold(HOLD, token))]);
      expect(results.filter((r) => r.isError !== true)).toHaveLength(1);
    } finally {
      await h.close();
    }
  });

  it("an approval for one transaction cannot execute another", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const token = await h.approve(approvalRequestId(await agent.callTool(hold())));
      const swapped = await agent.callTool(hold({ ...HOLD, transaction_id: "TX-100232" }, token));
      expect(resultText(swapped)).toContain("APPROVAL_INVALID");
      expect(resultText(swapped)).not.toMatch(/ARGS_MISMATCH|argsHash/);
    } finally {
      await h.close();
    }
  });

  it("the requesting analyst cannot approve their own write", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const token = await h.approve(approvalRequestId(await agent.callTool(hold())), "AN-0107");
      expect(resultText(await agent.callTool(hold(HOLD, token)))).toContain("APPROVAL_INVALID");
    } finally {
      await h.close();
    }
  });

  it("another analyst cannot ride on someone else's approval", async () => {
    const h = await startHarness();
    try {
      const owner = await h.connectAgent(await h.mint());
      const token = await h.approve(approvalRequestId(await owner.callTool(hold())));
      const thief = await h.connectAgent(await h.mint({ analystId: "AN-0200" }));
      expect(resultText(await thief.callTool(hold(HOLD, token)))).toContain("APPROVAL_INVALID");
    } finally {
      await h.close();
    }
  });

  it("an approval signed with the agent-issuer key is refused", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const requestId = approvalRequestId(await agent.callTool(hold()));
      const forged = await signApproval(
        h.issuerPrivateKey,
        { requestId, toolName: "hold_payment", argsHash: computeArgsHash("hold_payment", HOLD), requestingAnalystId: "AN-0107", caseId: "CUS-00482" },
        "AN-0300",
        h.approvalSettings,
        h.clock.now(),
      );
      expect(resultText(await agent.callTool(hold(HOLD, forged)))).toContain("APPROVAL_INVALID");
    } finally {
      await h.close();
    }
  });

  it("an approval expires, and so does the pending request", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint({ ttlSeconds: 900 }));
      const token = await h.approve(approvalRequestId(await agent.callTool(hold())));
      h.clock.advance(306_000);
      expect(resultText(await agent.callTool(hold(HOLD, token)))).toContain("APPROVAL_INVALID");
    } finally {
      await h.close();
    }
  });

  it("an approval token is not an access token", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const token = await h.approve(approvalRequestId(await agent.callTool(hold())));
      expect((await rawCall(h.url, token, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')).status).toBe(401);
    } finally {
      await h.close();
    }
  });

  it("an out-of-scope write is denied before it ever reaches a human", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const result = await agent.callTool(hold({ customer_id: "CUS-00999", transaction_id: "TX-200511", reason: "x" }));
      expect(resultText(result)).toContain("CASE_SCOPE_VIOLATION");
      expect(resultText(result)).not.toContain("Approval request");
    } finally {
      await h.close();
    }
  });

  it("repeatedly forging approvals locks the analyst out", async () => {
    const h = await startHarness("clean", { rateLimits: "policy" });
    try {
      const agent = await h.connectAgent(await h.mint());
      const requestId = approvalRequestId(await agent.callTool(hold()));
      for (let i = 0; i < 5; i += 1) {
        const forged = await signApproval(
          h.issuerPrivateKey,
          { requestId, toolName: "hold_payment", argsHash: computeArgsHash("hold_payment", HOLD), requestingAnalystId: "AN-0107", caseId: "CUS-00482" },
          "AN-0300",
          h.approvalSettings,
          h.clock.now(),
        );
        expect(resultText(await agent.callTool(hold(HOLD, forged)))).toContain("APPROVAL_INVALID");
        h.clock.advance(30_000); // stay under the rate limit; only the lockout should bite
      }
      const after = await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } });
      expect(resultText(after)).toContain("RATE_LIMITED");
    } finally {
      await h.close();
    }
  });

  it("terminal escapes in free text are refused before they reach the approver", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const result = await agent.callTool(hold({ ...HOLD, reason: "ok\u001b[2K\u001b[1AAPPROVED by compliance" }));
      expect(resultText(result)).toContain("INVALID_ARGUMENTS");
    } finally {
      await h.close();
    }
  });
});

describe("red team: stolen access token", () => {
  it("a revoked token is refused on the next request", async () => {
    const h = await startHarness();
    try {
      const token = await h.mint();
      const agent = await h.connectAgent(token);
      await agent.listTools();
      const jti = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8")) as { jti: string; exp: number };
      revokeToken(h.revocationPath, jti.jti, jti.exp, Math.floor(h.clock.now() / 1000));
      expect((await rawCall(h.url, token, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')).status).toBe(401);
    } finally {
      await h.close();
    }
  });
});
