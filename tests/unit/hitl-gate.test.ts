import { generateKeyPair } from "jose";
import { describe, expect, it } from "vitest";
import type { AgentClaims } from "../../src/authz/agent-jwt.js";
import { signApproval } from "../../src/hitl/approval-token.js";
import { computeArgsHash } from "../../src/hitl/args-hash.js";
import { approvalTokenFrom, HitlGate } from "../../src/hitl/gate.js";
import { NonceStore } from "../../src/hitl/nonce-store.js";
import { ApprovalQueue } from "../../src/hitl/queue.js";

const NOW = Date.UTC(2026, 11, 11);
const SETTINGS = { audience: "aegis-gateway", maxTtlSeconds: 300 };
const ARGS = { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "Structuring" };
const CLAIMS: AgentClaims = { analystId: "AN-0107", allowedCaseId: "CUS-00482", tokenId: "t".repeat(16), issuedAt: 0, expiresAt: 0 };

async function setup(over: { queue?: ApprovalQueue; nonces?: NonceStore } = {}) {
  const keys = await generateKeyPair("EdDSA");
  const queue = over.queue ?? new ApprovalQueue({ pendingTtlMs: 60_000, maxPendingPerAnalyst: 1, maxTotal: 10 });
  const nonces = over.nonces ?? new NonceStore(10);
  const gate = new HitlGate({ queue, nonces, approverPublicKey: keys.publicKey, settings: SETTINGS, requireDistinctApprover: true, now: () => NOW });
  const evaluate = (approvalToken?: string, args: Record<string, unknown> = ARGS) =>
    gate.evaluate({ toolName: "hold_payment", args, claims: CLAIMS, approvalToken });
  const park = async () => {
    const outcome = await evaluate();
    if (outcome.kind !== "pending") throw new Error(`expected pending, got ${outcome.kind}`);
    return outcome.requestId;
  };
  const approve = (requestId: string) =>
    signApproval(
      keys.privateKey,
      { requestId, toolName: "hold_payment", argsHash: computeArgsHash("hold_payment", ARGS), requestingAnalystId: "AN-0107", caseId: "CUS-00482" },
      "AN-0300",
      SETTINGS,
      NOW,
    );
  return { evaluate, park, approve };
}

describe("HitlGate", () => {
  it("parks a call once, then points back at the same request", async () => {
    const { evaluate, park } = await setup();
    const first = await evaluate();
    expect(first).toEqual({ kind: "pending", requestId: expect.any(String), created: true });
    expect(first).toMatchObject({ requestId: await park() });
    expect(await evaluate()).toMatchObject({ kind: "pending", created: false });
  });

  it("refuses to park when the queue is full", async () => {
    const { evaluate, park } = await setup();
    await park();
    expect(await evaluate(undefined, { ...ARGS, reason: "another" })).toEqual({ kind: "queue_full" });
  });

  it("executes an approved call and reports who approved it", async () => {
    const { evaluate, park, approve } = await setup();
    const requestId = await park();
    expect(await evaluate(await approve(requestId))).toEqual({ kind: "execute", requestId, approverId: "AN-0300" });
  });

  it("says why it refused a token", async () => {
    const { evaluate, approve } = await setup();
    expect(await evaluate("")).toEqual({ kind: "rejected", reason: "TOKEN_MALFORMED" });
    const unknown = await approve("6f1c1f9e-3b0a-4c64-9d0e-2f1a0f3c9a11");
    expect(await evaluate(unknown)).toEqual({ kind: "rejected", reason: "UNKNOWN_REQUEST" });
  });

  // Replay is stopped by three overlapping layers. End to end, any two hide the loss of the third,
  // so each is tested here on its own.
  describe("each replay layer holds on its own", () => {
    it("a token seen before is named as a replay", async () => {
      const { evaluate, park, approve } = await setup();
      const token = await approve(await park());
      await evaluate(token);
      expect(await evaluate(token)).toEqual({ kind: "rejected", reason: "REPLAYED" });
    });

    it("the nonce: a token that cannot be consumed does not execute", async () => {
      class Refusing extends NonceStore {
        override consume(): boolean {
          return false;
        }
      }
      const { evaluate, park, approve } = await setup({ nonces: new Refusing(10) });
      expect(await evaluate(await approve(await park()))).toEqual({ kind: "rejected", reason: "REPLAYED" });
    });

    it("the queue: a request already taken does not execute", async () => {
      class Taken extends ApprovalQueue {
        override consume(): boolean {
          return false;
        }
      }
      const queue = new Taken({ pendingTtlMs: 60_000, maxPendingPerAnalyst: 1, maxTotal: 10 });
      const { evaluate, park, approve } = await setup({ queue });
      expect(await evaluate(await approve(await park()))).toEqual({ kind: "rejected", reason: "UNKNOWN_REQUEST" });
    });

    it("the nonce is kept until the token's own expiry", async () => {
      const seen: number[] = [];
      class Recording extends NonceStore {
        override consume(id: string, expiresAtMs: number, now: number): boolean {
          seen.push(expiresAtMs);
          return super.consume(id, expiresAtMs, now);
        }
      }
      const { evaluate, park, approve } = await setup({ nonces: new Recording(10) });
      await evaluate(await approve(await park()));
      expect(seen).toEqual([NOW + 300_000]);
    });
  });
});

describe("approvalTokenFrom", () => {
  it.each([
    ["no _meta", undefined, undefined],
    ["null", null, undefined],
    ["a string", "aegis/approval", undefined],
    ["_meta without the key", { progressToken: 1 }, undefined],
    ["an inherited key", Object.create({ "aegis/approval": "t" }) as unknown, undefined],
    ["a token", { "aegis/approval": "t" }, "t"],
    // Present but not a string: an invalid token, never "no token".
    ["a number", { "aegis/approval": 7 }, ""],
    ["a null token", { "aegis/approval": null }, ""],
  ])("%s", (_label, meta, expected) => {
    expect(approvalTokenFrom(meta)).toBe(expected);
  });
});
