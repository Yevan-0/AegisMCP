import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { RevocationList, revokeToken } from "../../src/authz/revocation.js";
import { type ApprovalClaims, signApproval, verifyApprovalToken } from "../../src/hitl/approval-token.js";
import { loadPendingForApproval, PendingFileError, renderForApprover, sanitizeForTerminal } from "../../src/hitl/approver.js";
import { computeArgsHash } from "../../src/hitl/args-hash.js";
import { checkApprovalBinding } from "../../src/hitl/binding.js";
import { NonceStore } from "../../src/hitl/nonce-store.js";
import { ApprovalQueue, FileApprovalMirror, type PendingApproval } from "../../src/hitl/queue.js";

const NOW = Date.UTC(2026, 11, 11);
const SETTINGS = { audience: "aegis-gateway", maxTtlSeconds: 300 };
const ARGS = { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "Structuring" };
const HASH = computeArgsHash("hold_payment", ARGS);
const BINDING = {
  requestId: "6f1c1f9e-3b0a-4c64-9d0e-2f1a0f3c9a11",
  toolName: "hold_payment",
  argsHash: HASH,
  requestingAnalystId: "AN-0107",
  caseId: "CUS-00482",
};

describe("computeArgsHash", () => {
  it("ignores key order and binds the tool name", () => {
    expect(computeArgsHash("hold_payment", { reason: "Structuring", transaction_id: "TX-100231", customer_id: "CUS-00482" })).toBe(HASH);
    expect(computeArgsHash("resolve_alert", ARGS)).not.toBe(HASH);
    expect(computeArgsHash("hold_payment", { ...ARGS, transaction_id: "TX-100232" })).not.toBe(HASH);
  });
});

describe("approval tokens", () => {
  it("round-trips the binding", async () => {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA");
    const token = await signApproval(privateKey, BINDING, "AN-0300", SETTINGS, NOW);
    const result = await verifyApprovalToken(token, publicKey, SETTINGS, NOW);
    expect(result).toMatchObject({ ok: true, claims: { ...BINDING, approverId: "AN-0300" } });
  });

  it("rejects a token signed by another key (for example the agent issuer)", async () => {
    const approver = await generateKeyPair("EdDSA");
    const issuer = await generateKeyPair("EdDSA");
    const token = await signApproval(issuer.privateKey, BINDING, "AN-0300", SETTINGS, NOW);
    expect(await verifyApprovalToken(token, approver.publicKey, SETTINGS, NOW)).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
  });

  it("rejects an expired token", async () => {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA");
    const token = await signApproval(privateKey, BINDING, "AN-0300", SETTINGS, NOW);
    expect(await verifyApprovalToken(token, publicKey, SETTINGS, NOW + 306_000)).toEqual({ ok: false, reason: "EXPIRED" });
  });

  it("rejects an access token (wrong typ) even under the right key", async () => {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA");
    const token = await new SignJWT({ rid: BINDING.requestId })
      .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt" })
      .setIssuer("aegis-hitl")
      .setAudience("aegis-gateway")
      .setSubject("AN-0300")
      .setIssuedAt(NOW / 1000)
      .setExpirationTime(NOW / 1000 + 60)
      .setJti("0123456789abcdef")
      .sign(privateKey);
    expect((await verifyApprovalToken(token, publicKey, SETTINGS, NOW)).ok).toBe(false);
  });

  it("rejects a lifetime longer than policy allows", async () => {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA");
    const token = await signApproval(privateKey, BINDING, "AN-0300", { ...SETTINGS, maxTtlSeconds: 3_600 }, NOW);
    expect(await verifyApprovalToken(token, publicKey, SETTINGS, NOW)).toEqual({ ok: false, reason: "TTL_TOO_LONG" });
  });
});

describe("NonceStore", () => {
  it("accepts an id once", () => {
    const store = new NonceStore(10);
    expect(store.consume("a", NOW + 1_000, NOW)).toBe(true);
    expect(store.consume("a", NOW + 1_000, NOW)).toBe(false);
  });

  it("fails closed when full of live entries, and reclaims expired ones", () => {
    const store = new NonceStore(1);
    expect(store.consume("a", NOW + 1_000, NOW)).toBe(true);
    expect(store.consume("b", NOW + 1_000, NOW)).toBe(false);
    expect(store.consume("b", NOW + 3_000, NOW + 2_000)).toBe(true);
  });
});

describe("ApprovalQueue", () => {
  const settings = { pendingTtlMs: 60_000, maxPendingPerAnalyst: 2, maxTotal: 10 };
  const call = { toolName: "hold_payment", args: ARGS, argsHash: HASH, analystId: "AN-0107", caseId: "CUS-00482" };

  it("deduplicates a repeated request and executes each request at most once", () => {
    const queue = new ApprovalQueue(settings);
    const first = queue.request(call, NOW);
    const again = queue.request(call, NOW);
    if (first.kind === "full" || again.kind === "full") throw new Error("unexpected full");
    expect(again).toMatchObject({ kind: "existing", record: { requestId: first.record.requestId } });
    expect(queue.consume(first.record.requestId)).toBe(true);
    expect(queue.consume(first.record.requestId)).toBe(false);
  });

  it("caps pending requests per analyst", () => {
    const queue = new ApprovalQueue(settings);
    queue.request({ ...call, argsHash: "1".repeat(64) }, NOW);
    queue.request({ ...call, argsHash: "2".repeat(64) }, NOW);
    expect(queue.request(call, NOW).kind).toBe("full");
    expect(queue.request({ ...call, analystId: "AN-0200" }, NOW).kind).toBe("created");
  });

  it("expires requests", () => {
    const queue = new ApprovalQueue(settings);
    const created = queue.request(call, NOW);
    if (created.kind === "full") throw new Error("unexpected full");
    expect(queue.get(created.record.requestId, NOW + 59_999)).toBeDefined();
    expect(queue.get(created.record.requestId, NOW + 60_000)).toBeUndefined();
  });
});

describe("checkApprovalBinding", () => {
  const record: PendingApproval = {
    requestId: BINDING.requestId,
    toolName: "hold_payment",
    args: ARGS,
    argsHash: HASH,
    analystId: "AN-0107",
    caseId: "CUS-00482",
    createdAtMs: NOW,
    expiresAtMs: NOW + 60_000,
  };
  const claims: ApprovalClaims = { ...BINDING, approverId: "AN-0300", tokenId: "j".repeat(16), expiresAtMs: NOW + 300_000 };
  const current = { toolName: "hold_payment", argsHash: HASH, analystId: "AN-0107", caseId: "CUS-00482" };
  const check = (over: Partial<Parameters<typeof checkApprovalBinding>[0]>) =>
    checkApprovalBinding({ claims, record, current, requireDistinctApprover: true, ...over });

  it.each([
    ["matching approval", {}, undefined],
    ["no pending record", { record: undefined }, "UNKNOWN_REQUEST"],
    ["changed arguments", { current: { ...current, argsHash: "0".repeat(64) } }, "ARGS_MISMATCH"],
    ["another tool", { current: { ...current, toolName: "resolve_alert" } }, "TOOL_MISMATCH"],
    ["another analyst's request", { current: { ...current, analystId: "AN-0200" } }, "REQUESTER_MISMATCH"],
    ["self-approval", { claims: { ...claims, approverId: "AN-0107" } }, "SELF_APPROVAL"],
  ])("%s", (_label, over, reason) => {
    expect(check(over)).toEqual(reason === undefined ? { ok: true } : { ok: false, reason });
  });
});

describe("approver view", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "aegis-approvals-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const write = () => {
    const queue = new ApprovalQueue({ pendingTtlMs: 60_000, maxPendingPerAnalyst: 5, maxTotal: 10 }, new FileApprovalMirror(dir));
    const created = queue.request({ toolName: "hold_payment", args: ARGS, argsHash: HASH, analystId: "AN-0107", caseId: "CUS-00482" }, NOW);
    if (created.kind === "full") throw new Error("unexpected full");
    return created.record.requestId;
  };

  it("loads a pending file whose arguments match their hash", () => {
    const id = write();
    expect(loadPendingForApproval(dir, id).argsHash).toBe(HASH);
  });

  it("refuses a file edited to show different arguments", () => {
    const id = write();
    const path = join(dir, `${id}.json`);
    writeFileSync(path, readFileSync(path, "utf8").replace("TX-100231", "TX-100232"));
    expect(() => loadPendingForApproval(dir, id)).toThrow(PendingFileError);
  });

  it("refuses a request id that is not a UUID (no path traversal)", () => {
    expect(() => loadPendingForApproval(dir, "../../keys/hitl-approver.key")).toThrow(/UUID/);
  });

  it("neutralises terminal escapes and bidi overrides in agent text", () => {
    expect(sanitizeForTerminal("ok\u001b[2K\u001b[1Afake‮evil")).toBe("ok�[2K�[1Afake�evil");
    const view = renderForApprover({ ...loadPendingForApproval(dir, write()), args: { reason: "a\u001b[31mb" } }, NOW);
    expect(view).not.toContain("\u001b");
  });
});

describe("RevocationList", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "aegis-revoked-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("revokes listed ids and keeps the rest", () => {
    const path = join(dir, "revoked.json");
    const list = new RevocationList(path);
    expect(list.isRevoked("abc")).toBe(false);
    revokeToken(path, "abc", 2_000, 1_000);
    expect(list.isRevoked("abc")).toBe(true);
    expect(list.isRevoked("def")).toBe(false);
  });

  it("fails closed on a corrupt file", () => {
    const path = join(dir, "revoked.json");
    writeFileSync(path, "{not json");
    expect(new RevocationList(path).isRevoked("anything")).toBe(true);
  });
});
