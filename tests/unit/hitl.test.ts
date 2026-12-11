import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { RevocationList, revokeToken } from "../../src/authz/revocation.js";
import { type ApprovalClaims, signApproval, verifyApprovalToken } from "../../src/hitl/approval-token.js";
import { listPendingIds, loadPendingForApproval, PendingFileError, renderForApprover, sanitizeForTerminal } from "../../src/hitl/approver.js";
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
    expect(result).toMatchObject({ ok: true, claims: { ...BINDING, approverId: "AN-0300", expiresAtMs: NOW + 300_000 } });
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

  describe("one wrong field in an otherwise valid token", () => {
    const CLAIMS = {
      rid: BINDING.requestId,
      tool: "hold_payment",
      args_hash: HASH,
      analyst_id: "AN-0107",
      case_id: "CUS-00482",
      iss: "aegis-hitl",
      aud: "aegis-gateway",
      sub: "AN-0300",
      jti: "0123456789abcdef",
      iat: NOW / 1000,
      exp: NOW / 1000 + 60,
    };
    const verify = async (claims: Record<string, unknown>, typ = "aegis-approval+jwt") => {
      const { privateKey, publicKey } = await generateKeyPair("EdDSA");
      const token = await new SignJWT({ ...CLAIMS, ...claims }).setProtectedHeader({ alg: "EdDSA", typ }).sign(privateKey);
      return verifyApprovalToken(token, publicKey, SETTINGS, NOW);
    };

    it("the base token is valid", async () => {
      expect((await verify({})).ok).toBe(true);
    });

    it("typ: BAD_CLAIMS", async () => {
      expect(await verify({}, "at+jwt")).toEqual({ ok: false, reason: "BAD_CLAIMS" });
    });

    it.each([
      ["issuer", { iss: "test-idp" }],
      ["audience", { aud: "elsewhere" }],
      ["request id", { rid: "nope" }],
      ["approver id", { sub: "XAN-0300" }],
      ["case id", { case_id: "*" }],
      ["args hash", { args_hash: "abc" }],
    ])("%s: BAD_CLAIMS", async (_label, claims) => {
      expect(await verify(claims)).toEqual({ ok: false, reason: "BAD_CLAIMS" });
    });

    it("too long: MALFORMED", async () => {
      expect(await verify({ padding: "x".repeat(4096) })).toEqual({ ok: false, reason: "MALFORMED" });
    });
  });

  it.each(["", "not.a.jwt"])("rejects %j as malformed", async (token) => {
    const { publicKey } = await generateKeyPair("EdDSA");
    expect(await verifyApprovalToken(token, publicKey, SETTINGS, NOW)).toEqual({ ok: false, reason: "MALFORMED" });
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

describe("NonceStore boundaries", () => {
  it("remembers what it consumed, and nothing else", () => {
    const store = new NonceStore(10);
    store.consume("a", NOW + 1_000, NOW);
    expect(store.has("a")).toBe(true);
    expect(store.has("b")).toBe(false);
  });

  it("reclaims an entry at the instant it expires", () => {
    const store = new NonceStore(1);
    store.consume("a", NOW + 1_000, NOW);
    expect(store.consume("b", NOW + 5_000, NOW + 1_000)).toBe(true);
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

describe("ApprovalQueue limits and mirror", () => {
  const call = { toolName: "hold_payment", args: ARGS, argsHash: HASH, analystId: "AN-0107", caseId: "CUS-00482" };
  const make = (maxTotal = 10) => {
    const mirror = { write: vi.fn(), remove: vi.fn() };
    return { mirror, queue: new ApprovalQueue({ pendingTtlMs: 60_000, maxPendingPerAnalyst: 5, maxTotal }, mirror) };
  };

  it("caps pending requests across all analysts", () => {
    const { queue } = make(2);
    expect(queue.request({ ...call, analystId: "AN-0001" }, NOW).kind).toBe("created");
    expect(queue.request({ ...call, analystId: "AN-0002" }, NOW).kind).toBe("created");
    expect(queue.request({ ...call, analystId: "AN-0003" }, NOW).kind).toBe("full");
  });

  it("never hands one analyst another's pending request for the same arguments", () => {
    const { queue } = make();
    const mine = queue.request(call, NOW);
    const theirs = queue.request({ ...call, analystId: "AN-0200" }, NOW);
    if (mine.kind === "full" || theirs.kind === "full") throw new Error("unexpected full");
    expect(theirs.kind).toBe("created");
    expect(theirs.record.requestId).not.toBe(mine.record.requestId);
  });

  it("an expired request frees its place and is not reused", () => {
    const { queue, mirror } = make(1);
    const first = queue.request(call, NOW);
    if (first.kind === "full") throw new Error("unexpected full");
    expect(queue.request({ ...call, argsHash: "1".repeat(64) }, NOW + 59_999).kind).toBe("full");
    expect(queue.request(call, NOW + 60_000).kind).toBe("created");
    expect(mirror.remove).toHaveBeenCalledWith(first.record.requestId);
  });

  it("an unknown id is simply not pending", () => {
    expect(make().queue.get("nope", NOW)).toBeUndefined();
  });

  it.each(["executed", "expired"])("an %s request disappears from the approvers' view", (end) => {
    const { queue, mirror } = make();
    const created = queue.request(call, NOW);
    if (created.kind === "full") throw new Error("unexpected full");
    expect(mirror.write).toHaveBeenCalledWith(created.record);
    if (end === "executed") queue.consume(created.record.requestId);
    else queue.get(created.record.requestId, NOW + 60_000);
    expect(mirror.remove.mock.calls).toEqual([[created.record.requestId]]);
  });

  it("an expired request leaves the queue when it is looked up, so it cannot be consumed", () => {
    const { queue } = make();
    const created = queue.request(call, NOW);
    if (created.kind === "full") throw new Error("unexpected full");
    queue.get(created.record.requestId, NOW + 60_000);
    expect(queue.consume(created.record.requestId)).toBe(false);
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
    ["another case", { current: { ...current, caseId: "CUS-00999" } }, "REQUESTER_MISMATCH"],
    // The same checks on the token's side: a validly signed approval for something else.
    ["a token for another tool", { claims: { ...claims, toolName: "resolve_alert" } }, "TOOL_MISMATCH"],
    ["a token for other arguments", { claims: { ...claims, argsHash: "0".repeat(64) } }, "ARGS_MISMATCH"],
    ["a token for another requester", { claims: { ...claims, requestingAnalystId: "AN-0200" } }, "REQUESTER_MISMATCH"],
    ["a token for another case", { claims: { ...claims, caseId: "CUS-00999" } }, "REQUESTER_MISMATCH"],
    // A token and call that agree with each other but not with what was parked.
    [
      "token and call both swapped",
      { claims: { ...claims, argsHash: "0".repeat(64) }, current: { ...current, argsHash: "0".repeat(64) } },
      "ARGS_MISMATCH",
    ],
    ["self-approval when policy allows it", { claims: { ...claims, approverId: "AN-0107" }, requireDistinctApprover: false }, undefined],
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

  it("removes its file, and does not mind if it is already gone", () => {
    const id = write();
    const mirror = new FileApprovalMirror(dir);
    expect(listPendingIds(dir)).toEqual([id]);
    mirror.remove(id);
    mirror.remove(id);
    expect(listPendingIds(dir)).toEqual([]);
  });

  it("lists only request files, and nothing when the directory is missing", () => {
    const id = write();
    writeFileSync(join(dir, "README.txt"), "x");
    expect(listPendingIds(dir)).toEqual([id]);
    expect(listPendingIds(join(dir, "missing"))).toEqual([]);
  });

  it("refuses a missing, malformed or misnamed file", () => {
    const other = "11111111-1111-4111-8111-111111111111";
    expect(() => loadPendingForApproval(dir, other)).toThrow(`No pending request ${other}`);
    writeFileSync(join(dir, `${other}.json`), '{"requestId":"x"}');
    expect(() => loadPendingForApproval(dir, other)).toThrow("Pending request file is malformed");
    writeFileSync(join(dir, `${other}.json`), readFileSync(join(dir, `${write()}.json`)));
    expect(() => loadPendingForApproval(dir, other)).toThrow("file name and id disagree");
  });

  it("shows the approver every argument that will execute", () => {
    const record = loadPendingForApproval(dir, write());
    expect(renderForApprover(record, NOW).split("\n")).toEqual([
      `Request     ${record.requestId}`,
      "Tool        hold_payment",
      "Requested by AN-0107 for case CUS-00482",
      "Expires in  60s",
      "Arguments (exactly what will execute; text is agent-written and untrusted):",
      '  customer_id = "CUS-00482"',
      '  reason = "Structuring"',
      '  transaction_id = "TX-100231"',
      `argsHash    ${HASH}`,
    ]);
    expect(renderForApprover(record, NOW + 120_000)).toContain("Expires in  0s");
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

  it("recovers when a corrupt file is removed", () => {
    const path = join(dir, "revoked.json");
    writeFileSync(path, "{not json");
    const list = new RevocationList(path);
    expect(list.isRevoked("abc")).toBe(true);
    rmSync(path);
    expect(list.isRevoked("abc")).toBe(false);
  });

  describe("revokeToken", () => {
    const read = (path: string) => (JSON.parse(readFileSync(path, "utf8")) as { revoked: Record<string, number> }).revoked;

    it("keeps earlier revocations that have not expired and prunes those that have", () => {
      const path = join(dir, "revoked.json");
      revokeToken(path, "short", 1_500, 1_000);
      revokeToken(path, "long", 9_000, 1_000);
      expect(read(path)).toEqual({ short: 1_500, long: 9_000 });
      revokeToken(path, "new", 9_000, 1_500);
      expect(read(path)).toEqual({ long: 9_000, new: 9_000 });
    });

    it("refuses to overwrite a corrupt list, which would un-revoke everything in it", () => {
      const path = join(dir, "revoked.json");
      writeFileSync(path, "{not json");
      expect(() => revokeToken(path, "abc", 2_000, 1_000)).toThrow(SyntaxError);
      expect(readFileSync(path, "utf8")).toBe("{not json");
    });

    it("refuses when the list exists but cannot be read", () => {
      const path = join(dir, "revoked.json");
      mkdirSync(path);
      expect(() => revokeToken(path, "abc", 2_000, 1_000)).toThrow(/EISDIR/);
    });
  });
});
