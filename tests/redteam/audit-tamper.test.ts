import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type AuditEntry, seal } from "../../src/audit/chain.js";
import { AuditLog } from "../../src/audit/logger.js";
import { signCheckpoint } from "../../src/audit/signer.js";
import { verifyAuditLog } from "../../src/audit/verify.js";

/**
 * The insider: has write access to the log files, but not the audit-signer
 * private key (in production that key sits in a KMS or HSM).
 */
let dir: string;
let logText: string;
let cpText: string;
let keys: Awaited<ReturnType<typeof generateKeyPair>>;

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "aegis-tamper-"));
  keys = await generateKeyPair("EdDSA");
  const log = AuditLog.open({
    logPath: join(dir, "audit.jsonl"),
    checkpointPath: join(dir, "cp.jsonl"),
    signerPrivateKey: keys.privateKey,
    signerPublicKey: keys.publicKey,
    checkpointEvery: 4,
  });
  for (let i = 1; i <= 8; i += 1) {
    log.append(i === 5 ? "warn" : "info", i === 5 ? "hitl.approved" : "call.allowed", { analyst: "AN-0107", n: i });
  }
  log.close();
  logText = readFileSync(join(dir, "audit.jsonl"), "utf8");
  cpText = readFileSync(join(dir, "cp.jsonl"), "utf8");
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const entries = (): AuditEntry[] => logText.trim().split("\n").map((l) => JSON.parse(l) as AuditEntry);
const join_ = (list: readonly AuditEntry[]) => `${list.map((e) => JSON.stringify(e)).join("\n")}\n`;
const verify = (log: string, cp = cpText) => verifyAuditLog(log, cp, keys.publicKey);

describe("red team: audit log tampering (repudiation)", () => {
  it("the untouched log verifies", () => {
    expect(verify(logText)).toMatchObject({ ok: true, entries: 8, checkpoints: 2 });
  });

  it("editing one field breaks that entry's hash", () => {
    const list = entries();
    const edited = list.map((e) => (e.seq === 5 ? { ...e, fields: { ...e.fields, analyst: "AN-0999" } } : e));
    expect(verify(join_(edited)).failures[0]).toEqual({ kind: "BAD_HASH", seq: 5 });
  });

  it("editing a field and recomputing its hash breaks the next link", () => {
    const list = entries();
    const edited = list.map((e) => (e.seq === 5 ? seal({ ...e, fields: { ...e.fields, analyst: "AN-0999" } }) : e));
    expect(verify(join_(edited)).failures[0]).toEqual({ kind: "BROKEN_LINK", seq: 6 });
  });

  it("deleting an entry from the middle is a sequence gap", () => {
    expect(verify(join_(entries().filter((e) => e.seq !== 5))).failures[0]).toMatchObject({ kind: "SEQ_GAP", expected: 5, found: 6 });
  });

  it("reordering entries is detected", () => {
    const list = entries();
    const swapped = [...list.slice(0, 4), list[5], list[4], ...list.slice(6)].filter((e): e is AuditEntry => e !== undefined);
    expect(verify(join_(swapped)).ok).toBe(false);
  });

  it("cutting entries off the end is caught by a signed checkpoint", () => {
    expect(verify(join_(entries().slice(0, 6))).failures).toContainEqual({ kind: "TRUNCATED", checkpointSeq: 8, entries: 6 });
  });

  it("rewriting the whole chain with fresh hashes fails against the checkpoints", () => {
    let prev = "0".repeat(64);
    const rewritten = entries()
      .filter((e) => e.seq !== 2)
      .map((e, i) => {
        const sealed = seal({ ...e, seq: i + 1, prevHash: prev });
        prev = sealed.hash;
        return sealed;
      });
    const report = verify(join_(rewritten));
    expect(report.failures.map((f) => f.kind)).toEqual(expect.arrayContaining(["CHECKPOINT_MISMATCH"]));
  });

  it("forging a checkpoint without the audit-signer key fails", async () => {
    const attacker = await generateKeyPair("EdDSA");
    const list = entries().slice(0, 6);
    const forged = signCheckpoint(attacker.privateKey, { seq: 6, hash: list[5]?.hash ?? "", ts: "2026-12-11T00:00:00.000Z" });
    const report = verify(join_(list), `${JSON.stringify(forged)}\n`);
    expect(report.failures).toContainEqual({ kind: "BAD_SIGNATURE", checkpointSeq: 6 });
  });

  it("deleting the checkpoint file too leaves only the chain (documented gap)", () => {
    const report = verify(join_(entries().slice(0, 6)), "");
    expect(report).toMatchObject({ ok: true, checkpointedSeq: 0 });
  });
});
