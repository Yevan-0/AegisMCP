import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { entryHash, GENESIS_HASH } from "../../src/audit/chain.js";
import { AuditLog, AuditWriteError } from "../../src/audit/logger.js";
import { verifyAuditLog } from "../../src/audit/verify.js";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "aegis-audit-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

async function openLog(checkpointEvery = 3) {
  const keys = await generateKeyPair("EdDSA");
  const paths = { logPath: join(dir, "audit.jsonl"), checkpointPath: join(dir, "cp.jsonl") };
  const open = () => AuditLog.open({ ...paths, signerPrivateKey: keys.privateKey, signerPublicKey: keys.publicKey, checkpointEvery });
  const verify = () => verifyAuditLog(readFileSync(paths.logPath, "utf8"), readFileSync(paths.checkpointPath, "utf8"), keys.publicKey);
  return { keys, paths, open, verify };
}

describe("AuditLog", () => {
  it("chains entries from the genesis hash and verifies", async () => {
    const { open, verify, paths } = await openLog();
    const log = open();
    for (let i = 0; i < 5; i += 1) log.append("info", "call.allowed", { n: i });
    log.close();
    const first = JSON.parse(readFileSync(paths.logPath, "utf8").split("\n")[0] ?? "") as { prevHash: string; hash: string };
    expect(first.prevHash).toBe(GENESIS_HASH);
    expect(verify()).toMatchObject({ ok: true, entries: 5, checkpoints: 2, checkpointedSeq: 5 });
  });

  it("redacts PII before hashing or writing", async () => {
    const { open, paths } = await openLog();
    const log = open();
    const findings = log.append("warn", "hitl.pending", { args: { reason: "pay GB82WEST12345698765432", passport: "533401927" } });
    log.close();
    const text = readFileSync(paths.logPath, "utf8");
    expect(text).not.toMatch(/GB82WEST|533401927/);
    expect(text).toContain("[IBAN]");
    expect(findings).toEqual({ IBAN: 1, PASSPORT: 1 });
  });

  it("continues the chain after a restart", async () => {
    const { open, verify } = await openLog();
    const first = open();
    first.append("info", "a");
    first.close();
    const second = open();
    second.append("info", "b");
    expect(second.head.seq).toBe(2);
    second.close();
    expect(verify()).toMatchObject({ ok: true, entries: 2 });
  });

  it("refuses to open a log that fails verification", async () => {
    const { open, paths } = await openLog();
    const log = open();
    log.append("info", "a", { analyst: "AN-0107" });
    log.close();
    writeFileSync(paths.logPath, readFileSync(paths.logPath, "utf8").replace("AN-0107", "AN-0999"));
    expect(() => open()).toThrow(AuditWriteError);
  });

  it("throws AuditWriteError when the sink fails", async () => {
    const { keys } = await openLog();
    const failing = { append: () => { throw new Error("disk full"); }, close: () => undefined };
    const log = AuditLog.open({
      logPath: "unused",
      checkpointPath: "unused",
      signerPrivateKey: keys.privateKey,
      signerPublicKey: keys.publicKey,
      checkpointEvery: 10,
      sinks: { log: failing, checkpoints: failing },
    });
    expect(() => log.append("info", "x")).toThrow(AuditWriteError);
    expect(log.head.seq).toBe(0);
  });

  it("hashes canonically, so key order does not matter", () => {
    const base = { seq: 1, ts: "t", level: "info" as const, event: "e", prevHash: GENESIS_HASH };
    expect(entryHash({ ...base, fields: { a: 1, b: 2 } })).toBe(entryHash({ ...base, fields: { b: 2, a: 1 } }));
  });
});
