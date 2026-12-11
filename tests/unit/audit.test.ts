import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { entryHash, GENESIS_HASH } from "../../src/audit/chain.js";
import { AuditLog, AuditWriteError } from "../../src/audit/logger.js";
import { signCheckpoint } from "../../src/audit/signer.js";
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

  it("says why it refused to open", async () => {
    const { open, paths } = await openLog();
    writeFileSync(paths.logPath, "not json\n");
    writeFileSync(paths.checkpointPath, "{}\n");
    expect(open).toThrow(/\(MALFORMED_ENTRY, MALFORMED_CHECKPOINT\)/);
  });

  it("does not mistake an unreadable log for a missing one", async () => {
    const { open, paths } = await openLog();
    mkdirSync(paths.logPath);
    expect(open).toThrow(/EISDIR.*read/);
  });

  it("refuses to append after close", async () => {
    const { open } = await openLog();
    const log = open();
    log.close();
    log.close(); // idempotent
    expect(() => log.append("info", "late")).toThrow("Audit log is closed");
  });

  async function withSinks(over: { failCheckpoints?: boolean } = {}) {
    const { keys } = await openLog();
    const closed: string[] = [];
    const echoed: string[] = [];
    const log = AuditLog.open({
      logPath: "unused",
      checkpointPath: "unused",
      signerPrivateKey: keys.privateKey,
      signerPublicKey: keys.publicKey,
      checkpointEvery: 2,
      echo: (line) => void echoed.push(line),
      sinks: {
        log: { append: () => undefined, close: () => void closed.push("log") },
        checkpoints: {
          append: () => {
            if (over.failCheckpoints === true) throw new Error("disk full");
          },
          close: () => void closed.push("checkpoints"),
        },
      },
    });
    return { log, closed, echoed };
  }

  it("a failed checkpoint write is an AuditWriteError too", async () => {
    const { log, echoed } = await withSinks({ failCheckpoints: true });
    log.append("info", "first");
    expect(echoed).toHaveLength(1);
    expect(echoed[0]).not.toContain("\n");
    expect(JSON.parse(echoed[0] ?? "")).toMatchObject({ seq: 1, event: "first" });
    expect(() => log.append("info", "second")).toThrow("Checkpoint write failed: disk full");
  });

  it("closes both sinks", async () => {
    const { log, closed } = await withSinks();
    log.close();
    expect(closed).toEqual(["log", "checkpoints"]);
  });

  it("hashes canonically, so key order does not matter", () => {
    const base = { seq: 1, ts: "t", level: "info" as const, event: "e", prevHash: GENESIS_HASH };
    expect(entryHash({ ...base, fields: { a: 1, b: 2 } })).toBe(entryHash({ ...base, fields: { b: 2, a: 1 } }));
  });
});

describe("verifyAuditLog", () => {
  const three = async () => {
    const { keys, open, paths } = await openLog(100);
    const log = open();
    for (const event of ["a", "b", "c"]) log.append("info", event);
    log.close();
    const lines = readFileSync(paths.logPath, "utf8").trim().split("\n");
    return { keys, lines, hash1: (JSON.parse(lines[0] ?? "") as { hash: string }).hash };
  };

  it.each(["not json", "{}"])("reports the malformed entry %j by line and stops at the first break", async (bad) => {
    const { keys, lines } = await three();
    const report = verifyAuditLog([lines[0], bad, lines[2]].join("\n"), "", keys.publicKey);
    expect(report).toMatchObject({ ok: false, entries: 1 });
    expect(report.failures).toEqual([{ kind: "MALFORMED_ENTRY", line: 2 }]);
  });

  it("reports a gap by line", async () => {
    const { keys, lines } = await three();
    const report = verifyAuditLog([lines[0], lines[2]].join("\n"), "", keys.publicKey);
    expect(report.failures).toEqual([{ kind: "SEQ_GAP", line: 2, expected: 2, found: 3 }]);
  });

  it.each(["not json", '{"seq":1}'])("reports the malformed checkpoint %j by line", async (bad) => {
    const { keys, lines, hash1 } = await three();
    const good = signCheckpoint(keys.privateKey, { seq: 1, hash: hash1, ts: "t" });
    const report = verifyAuditLog(lines.join("\n"), `${JSON.stringify(good)}\n${bad}\n`, keys.publicKey);
    expect(report).toMatchObject({ ok: false, checkpoints: 1, checkpointedSeq: 1 });
    expect(report.failures).toEqual([{ kind: "MALFORMED_CHECKPOINT", line: 2 }]);
  });

  it("a checkpoint over the empty log must name the genesis hash", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA");
    const at = (hash: string) => `${JSON.stringify(signCheckpoint(privateKey, { seq: 0, hash, ts: "t" }))}\n`;
    expect(verifyAuditLog("", at(GENESIS_HASH), publicKey)).toMatchObject({ ok: true, checkpoints: 1, failures: [] });
    expect(verifyAuditLog("", at("1".repeat(64)), publicKey).failures).toEqual([{ kind: "CHECKPOINT_MISMATCH", checkpointSeq: 0 }]);
  });

  it.each([
    ["seq", { seq: 2 }],
    ["hash", { hash: "1".repeat(64) }],
    ["ts", { ts: "later" }],
  ])("a checkpoint's signature covers its %s", async (_field, edit) => {
    const { keys, lines, hash1 } = await three();
    const cp = { ...signCheckpoint(keys.privateKey, { seq: 1, hash: hash1, ts: "t" }), ...edit };
    expect(verifyAuditLog(lines.join("\n"), JSON.stringify(cp), keys.publicKey).failures[0]?.kind).toBe("BAD_SIGNATURE");
  });

  it("a checkpoint key that cannot be used is a bad signature, not a crash", async () => {
    const { keys, lines, hash1 } = await three();
    const cp = signCheckpoint(keys.privateKey, { seq: 1, hash: hash1, ts: "t" });
    const unusable = {} as typeof keys.publicKey;
    expect(verifyAuditLog(lines.join("\n"), JSON.stringify(cp), unusable).failures[0]?.kind).toBe("BAD_SIGNATURE");
  });
});
