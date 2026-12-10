import type { CryptoKey } from "jose";
import { AuditEntry, Checkpoint, entryHash, GENESIS_HASH } from "./chain.js";
import { verifyCheckpoint } from "./signer.js";

export type AuditFailure =
  | { readonly kind: "MALFORMED_ENTRY"; readonly line: number }
  | { readonly kind: "SEQ_GAP"; readonly line: number; readonly expected: number; readonly found: number }
  | { readonly kind: "BROKEN_LINK"; readonly seq: number }
  | { readonly kind: "BAD_HASH"; readonly seq: number }
  | { readonly kind: "MALFORMED_CHECKPOINT"; readonly line: number }
  | { readonly kind: "BAD_SIGNATURE"; readonly checkpointSeq: number }
  | { readonly kind: "CHECKPOINT_MISMATCH"; readonly checkpointSeq: number }
  | { readonly kind: "TRUNCATED"; readonly checkpointSeq: number; readonly entries: number };

export interface AuditReport {
  readonly ok: boolean;
  readonly entries: number;
  readonly headHash: string;
  readonly checkpoints: number;
  /** Highest seq covered by a valid signed checkpoint. Entries after it can be cut off undetected. */
  readonly checkpointedSeq: number;
  readonly failures: readonly AuditFailure[];
}

function lines(text: string): string[] {
  return text.split("\n").filter((l) => l.length > 0);
}

function parseJson(line: string): unknown {
  try {
    return JSON.parse(line);
  } catch {
    return undefined;
  }
}

/**
 * Verifies a log and its checkpoints. Pure: takes file contents, returns a report.
 *
 * The chain catches an edited, inserted, deleted or reordered entry. It cannot
 * catch entries cut off the end, or a chain rewritten from scratch with fresh
 * hashes: both still form a valid chain. Signed checkpoints catch those, up to
 * the last checkpoint.
 */
export function verifyAuditLog(logText: string, checkpointText: string, publicKey: CryptoKey): AuditReport {
  const failures: AuditFailure[] = [];
  const hashBySeq = new Map<number, string>();
  let prev = GENESIS_HASH;
  let expectedSeq = 1;

  lines(logText).forEach((line, index) => {
    if (failures.length > 0) return; // after the first break, later entries prove nothing
    const parsed = AuditEntry.safeParse(parseJson(line));
    if (!parsed.success) return void failures.push({ kind: "MALFORMED_ENTRY", line: index + 1 });
    const entry = parsed.data;
    if (entry.seq !== expectedSeq) {
      return void failures.push({ kind: "SEQ_GAP", line: index + 1, expected: expectedSeq, found: entry.seq });
    }
    if (entry.prevHash !== prev) return void failures.push({ kind: "BROKEN_LINK", seq: entry.seq });
    if (entryHash(entry) !== entry.hash) return void failures.push({ kind: "BAD_HASH", seq: entry.seq });
    hashBySeq.set(entry.seq, entry.hash);
    prev = entry.hash;
    expectedSeq += 1;
  });
  const entries = expectedSeq - 1;

  let checkpoints = 0;
  let checkpointedSeq = 0;
  lines(checkpointText).forEach((line, index) => {
    const parsed = Checkpoint.safeParse(parseJson(line));
    if (!parsed.success) return void failures.push({ kind: "MALFORMED_CHECKPOINT", line: index + 1 });
    const cp = parsed.data;
    checkpoints += 1;
    if (!verifyCheckpoint(publicKey, cp)) return void failures.push({ kind: "BAD_SIGNATURE", checkpointSeq: cp.seq });
    if (cp.seq > entries) return void failures.push({ kind: "TRUNCATED", checkpointSeq: cp.seq, entries });
    const expected = cp.seq === 0 ? GENESIS_HASH : hashBySeq.get(cp.seq);
    if (expected !== cp.hash) return void failures.push({ kind: "CHECKPOINT_MISMATCH", checkpointSeq: cp.seq });
    checkpointedSeq = Math.max(checkpointedSeq, cp.seq);
  });

  return { ok: failures.length === 0, entries, headHash: prev, checkpoints, checkpointedSeq, failures };
}
