import { z } from "zod";
import { hashCanonical, SHA256_HEX } from "../crypto/hash.js";

/** prevHash of the first entry. */
export const GENESIS_HASH = "0".repeat(64);

export const AuditEntry = z.strictObject({
  seq: z.number().int().positive(),
  ts: z.string(),
  level: z.enum(["info", "warn", "error"]),
  event: z.string().min(1),
  fields: z.record(z.string(), z.unknown()),
  prevHash: z.string().regex(SHA256_HEX),
  hash: z.string().regex(SHA256_HEX),
});
export type AuditEntry = z.infer<typeof AuditEntry>;
export type UnsealedEntry = Omit<AuditEntry, "hash">;

/** hash = SHA-256 over the RFC 8785 canonical entry without its own hash field. */
export function entryHash(entry: UnsealedEntry): string {
  return hashCanonical({
    seq: entry.seq,
    ts: entry.ts,
    level: entry.level,
    event: entry.event,
    fields: entry.fields,
    prevHash: entry.prevHash,
  });
}

export function seal(entry: UnsealedEntry): AuditEntry {
  return { ...entry, hash: entryHash(entry) };
}

/** A signed statement "the log had <seq> entries and its head was <hash>". */
export const Checkpoint = z.strictObject({
  seq: z.number().int().nonnegative(),
  hash: z.string().regex(SHA256_HEX),
  ts: z.string(),
  /** Ed25519 signature (base64url) over the canonical {seq, hash, ts}. */
  sig: z.string().min(1),
});
export type Checkpoint = z.infer<typeof Checkpoint>;

export function checkpointPayload(cp: Omit<Checkpoint, "sig">): { seq: number; hash: string; ts: string } {
  return { seq: cp.seq, hash: cp.hash, ts: cp.ts };
}
