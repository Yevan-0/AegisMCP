import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { AnalystId, CaseId } from "../authz/agent-jwt.js";
import { SHA256_HEX } from "../crypto/hash.js";
import { ToolName } from "../policy/schema.js";
import { computeArgsHash } from "./args-hash.js";
import type { PendingApproval } from "./queue.js";

const PendingFile = z.strictObject({
  requestId: z.uuid(),
  toolName: ToolName,
  args: z.record(z.string(), z.unknown()),
  argsHash: z.string().regex(SHA256_HEX),
  analystId: AnalystId,
  caseId: CaseId,
  createdAtMs: z.number().int(),
  expiresAtMs: z.number().int(),
});

export class PendingFileError extends Error {
  override readonly name = "PendingFileError";
}

/**
 * Loads a pending request for display. The file's own argsHash is NOT trusted:
 * the hash is recomputed from the arguments the approver is about to read, and
 * a mismatch is refused as tampering. What gets signed is always the hash of
 * what was shown.
 */
export function loadPendingForApproval(dir: string, requestId: string): PendingApproval {
  if (!z.uuid().safeParse(requestId).success) throw new PendingFileError("Request id must be a UUID");
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(join(dir, `${requestId}.json`), "utf8"));
  } catch {
    throw new PendingFileError(`No pending request ${requestId} (expired, executed or never created)`);
  }
  const parsed = PendingFile.safeParse(raw);
  if (!parsed.success) throw new PendingFileError("Pending request file is malformed");
  const record = parsed.data;
  if (record.requestId !== requestId) throw new PendingFileError("Pending request file name and id disagree");
  if (computeArgsHash(record.toolName, record.args) !== record.argsHash) {
    throw new PendingFileError("Arguments do not match their hash: the file was altered. Do not approve.");
  }
  return record;
}

export function listPendingIds(dir: string): string[] {
  try {
    return readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => f.slice(0, -5));
  } catch {
    return [];
  }
}

/**
 * Makes agent-written text safe to print in a terminal: control and invisible
 * format characters become a visible U+FFFD, so an ANSI escape or a bidi override
 * cannot repaint or reorder what the approver reads.
 */
export function sanitizeForTerminal(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}]/gu, "�");
}

/**
 * The approver's view: the decoded arguments exactly as they will execute, one
 * per line, not the agent's summary of them (ASI09: trust exploitation).
 */
export function renderForApprover(record: PendingApproval, now: number): string {
  const lines = [
    `Request     ${record.requestId}`,
    `Tool        ${record.toolName}`,
    `Requested by ${record.analystId} for case ${record.caseId}`,
    `Expires in  ${Math.max(0, Math.round((record.expiresAtMs - now) / 1000))}s`,
    "Arguments (exactly what will execute; text is agent-written and untrusted):",
    ...Object.keys(record.args)
      .sort()
      .map((key) => `  ${sanitizeForTerminal(key)} = ${sanitizeForTerminal(JSON.stringify(record.args[key]))}`),
    `argsHash    ${record.argsHash}`,
  ];
  return lines.join("\n");
}
