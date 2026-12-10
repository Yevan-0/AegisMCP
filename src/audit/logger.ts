import { closeSync, fsyncSync, openSync, readFileSync, writeSync } from "node:fs";
import type { CryptoKey } from "jose";
import type { Logger, LogLevel } from "../gateway/log.js";
import { type Findings, redactValue } from "../dlp/redact.js";
import { GENESIS_HASH, seal } from "./chain.js";
import { signCheckpoint } from "./signer.js";
import { verifyAuditLog } from "./verify.js";

export class AuditWriteError extends Error {
  override readonly name = "AuditWriteError";
}

/** Where sealed lines go. Synchronous: a write either completed or threw before the caller moves on. */
export interface AuditSink {
  append(line: string): void;
  close(): void;
}

/** Appends and fsyncs each line, so an acknowledged entry survives a crash. */
export class FileSink implements AuditSink {
  readonly #fd: number;
  constructor(path: string) {
    this.#fd = openSync(path, "a", 0o600);
  }
  append(line: string): void {
    writeSync(this.#fd, line);
    fsyncSync(this.#fd);
  }
  close(): void {
    closeSync(this.#fd);
  }
}

export interface AuditLogOptions {
  readonly logPath: string;
  readonly checkpointPath: string;
  readonly signerPrivateKey: CryptoKey;
  readonly signerPublicKey: CryptoKey;
  /** Write a signed checkpoint after this many entries. */
  readonly checkpointEvery: number;
  readonly now?: () => Date;
  /** Also print each redacted entry here (stderr in the gateway). */
  readonly echo?: (line: string) => void;
  /** Test hook: replace the file sinks. */
  readonly sinks?: { readonly log: AuditSink; readonly checkpoints: AuditSink };
}

function readOrEmpty(path: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch (error: unknown) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return "";
    throw error;
  }
}

/**
 * The tamper-evident audit log (stage 10).
 *
 * - Every field is DLP-redacted ("remove" mode) before it is hashed or written.
 * - Each entry links to the previous by prevHash; each hash covers the canonical entry.
 * - Every checkpointEvery entries, and on close, the head is signed with the
 *   audit-signer key into a separate checkpoint file.
 * - Opening an existing log verifies it first. A broken log stops the gateway
 *   from starting: an operator must investigate (fail closed).
 * - A failed write throws AuditWriteError. Callers treat that as "block".
 */
export class AuditLog {
  #seq: number;
  #head: string;
  #sinceCheckpoint = 0;
  #closed = false;
  readonly #log: AuditSink;
  readonly #checkpoints: AuditSink;

  private constructor(
    private readonly options: AuditLogOptions,
    seq: number,
    head: string,
  ) {
    this.#seq = seq;
    this.#head = head;
    this.#log = options.sinks?.log ?? new FileSink(options.logPath);
    this.#checkpoints = options.sinks?.checkpoints ?? new FileSink(options.checkpointPath);
  }

  static open(options: AuditLogOptions): AuditLog {
    if (options.sinks !== undefined) return new AuditLog(options, 0, GENESIS_HASH);
    const report = verifyAuditLog(readOrEmpty(options.logPath), readOrEmpty(options.checkpointPath), options.signerPublicKey);
    if (!report.ok) {
      throw new AuditWriteError(
        `Existing audit log failed verification (${report.failures.map((f) => f.kind).join(", ")}). Run npm run verify-audit.`,
      );
    }
    return new AuditLog(options, report.entries, report.headHash);
  }

  get head(): { readonly seq: number; readonly hash: string } {
    return { seq: this.#seq, hash: this.#head };
  }

  /** Redacts, seals and appends one entry. Returns what the DLP found in the fields. */
  append(level: LogLevel, event: string, fields: Readonly<Record<string, unknown>> = {}): Findings {
    if (this.#closed) throw new AuditWriteError("Audit log is closed");
    const findings: Findings = {};
    const redacted = redactValue(fields, "remove", findings) as Record<string, unknown>;
    const entry = seal({
      seq: this.#seq + 1,
      ts: (this.options.now?.() ?? new Date()).toISOString(),
      level,
      event,
      fields: redacted,
      prevHash: this.#head,
    });
    const line = `${JSON.stringify(entry)}\n`;
    try {
      this.#log.append(line);
    } catch (error: unknown) {
      throw new AuditWriteError(`Audit write failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    this.#seq = entry.seq;
    this.#head = entry.hash;
    this.options.echo?.(line.trimEnd());
    this.#sinceCheckpoint += 1;
    if (this.#sinceCheckpoint >= this.options.checkpointEvery) this.checkpoint();
    return findings;
  }

  /** Signs the current head into the checkpoint file. */
  checkpoint(): void {
    const cp = signCheckpoint(this.options.signerPrivateKey, {
      seq: this.#seq,
      hash: this.#head,
      ts: (this.options.now?.() ?? new Date()).toISOString(),
    });
    try {
      this.#checkpoints.append(`${JSON.stringify(cp)}\n`);
    } catch (error: unknown) {
      throw new AuditWriteError(`Checkpoint write failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    this.#sinceCheckpoint = 0;
  }

  /** Final checkpoint, so a clean shutdown leaves no unprotected tail. */
  close(): void {
    if (this.#closed) return;
    if (this.#sinceCheckpoint > 0) this.checkpoint();
    this.#closed = true;
    this.#log.close();
    this.#checkpoints.close();
  }

  /** The gateway's Logger: every event goes through redaction and the chain. */
  readonly logger: Logger = (level, event, fields) => {
    this.append(level, event, fields);
  };
}
