import { randomUUID } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface PendingApproval {
  readonly requestId: string;
  readonly toolName: string;
  readonly args: Readonly<Record<string, unknown>>;
  readonly argsHash: string;
  readonly analystId: string;
  readonly caseId: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

export type NewApproval = Omit<PendingApproval, "requestId" | "createdAtMs" | "expiresAtMs">;

/** Where pending requests are shown to approvers. Display only: never read back by the gateway. */
export interface ApprovalMirror {
  write(record: PendingApproval): void;
  remove(requestId: string): void;
}

export const noMirror: ApprovalMirror = { write: () => undefined, remove: () => undefined };

/**
 * Writes each pending request to <dir>/<requestId>.json (mode 0600) for the
 * approver CLI. The gateway's in-memory record stays the source of truth: if
 * someone edits a file to show harmless arguments, the approver signs the hash
 * of what they saw, which no longer matches the gateway's record, and execution
 * is refused.
 */
export class FileApprovalMirror implements ApprovalMirror {
  constructor(private readonly dir: string) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  write(record: PendingApproval): void {
    writeFileSync(join(this.dir, `${record.requestId}.json`), `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
  }

  remove(requestId: string): void {
    rmSync(join(this.dir, `${requestId}.json`), { force: true });
  }
}

export interface QueueSettings {
  readonly pendingTtlMs: number;
  readonly maxPendingPerAnalyst: number;
  readonly maxTotal: number;
}

export type QueueResult =
  | { readonly kind: "created" | "existing"; readonly record: PendingApproval }
  | { readonly kind: "full" };

/**
 * Pending write requests awaiting a human. In memory: a restart drops every
 * pending request, which also makes any approval issued before the restart
 * useless (fail closed).
 */
export class ApprovalQueue {
  readonly #pending = new Map<string, PendingApproval>();

  constructor(
    private readonly settings: QueueSettings,
    private readonly mirror: ApprovalMirror = noMirror,
  ) {}

  /**
   * Parks a write. The same analyst asking again for the same tool and arguments
   * gets the existing request, so retries do not flood approvers.
   */
  request(call: NewApproval, now: number): QueueResult {
    this.#sweep(now);
    for (const record of this.#pending.values()) {
      if (record.analystId === call.analystId && record.argsHash === call.argsHash) return { kind: "existing", record };
    }
    const mine = [...this.#pending.values()].filter((r) => r.analystId === call.analystId).length;
    if (mine >= this.settings.maxPendingPerAnalyst || this.#pending.size >= this.settings.maxTotal) return { kind: "full" };

    const record: PendingApproval = {
      ...call,
      requestId: randomUUID(),
      createdAtMs: now,
      expiresAtMs: now + this.settings.pendingTtlMs,
    };
    this.#pending.set(record.requestId, record);
    this.mirror.write(record);
    return { kind: "created", record };
  }

  get(requestId: string, now: number): PendingApproval | undefined {
    const record = this.#pending.get(requestId);
    if (record === undefined) return undefined;
    if (record.expiresAtMs <= now) {
      this.#drop(requestId);
      return undefined;
    }
    return record;
  }

  /** Removes the request. Returns false if it was already gone: each request executes at most once. */
  consume(requestId: string): boolean {
    if (!this.#pending.has(requestId)) return false;
    this.#drop(requestId);
    return true;
  }

  #sweep(now: number): void {
    for (const record of [...this.#pending.values()]) if (record.expiresAtMs <= now) this.#drop(record.requestId);
  }

  #drop(requestId: string): void {
    this.#pending.delete(requestId);
    this.mirror.remove(requestId);
  }
}
