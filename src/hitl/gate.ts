import type { CryptoKey } from "jose";
import type { AgentClaims } from "../authz/agent-jwt.js";
import { type ApprovalSettings, verifyApprovalToken } from "./approval-token.js";
import { computeArgsHash } from "./args-hash.js";
import { type BindingFailure, checkApprovalBinding } from "./binding.js";
import type { NonceStore } from "./nonce-store.js";
import type { ApprovalQueue } from "./queue.js";

/** The MCP request `_meta` key that carries an approval token. */
export const APPROVAL_META_KEY = "aegis/approval";

export type HitlOutcome =
  | { readonly kind: "execute"; readonly requestId: string; readonly approverId: string }
  | { readonly kind: "pending"; readonly requestId: string; readonly created: boolean }
  | { readonly kind: "queue_full" }
  | { readonly kind: "rejected"; readonly reason: string };

export interface HitlGateOptions {
  readonly queue: ApprovalQueue;
  readonly nonces: NonceStore;
  readonly approverPublicKey: CryptoKey;
  readonly settings: ApprovalSettings;
  readonly requireDistinctApprover: boolean;
  readonly now: () => number;
}

export interface WriteCall {
  readonly toolName: string;
  readonly args: Readonly<Record<string, unknown>>;
  readonly claims: AgentClaims;
  readonly approvalToken: string | undefined;
}

/**
 * Stage 6: the human-in-the-loop gate for WRITE_CRITICAL tools.
 *
 * Without a token the call is parked and the agent gets a request id. With a
 * token the gate checks, in order: signature and claims, binding to the pending
 * record and to this exact call, single use of the token, and single execution
 * of the request. Only then may the call be forwarded.
 */
export class HitlGate {
  constructor(private readonly options: HitlGateOptions) {}

  async evaluate(call: WriteCall): Promise<HitlOutcome> {
    const { queue, nonces, now } = this.options;
    const argsHash = computeArgsHash(call.toolName, call.args);

    if (call.approvalToken === undefined) {
      const queued = queue.request(
        { toolName: call.toolName, args: call.args, argsHash, analystId: call.claims.analystId, caseId: call.claims.allowedCaseId },
        now(),
      );
      if (queued.kind === "full") return { kind: "queue_full" };
      return { kind: "pending", requestId: queued.record.requestId, created: queued.kind === "created" };
    }

    const verified = await verifyApprovalToken(call.approvalToken, this.options.approverPublicKey, this.options.settings, now());
    if (!verified.ok) return { kind: "rejected", reason: `TOKEN_${verified.reason}` };
    const { claims } = verified;
    // Checked early only so the audit log names a replay as one; the consume below is what enforces it.
    if (nonces.has(claims.tokenId)) return { kind: "rejected", reason: "REPLAYED" };

    const binding = checkApprovalBinding({
      claims,
      record: queue.get(claims.requestId, now()),
      current: { toolName: call.toolName, argsHash, analystId: call.claims.analystId, caseId: call.claims.allowedCaseId },
      requireDistinctApprover: this.options.requireDistinctApprover,
    });
    if (!binding.ok) return { kind: "rejected", reason: binding.reason satisfies BindingFailure };

    // Single use of the token, then single execution of the request. Both are
    // synchronous Map operations, so two concurrent replays cannot both pass.
    if (!nonces.consume(claims.tokenId, claims.expiresAtMs, now())) return { kind: "rejected", reason: "REPLAYED" };
    if (!queue.consume(claims.requestId)) return { kind: "rejected", reason: "UNKNOWN_REQUEST" };

    return { kind: "execute", requestId: claims.requestId, approverId: claims.approverId };
  }
}

/** Reads the approval token from request `_meta`, if the agent attached one. */
export function approvalTokenFrom(meta: unknown): string | undefined {
  if (meta === null || typeof meta !== "object" || !Object.hasOwn(meta, APPROVAL_META_KEY)) return undefined;
  const value: unknown = (meta as Record<string, unknown>)[APPROVAL_META_KEY];
  return typeof value === "string" ? value : "";
}
