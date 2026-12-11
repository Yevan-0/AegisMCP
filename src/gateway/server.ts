import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  type CallToolRequest,
  type CallToolResult,
  CallToolRequestSchema,
  ErrorCode,
  ListToolsRequestSchema,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";
import type { CryptoKey } from "jose";
import { type AgentClaims, type TokenSettings, verifyAgentToken } from "../authz/agent-jwt.js";
import type { RevocationList } from "../authz/revocation.js";
import { AuditWriteError } from "../audit/logger.js";
import { findingCounts, redactToolResult } from "../dlp/response.js";
import { approvalTokenFrom, type HitlGate } from "../hitl/gate.js";
import type { Throttle } from "../ratelimit/throttle.js";
import { approvalRequiredResult, type DenyCode, denialResult, retryAfterSeconds } from "./errors.js";
import { emergencyLog, type LogFields, type Logger } from "./log.js";
import { authorizeCall, authorizeResponse } from "./pipeline.js";
import type { TrustedUpstream } from "./upstream.js";

export interface GatewayOptions {
  readonly upstream: TrustedUpstream;
  readonly agentPublicKey: CryptoKey;
  readonly tokenSettings: TokenSettings;
  readonly log: Logger;
  /** Rate limits, concurrency cap and denial lockout. */
  readonly throttle: Throttle;
  /** Human-in-the-loop gate for WRITE_CRITICAL tools. */
  readonly hitl: HitlGate;
  /** Revoked access-token ids. */
  readonly revocations: RevocationList;
  /** Host header values accepted (DNS-rebinding protection), e.g. ["127.0.0.1:8787"]. */
  readonly allowedHosts: readonly string[];
}

const MAX_BODY_BYTES = 64 * 1024;
const MCP_PATH = "/mcp";

function bearerToken(req: IncomingMessage): string | undefined {
  const header = req.headers.authorization;
  if (header === undefined) return undefined;
  const match = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header);
  return match?.[1];
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

/**
 * One MCP server per HTTP request, bound to that request's verified claims.
 * Stateless mode: no session to hijack, and no way for one agent's identity to
 * leak into another request's handlers.
 */
function createMcpServer(claims: AgentClaims, options: GatewayOptions): Server {
  const { upstream, log } = options;
  const server = new Server({ name: "aegis-gateway", version: "0.2.0" }, { capabilities: { tools: {} } });

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    // Every tools/list re-verifies the upstream, so it is charged: spamming it would amplify load upstream.
    const admitted = options.throttle.admitList(claims.analystId);
    if (!admitted.allowed) {
      log("warn", "throttle.denied", { analyst: claims.analystId, method: "tools/list", reason: admitted.reason });
      throw new McpError(ErrorCode.InvalidRequest, `Rate limited. Retry after ${retryAfterSeconds(admitted.retryAfterMs)}s.`);
    }
    await upstream.refresh();
    return { tools: upstream.definitions() };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const requestId = randomUUID();
    try {
      return await handleCall(request, requestId);
    } catch (error: unknown) {
      // Any failure here, including a failed audit write, blocks the call.
      // The audit log may be the thing that failed, so report on stderr only.
      const audit = error instanceof AuditWriteError;
      emergencyLog(audit ? "audit.write_failed" : "call.unhandled", `${requestId}: ${error instanceof Error ? error.message : String(error)}`);
      return denialResult(audit ? "AUDIT_UNAVAILABLE" : "UPSTREAM_ERROR", requestId);
    }
  });

  async function handleCall(request: CallToolRequest, requestId: string): Promise<CallToolResult> {
    const base = {
      requestId,
      analyst: claims.analystId,
      case: claims.allowedCaseId,
      token: claims.tokenId,
      tool: request.params.name,
    };
    const deny = (code: DenyCode, detail: string): CallToolResult => {
      log("warn", "call.denied", { ...base, stage: "request", code, detail });
      if (options.throttle.recordDenial(claims.analystId, code)) log("error", "throttle.lockout", { ...base, trigger: code });
      return denialResult(code, requestId);
    };

    // Throttle first: calls that the pipeline later denies still spend budget.
    const cost = options.throttle.callCost(upstream.get(request.params.name)?.policy.tag);
    const admitted = options.throttle.admitCall(claims.analystId, cost);
    if (!admitted.allowed) {
      log("warn", "throttle.denied", { ...base, reason: admitted.reason, retryAfterMs: admitted.retryAfterMs });
      return denialResult("RATE_LIMITED", requestId, admitted.retryAfterMs);
    }

    try {
      const decision = authorizeCall(
        { claims, toolName: request.params.name, rawArgs: request.params.arguments },
        (name) => upstream.get(name),
      );
      if (decision.kind === "deny") return deny(decision.code, decision.detail);

      if (decision.value.requiresApproval) {
        const outcome = await options.hitl.evaluate({
          toolName: decision.value.tool.definition.name,
          args: decision.value.args,
          claims,
          approvalToken: approvalTokenFrom(request.params._meta),
        });
        switch (outcome.kind) {
          case "pending":
            log("warn", "hitl.pending", { ...base, approvalRequest: outcome.requestId, created: outcome.created, args: decision.value.args });
            return approvalRequiredResult(outcome.requestId, requestId);
          case "queue_full":
            log("warn", "hitl.queue_full", base);
            return denialResult("RATE_LIMITED", requestId);
          case "rejected":
            return deny("APPROVAL_INVALID", outcome.reason);
          case "execute":
            log("warn", "hitl.approved", { ...base, approvalRequest: outcome.requestId, approver: outcome.approverId });
            break;
        }
      }

      // Audit before acting: if this entry cannot be written, the call never reaches the upstream.
      log("info", "call.forwarding", { ...base, tag: decision.value.tool.policy.tag, args: decision.value.args });

      let result;
      try {
        result = await upstream.call(decision.value.tool.definition.name, decision.value.args);
      } catch (error: unknown) {
        log("error", "call.upstream_error", { ...base, error: error instanceof Error ? error.message : String(error) });
        return denialResult("UPSTREAM_ERROR", requestId);
      }
      return finishCall(result, base, decision.value.tool.policy.tag);
    } finally {
      admitted.release();
    }
  }

  function finishCall(result: CallToolResult, base: LogFields & { requestId: string }, tag: string): CallToolResult {
    const denied = (check: { readonly code: DenyCode; readonly detail: string }): CallToolResult => {
      log("error", "call.denied", { ...base, stage: "response", code: check.code, detail: check.detail });
      return denialResult(check.code, base.requestId);
    };
    const checked = authorizeResponse(result, claims);
    if (checked.kind === "deny") return denied(checked);

    // Stage 9: DLP. The agent gets masked PII; the audit entry records only what was found.
    const { result: redacted, findings } = redactToolResult(checked.value);
    // Redaction rewrites text, so check again: what is authorized must be what the agent receives.
    const final = authorizeResponse(redacted, claims);
    if (final.kind === "deny") return denied(final);

    log("info", "call.allowed", { ...base, tag, dlp: findingCounts(findings) });
    return final.value;
  }

  return server;
}

async function handle(req: IncomingMessage, res: ServerResponse, options: GatewayOptions): Promise<void> {
  const path = new URL(req.url ?? "/", "http://gateway.invalid").pathname;
  if (path !== MCP_PATH) return sendJson(res, 404, { error: "not_found" });
  if (req.method !== "POST") return sendJson(res, 405, { error: "method_not_allowed" }, { allow: "POST" });

  // Stage 0: coarse per-client limit, before the comparatively expensive signature check.
  const client = req.socket.remoteAddress ?? "unknown";
  const preAuth = options.throttle.preAuth(client);
  if (!preAuth.allowed) {
    options.log("warn", "throttle.pre_auth_denied", { client });
    return sendJson(res, 429, { error: "rate_limited" }, { "retry-after": String(retryAfterSeconds(preAuth.retryAfterMs)) });
  }

  // Stage 1: authentication happens before any MCP parsing.
  const auth = await verifyAgentToken(bearerToken(req), options.agentPublicKey, options.tokenSettings);
  if (!auth.ok) {
    options.log("warn", "auth.failed", { reason: auth.reason });
    return sendJson(res, 401, { error: "invalid_token" }, { "www-authenticate": 'Bearer error="invalid_token"' });
  }

  if (options.revocations.isRevoked(auth.claims.tokenId)) {
    options.log("warn", "auth.failed", { reason: "REVOKED", token: auth.claims.tokenId });
    return sendJson(res, 401, { error: "invalid_token" }, { "www-authenticate": 'Bearer error="invalid_token"' });
  }

  const server = createMcpServer(auth.claims, options);
  const transport = new StreamableHTTPServerTransport({
    enableJsonResponse: true,
    maxRequestBodySize: MAX_BODY_BYTES,
    enableDnsRebindingProtection: true,
    allowedHosts: [...options.allowedHosts],
  });
  res.on("close", () => {
    void transport.close();
    void server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(req, res);
}

export function createGatewayHttpServer(options: GatewayOptions): HttpServer {
  return createServer((req, res) => {
    handle(req, res, options).catch((error: unknown) => {
      emergencyLog("http.unhandled", error instanceof Error ? error.message : String(error));
      if (!res.headersSent) sendJson(res, 500, { error: "internal_error" });
      else res.end();
    });
  });
}
