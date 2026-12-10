import { randomUUID } from "node:crypto";
import { type CryptoKey, errors, type JWTPayload, jwtVerify, SignJWT } from "jose";
import { z } from "zod";
import { AnalystId, CaseId } from "../authz/agent-jwt.js";
import { SHA256_HEX } from "../crypto/hash.js";
import { SIGNING_ALG } from "../crypto/keys.js";
import { ToolName } from "../policy/schema.js";

/**
 * Approval tokens have their own media type, issuer and signing key. The gateway
 * verifies access tokens with typ "at+jwt" against the agent-issuer key and
 * approvals with this typ against the hitl-approver key, so neither can stand in
 * for the other.
 */
export const APPROVAL_TYP = "aegis-approval+jwt";
export const APPROVAL_ISSUER = "aegis-hitl";

export interface ApprovalRequestBinding {
  readonly requestId: string;
  readonly toolName: string;
  readonly argsHash: string;
  readonly requestingAnalystId: string;
  readonly caseId: string;
}

export interface ApprovalClaims extends ApprovalRequestBinding {
  readonly approverId: string;
  readonly tokenId: string;
  readonly expiresAtMs: number;
}

export interface ApprovalSettings {
  readonly audience: string;
  readonly maxTtlSeconds: number;
}

export type ApprovalVerifyResult =
  | { readonly ok: true; readonly claims: ApprovalClaims }
  | { readonly ok: false; readonly reason: "MALFORMED" | "BAD_SIGNATURE" | "EXPIRED" | "BAD_CLAIMS" | "TTL_TOO_LONG" };

const ClaimsSchema = z.object({
  sub: AnalystId,
  rid: z.uuid(),
  tool: ToolName,
  args_hash: z.string().regex(SHA256_HEX),
  analyst_id: AnalystId,
  case_id: CaseId,
  jti: z.string().min(16).max(128),
  iat: z.number().int(),
  exp: z.number().int(),
});

/** Signs an approval. Called only by the approver CLI, which holds the hitl-approver private key. */
export async function signApproval(
  privateKey: CryptoKey,
  binding: ApprovalRequestBinding,
  approverId: string,
  settings: ApprovalSettings,
  nowMs: number,
): Promise<string> {
  const iat = Math.floor(nowMs / 1000);
  return new SignJWT({
    rid: binding.requestId,
    tool: binding.toolName,
    args_hash: binding.argsHash,
    analyst_id: binding.requestingAnalystId,
    case_id: binding.caseId,
  })
    .setProtectedHeader({ alg: SIGNING_ALG, typ: APPROVAL_TYP })
    .setIssuer(APPROVAL_ISSUER)
    .setAudience(settings.audience)
    .setSubject(AnalystId.parse(approverId))
    .setIssuedAt(iat)
    .setExpirationTime(iat + settings.maxTtlSeconds)
    .setJti(randomUUID())
    .sign(privateKey);
}

export async function verifyApprovalToken(
  token: string,
  publicKey: CryptoKey,
  settings: ApprovalSettings,
  nowMs: number,
): Promise<ApprovalVerifyResult> {
  if (token.length === 0 || token.length > 4096) return { ok: false, reason: "MALFORMED" };
  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(token, publicKey, {
      algorithms: [SIGNING_ALG],
      typ: APPROVAL_TYP,
      issuer: APPROVAL_ISSUER,
      audience: settings.audience,
      requiredClaims: ["exp", "iat", "jti", "sub"],
      currentDate: new Date(nowMs),
      clockTolerance: 5,
    }));
  } catch (error: unknown) {
    if (error instanceof errors.JWTExpired) return { ok: false, reason: "EXPIRED" };
    if (error instanceof errors.JWSSignatureVerificationFailed) return { ok: false, reason: "BAD_SIGNATURE" };
    if (error instanceof errors.JWTClaimValidationFailed) return { ok: false, reason: "BAD_CLAIMS" };
    return { ok: false, reason: "MALFORMED" };
  }
  const parsed = ClaimsSchema.safeParse(payload);
  if (!parsed.success) return { ok: false, reason: "BAD_CLAIMS" };
  const c = parsed.data;
  if (c.exp - c.iat > settings.maxTtlSeconds) return { ok: false, reason: "TTL_TOO_LONG" };
  return {
    ok: true,
    claims: {
      requestId: c.rid,
      toolName: c.tool,
      argsHash: c.args_hash,
      requestingAnalystId: c.analyst_id,
      caseId: c.case_id,
      approverId: c.sub,
      tokenId: c.jti,
      expiresAtMs: c.exp * 1000,
    },
  };
}
