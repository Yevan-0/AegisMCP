import { type CryptoKey, errors, type JWTPayload, jwtVerify, SignJWT } from "jose";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { SIGNING_ALG } from "../crypto/keys.js";

/**
 * Access tokens use the RFC 9068 media type "at+jwt". Requiring it on verify
 * stops token confusion: a different JWT the agent has seen (a HITL approval
 * token in Phase 3, an ID token) cannot be replayed as an access token even if
 * some key were shared by mistake.
 */
export const ACCESS_TOKEN_TYP = "at+jwt";

export const AnalystId = z.string().regex(/^AN-\d{4}$/);
export const CaseId = z.string().regex(/^CUS-\d{5}$/);

const AgentClaimsSchema = z.object({
  analyst_id: AnalystId,
  allowed_case_id: CaseId,
  jti: z.string().min(16).max(128),
  iat: z.number().int(),
  exp: z.number().int(),
});

export interface AgentClaims {
  readonly analystId: string;
  readonly allowedCaseId: string;
  readonly tokenId: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export interface TokenSettings {
  readonly issuer: string;
  readonly audience: string;
  /** Upper bound on exp - iat. Long-lived tokens are refused even if correctly signed. */
  readonly maxTtlSeconds: number;
}

/** Why a token failed. Logged for operators; the agent only ever sees "invalid_token". */
export type AuthFailureReason =
  | "MISSING_TOKEN"
  | "EXPIRED"
  | "BAD_SIGNATURE"
  | "BAD_CLAIMS"
  | "TTL_TOO_LONG"
  | "MALFORMED";

export type AuthResult =
  | { readonly ok: true; readonly claims: AgentClaims }
  | { readonly ok: false; readonly reason: AuthFailureReason };

const CLOCK_TOLERANCE_SECONDS = 30;

function failureReason(error: unknown): AuthFailureReason {
  if (error instanceof errors.JWTExpired) return "EXPIRED";
  if (error instanceof errors.JWSSignatureVerificationFailed) return "BAD_SIGNATURE";
  if (error instanceof errors.JWTClaimValidationFailed) return "BAD_CLAIMS";
  return "MALFORMED";
}

/**
 * Verifies an agent access token. Pinned to EdDSA, so "alg":"none" and the
 * HS256-with-the-public-key confusion attack are refused before any crypto runs.
 */
export async function verifyAgentToken(
  token: string | undefined,
  publicKey: CryptoKey,
  settings: TokenSettings,
): Promise<AuthResult> {
  if (token === undefined || token.length === 0) return { ok: false, reason: "MISSING_TOKEN" };
  if (token.length > 4096) return { ok: false, reason: "MALFORMED" };

  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(token, publicKey, {
      algorithms: [SIGNING_ALG],
      typ: ACCESS_TOKEN_TYP,
      issuer: settings.issuer,
      audience: settings.audience,
      requiredClaims: ["exp", "iat", "jti"],
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
      maxTokenAge: settings.maxTtlSeconds,
    }));
  } catch (error: unknown) {
    return { ok: false, reason: failureReason(error) };
  }

  const parsed = AgentClaimsSchema.safeParse(payload);
  if (!parsed.success) return { ok: false, reason: "BAD_CLAIMS" };
  const claims = parsed.data;
  if (claims.exp - claims.iat > settings.maxTtlSeconds) return { ok: false, reason: "TTL_TOO_LONG" };

  return {
    ok: true,
    claims: {
      analystId: claims.analyst_id,
      allowedCaseId: claims.allowed_case_id,
      tokenId: claims.jti,
      issuedAt: claims.iat,
      expiresAt: claims.exp,
    },
  };
}

export interface MintRequest {
  readonly analystId: string;
  readonly allowedCaseId: string;
  readonly ttlSeconds: number;
}

/**
 * Development stand-in for an identity provider. A production gateway never
 * holds the issuer's private key; it only verifies against the IdP's JWKS.
 */
export async function mintAgentToken(
  privateKey: CryptoKey,
  settings: TokenSettings,
  request: MintRequest,
): Promise<string> {
  const analystId = AnalystId.parse(request.analystId);
  const allowedCaseId = CaseId.parse(request.allowedCaseId);
  if (!Number.isInteger(request.ttlSeconds) || request.ttlSeconds < 1 || request.ttlSeconds > settings.maxTtlSeconds) {
    throw new RangeError(`ttlSeconds must be an integer from 1 to ${settings.maxTtlSeconds}`);
  }
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ analyst_id: analystId, allowed_case_id: allowedCaseId })
    .setProtectedHeader({ alg: SIGNING_ALG, typ: ACCESS_TOKEN_TYP })
    .setIssuer(settings.issuer)
    .setAudience(settings.audience)
    .setSubject(analystId)
    .setIssuedAt(now)
    .setExpirationTime(now + request.ttlSeconds)
    .setJti(randomUUID())
    .sign(privateKey);
}
