import { exportSPKI, generateKeyPair, SignJWT, UnsecuredJWT } from "jose";
import { describe, expect, it } from "vitest";
import { mintAgentToken, type TokenSettings, verifyAgentToken } from "../../src/authz/agent-jwt.js";

const settings: TokenSettings = { issuer: "test-idp", audience: "aegis-gateway", maxTtlSeconds: 900 };
const { privateKey, publicKey } = await generateKeyPair("EdDSA", { extractable: true });
const now = () => Math.floor(Date.now() / 1000);

function forge(overrides: { header?: Record<string, unknown>; claims?: Record<string, unknown>; iat?: number; exp?: number } = {}) {
  const iat = overrides.iat ?? now();
  return new SignJWT({ analyst_id: "AN-0107", allowed_case_id: "CUS-00482", ...overrides.claims })
    .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", ...overrides.header })
    .setIssuer(String(overrides.claims?.["iss"] ?? settings.issuer))
    .setAudience(String(overrides.claims?.["aud"] ?? settings.audience))
    .setIssuedAt(iat)
    .setExpirationTime(overrides.exp ?? iat + 300)
    .setJti("0f5b2c1e-8f61-4d0e-9a51-6f0f3e3b9a10");
}

describe("verifyAgentToken", () => {
  it("accepts a freshly minted token and exposes its case", async () => {
    const token = await mintAgentToken(privateKey, settings, { analystId: "AN-0107", allowedCaseId: "CUS-00482", ttlSeconds: 300 });
    const result = await verifyAgentToken(token, publicKey, settings);
    expect(result).toMatchObject({ ok: true, claims: { analystId: "AN-0107", allowedCaseId: "CUS-00482" } });
  });

  it.each([
    ["missing", undefined, "MISSING_TOKEN"],
    ["empty", "", "MISSING_TOKEN"],
    ["garbage", "not.a.jwt", "MALFORMED"],
    ["oversized", "a".repeat(5000), "MALFORMED"],
  ])("rejects a %s token", async (_label, token, reason) => {
    expect(await verifyAgentToken(token, publicKey, settings)).toEqual({ ok: false, reason });
  });

  it("rejects an expired token", async () => {
    const token = await forge({ iat: now() - 600, exp: now() - 120 }).sign(privateKey);
    expect(await verifyAgentToken(token, publicKey, settings)).toEqual({ ok: false, reason: "EXPIRED" });
  });

  it("rejects a token whose lifetime exceeds the maximum", async () => {
    const token = await forge({ exp: now() + 3600 }).sign(privateKey);
    expect(await verifyAgentToken(token, publicKey, settings)).toEqual({ ok: false, reason: "TTL_TOO_LONG" });
  });

  it.each([
    ["wrong issuer", { iss: "evil-idp" }],
    ["wrong audience", { aud: "another-service" }],
    ["malformed case id", { allowed_case_id: "*" }],
    ["analyst id with a prefix", { analyst_id: "XAN-0107" }],
    ["analyst id with a suffix", { analyst_id: "AN-01077" }],
    ["case id with a second id appended", { allowed_case_id: "CUS-00482,CUS-00999" }],
  ])("rejects %s", async (_label, claims) => {
    const token = await forge({ claims }).sign(privateKey);
    expect(await verifyAgentToken(token, publicKey, settings)).toEqual({ ok: false, reason: "BAD_CLAIMS" });
  });

  it("rejects an oversized token even when it is correctly signed", async () => {
    const token = await forge({ claims: { padding: "x".repeat(4096) } }).sign(privateKey);
    expect(await verifyAgentToken(token, publicKey, settings)).toEqual({ ok: false, reason: "MALFORMED" });
  });

  it("rejects a token signed by another key", async () => {
    const attacker = await generateKeyPair("EdDSA");
    const token = await forge().sign(attacker.privateKey);
    expect(await verifyAgentToken(token, publicKey, settings)).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
  });

  it("rejects the wrong token type (token confusion)", async () => {
    const token = await forge({ header: { typ: "aegis-approval+jwt" } }).sign(privateKey);
    expect((await verifyAgentToken(token, publicKey, settings)).ok).toBe(false);
  });

  it('rejects "alg":"none"', async () => {
    const token = new UnsecuredJWT({ analyst_id: "AN-0107", allowed_case_id: "CUS-00999" })
      .setIssuer(settings.issuer)
      .setAudience(settings.audience)
      .setIssuedAt()
      .setExpirationTime("5m")
      .encode();
    expect((await verifyAgentToken(token, publicKey, settings)).ok).toBe(false);
  });

  it("rejects HS256 signed with the public key as the HMAC secret (key confusion)", async () => {
    const secret = new TextEncoder().encode(await exportSPKI(publicKey));
    const token = await forge({ header: { alg: "HS256" }, claims: { allowed_case_id: "CUS-00999" } }).sign(secret);
    expect((await verifyAgentToken(token, publicKey, settings)).ok).toBe(false);
  });

  it("rejects a payload edited after signing", async () => {
    const [header, payload, signature] = (await forge().sign(privateKey)).split(".");
    const claims = JSON.parse(Buffer.from(payload ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
    const edited = Buffer.from(JSON.stringify({ ...claims, allowed_case_id: "CUS-00999" })).toString("base64url");
    const result = await verifyAgentToken(`${header}.${edited}.${signature}`, publicKey, settings);
    expect(result).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
  });
});

describe("mintAgentToken", () => {
  const mint = (ttlSeconds: number) => mintAgentToken(privateKey, settings, { analystId: "AN-0107", allowedCaseId: "CUS-00482", ttlSeconds });

  it.each([901, 0, -1, 1.5, Number.NaN])("refuses a TTL of %s seconds", async (ttl) => {
    await expect(mint(ttl)).rejects.toThrow("ttlSeconds must be an integer from 1 to 900");
  });

  it.each([1, 900])("accepts the boundary TTL of %s seconds", async (ttl) => {
    expect((await verifyAgentToken(await mint(ttl), publicKey, settings)).ok).toBe(true);
  });
});
