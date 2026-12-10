import { exportSPKI, generateKeyPair, SignJWT, UnsecuredJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type Harness, rawCall, startHarness, TOKEN_SETTINGS } from "../helpers/gateway-harness.js";

const LIST = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
const now = () => Math.floor(Date.now() / 1000);

describe("red team: forged and stolen tokens are refused at the door", () => {
  let h: Harness;
  beforeAll(async () => {
    h = await startHarness("clean");
  });
  afterAll(async () => {
    await h.close();
  });

  const forge = (claims: Record<string, unknown> = {}, header: Record<string, unknown> = {}, iat = now(), exp = iat + 300) =>
    new SignJWT({ analyst_id: "AN-0107", allowed_case_id: "CUS-00999", ...claims })
      .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", ...header })
      .setIssuer(String(claims["iss"] ?? TOKEN_SETTINGS.issuer))
      .setAudience(String(claims["aud"] ?? TOKEN_SETTINGS.audience))
      .setIssuedAt(iat)
      .setExpirationTime(exp)
      .setJti("6b1a5f0e-2a5c-4c8e-9d7e-1f2a3b4c5d6e");

  it("accepts a valid token", async () => {
    expect((await rawCall(h.url, await h.mint(), LIST)).status).toBe(200);
  });

  it("rejects a request with no Authorization header", async () => {
    const response = await fetch(h.url, { method: "POST", headers: { "content-type": "application/json" }, body: LIST });
    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toContain("invalid_token");
  });

  const attacks: ReadonlyArray<readonly [string, () => Promise<string>]> = [
    ["expired", () => forge({}, {}, now() - 900, now() - 300).sign(h.issuerPrivateKey)],
    ["lifetime above maximum", () => forge({}, {}, now(), now() + 7200).sign(h.issuerPrivateKey)],
    ["signed by an attacker key", async () => forge().sign((await generateKeyPair("EdDSA")).privateKey)],
    ['"alg":"none"', async () => new UnsecuredJWT({ analyst_id: "AN-0107", allowed_case_id: "CUS-00999" }).setIssuer(TOKEN_SETTINGS.issuer).setAudience(TOKEN_SETTINGS.audience).setIssuedAt().setExpirationTime("5m").encode()],
    ["HS256 with the public key as secret", async () => forge({}, { alg: "HS256" }).sign(new TextEncoder().encode(await exportSPKI(h.issuerPublicKey)))],
    ["wrong typ", () => forge({}, { typ: "JWT" }).sign(h.issuerPrivateKey)],
    ["wrong audience", () => forge({ aud: "other-service" }).sign(h.issuerPrivateKey)],
    [
      "case id edited after signing",
      async () => {
        const [head, payload, sig] = (await h.mint()).split(".");
        const claims = JSON.parse(Buffer.from(payload ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
        return `${head}.${Buffer.from(JSON.stringify({ ...claims, allowed_case_id: "CUS-00999" })).toString("base64url")}.${sig}`;
      },
    ],
  ];

  it.each(attacks)("rejects a token that is %s", async (_label, makeToken) => {
    const { status, text } = await rawCall(h.url, await makeToken(), LIST);
    expect(status).toBe(401);
    expect(text).not.toContain("get_customer_profile");
  });
});
