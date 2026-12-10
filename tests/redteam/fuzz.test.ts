import fc from "fast-check";
import { generateKeyPair } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import type { AgentClaims } from "../../src/authz/agent-jwt.js";
import { isRequestInScope } from "../../src/authz/case-scope.js";
import { AuditLog } from "../../src/audit/logger.js";
import { verifyAuditLog } from "../../src/audit/verify.js";
import { canonicalize } from "../../src/crypto/canonical.js";
import { redactText } from "../../src/dlp/redact.js";
import { authorizeCall } from "../../src/gateway/pipeline.js";
import type { TrustedTool } from "../../src/pinning/verify.js";
import { loadPolicy } from "../../src/policy/loader.js";

/**
 * Property-based attacks. Hand-written tests check the inputs someone thought
 * of; these check invariants over thousands of generated inputs, and shrink any
 * counterexample to the smallest one that still breaks the rule.
 * Seeded, so a failure reproduces exactly.
 */
const RUNS = { numRuns: 500, seed: 20261211 };

const OWN = "CUS-00482";
const claims: AgentClaims = { analystId: "AN-0107", allowedCaseId: OWN, tokenId: "t", issuedAt: 0, expiresAt: 0 };

let trusted: Map<string, TrustedTool>;
beforeAll(async () => {
  const policy = await loadPolicy("policies/tools.policy.yaml");
  trusted = new Map(
    Object.entries(policy.tools).map(([name, toolPolicy]) => [
      name,
      { definition: { name, inputSchema: { type: "object" } }, policy: toolPolicy, pin: "x" },
    ]),
  );
});

/** Values an attacker would try in a customer_id slot. */
const customerIdLike = fc.oneof(
  fc.constant(OWN),
  fc.constant("CUS-00999"),
  fc.stringMatching(/^CUS-\d{1,7}$/),
  fc.constantFrom(` ${OWN}`, `${OWN}\n`, `${OWN}\u0000`, OWN.toLowerCase(), "CUS-００４８２", `${OWN},CUS-00999`),
  fc.string(),
  fc.integer(),
  fc.constant(null),
  fc.array(fc.constant(OWN)),
  fc.dictionary(fc.string(), fc.constant(OWN)),
);

const argsLike = fc.oneof(
  fc.record({ customer_id: customerIdLike }, { requiredKeys: [] }),
  fc.dictionary(fc.string(), fc.jsonValue()).map((d) => ({ ...d, customer_id: OWN })),
  fc.anything(),
);

/** ISO 13616: compute the two check digits for a country and BBAN. */
function makeIban(country: string, bban: string): string {
  const rearranged = `${bban}${country}00`;
  let remainder = 0;
  for (const ch of rearranged) {
    const digits = /\d/.test(ch) ? ch : String(ch.charCodeAt(0) - 55);
    for (const d of digits) remainder = (remainder * 10 + Number(d)) % 97;
  }
  return `${country}${String(98 - remainder).padStart(2, "0")}${bban}`;
}

describe("red team: property-based attacks", () => {
  it("no generated argument object authorizes a case-bearing tool for anything but the exact own case", () => {
    const caseTools = [...trusted.values()].filter((t) => t.policy.case_argument !== undefined).map((t) => t.definition.name);
    fc.assert(
      fc.property(fc.constantFrom(...caseTools), argsLike, (tool, args) => {
        const decision = authorizeCall({ claims, toolName: tool, rawArgs: args }, (n) => trusted.get(n));
        if (decision.kind === "allow") {
          expect(decision.value.args["customer_id"]).toBe(OWN);
          expect(Object.getPrototypeOf(decision.value.args)).toBe(Object.prototype);
        }
      }),
      RUNS,
    );
  });

  it("the scope stage alone accepts only the exact own case id (no reliance on Zod)", () => {
    // Zod's ^CUS-\d{5}$ already blocks "CUS-004821" upstream of this stage. Each
    // stage must hold on its own, so the scope check is attacked directly too.
    const nearMiss = fc.oneof(customerIdLike, fc.string().map((tail) => OWN + tail), fc.string().map((head) => head + OWN));
    fc.assert(
      fc.property(nearMiss, (value) => {
        if (isRequestInScope({ customer_id: value }, "customer_id", OWN)) expect(value).toBe(OWN);
      }),
      RUNS,
    );
  });

  it("a random tool name is never trusted unless it is in the policy", () => {
    fc.assert(
      fc.property(fc.string(), fc.anything(), (name, args) => {
        const decision = authorizeCall({ claims, toolName: name, rawArgs: args }, (n) => trusted.get(n));
        if (!trusted.has(name)) expect(decision).toMatchObject({ kind: "deny", code: "TOOL_NOT_TRUSTED" });
      }),
      RUNS,
    );
  });

  it("canonical JSON ignores key order and round-trips", () => {
    fc.assert(
      fc.property(fc.dictionary(fc.string(), fc.jsonValue({ noUnicodeString: false })), (obj) => {
        const reversed = Object.fromEntries(Object.entries(obj).reverse());
        expect(canonicalize(reversed)).toBe(canonicalize(obj));
        expect(canonicalize(JSON.parse(canonicalize(obj)))).toBe(canonicalize(obj));
      }),
      { ...RUNS, numRuns: 300 },
    );
  });

  it("any valid IBAN hidden in random text is redacted from the audit form", () => {
    const country = fc.constantFrom("GB", "DE", "FR", "NL", "CH");
    const bban = fc.stringMatching(/^[A-Z0-9]{14,18}$/);
    const filler = fc.string({ unit: fc.constantFrom("a", "b", " ", ".", ":", "-", "x") });
    fc.assert(
      fc.property(country, bban, filler, filler, (cc, b, before, after) => {
        const iban = makeIban(cc, b);
        const out = redactText(`${before} ${iban} ${after}`, "remove", {});
        expect(out).not.toContain(iban);
        expect(out).toContain("[IBAN]");
      }),
      RUNS,
    );
  });

  it("any single-character edit to the audit log fails verification", async () => {
    const keys = await generateKeyPair("EdDSA");
    const lines: string[] = [];
    const sink = { append: (line: string) => void lines.push(line), close: () => undefined };
    const checkpoints: string[] = [];
    const cpSink = { append: (line: string) => void checkpoints.push(line), close: () => undefined };
    const log = AuditLog.open({
      logPath: "unused",
      checkpointPath: "unused",
      signerPrivateKey: keys.privateKey,
      signerPublicKey: keys.publicKey,
      checkpointEvery: 4,
      sinks: { log: sink, checkpoints: cpSink },
    });
    for (let i = 0; i < 8; i += 1) log.append("info", "call.allowed", { analyst: "AN-0107", tool: "get_customer_profile", n: i });
    log.close();
    const original = lines.join("");
    const cpText = checkpoints.join("");
    expect(verifyAuditLog(original, cpText, keys.publicKey).ok).toBe(true);

    fc.assert(
      fc.property(fc.nat({ max: original.length - 1 }), fc.constantFrom(..."0123456789abcdefAN-:\"{}x"), (pos, ch) => {
        fc.pre(original[pos] !== ch && original[pos] !== "\n");
        const tampered = original.slice(0, pos) + ch + original.slice(pos + 1);
        expect(verifyAuditLog(tampered, cpText, keys.publicKey).ok).toBe(false);
      }),
      { ...RUNS, numRuns: 300 },
    );
  });
});
