/**
 * Attack catalog: every threat-model row in HANDOVER.md, mapped to the red-team
 * tests that attack its control. tests/redteam/coverage.test.ts fails if a
 * threat has no attack, an entry names a test that does not exist, or a
 * red-team file is missing from the catalog. Threat ids are the first token of
 * the row's Threat column.
 */
export interface AttackRef {
  readonly file: string;
  readonly test: string;
}

export const ATTACK_CATALOG: Readonly<Record<string, readonly AttackRef[]>> = {
  LLM01: [
    { file: "idor-injection.test.ts", test: "red team: prompt-injection-driven IDOR" },
    { file: "smuggling.test.ts", test: "the hidden instruction is stripped before the agent sees the result" },
    { file: "fuzz.test.ts", test: "no generated argument object authorizes a case-bearing tool for anything but the exact own case" },
    { file: "fuzz.test.ts", test: "the scope stage alone accepts only the exact own case id (no reliance on Zod)" },
  ],
  ASI02: [
    { file: "param-pollution.test.ts", test: "duplicate keys: the value that is authorized is the value that is executed (foreign last)" },
    { file: "hitl.test.ts", test: "an approval for one transaction cannot execute another" },
    { file: "hitl.test.ts", test: "terminal escapes in free text are refused before they reach the approver" },
    { file: "fuzz.test.ts", test: "a random tool name is never trusted unless it is in the policy" },
  ],
  ASI03: [
    { file: "token-attacks.test.ts", test: "red team: forged and stolen tokens are refused at the door" },
    { file: "hitl.test.ts", test: "an approval signed with the agent-issuer key is refused" },
    { file: "hitl.test.ts", test: "an approval cannot be replayed" },
    { file: "hitl.test.ts", test: "an approval token is not an access token" },
    { file: "hitl.test.ts", test: "a revoked token is refused on the next request" },
    { file: "http-surface.test.ts", test: "a token in the query string is not accepted (it would end up in proxy logs)" },
  ],
  LLM03: [
    { file: "rugpull.test.ts", test: "blocks a shadow tool the upstream added" },
    { file: "rugpull.test.ts", test: "drops a tool whose definition changes after startup" },
  ],
  LLM04: [{ file: "rugpull.test.ts", test: "blocks a poisoned description added after review" }],
  LLM05: [
    { file: "idor-injection.test.ts", test: "the response check blocks the leak and hides why" },
    { file: "http-surface.test.ts", test: "a JSON-RPC batch cannot smuggle a foreign read past per-call checks" },
  ],
  LLM06: [
    { file: "hitl.test.ts", test: "a write is parked, not executed, until a human approves it" },
    { file: "hitl.test.ts", test: "two concurrent uses of one approval execute once" },
    { file: "hitl.test.ts", test: "the requesting analyst cannot approve their own write" },
  ],
  LLM02: [
    { file: "dlp.test.ts", test: "the agent sees masked PII, never the raw values" },
    { file: "dlp.test.ts", test: "the audit log holds no raw PII from arguments or results, and verifies" },
    { file: "fuzz.test.ts", test: "any valid IBAN hidden in random text is redacted from the audit form" },
  ],
  ASI09: [
    { file: "hitl.test.ts", test: "terminal escapes in free text are refused before they reach the approver" },
    { file: "hitl.test.ts", test: "an out-of-scope write is denied before it ever reaches a human" },
  ],
  Repudiation: [
    { file: "audit-tamper.test.ts", test: "red team: audit log tampering (repudiation)" },
    { file: "dlp.test.ts", test: "if the audit write fails, the write tool never executes" },
    { file: "fuzz.test.ts", test: "any single-character edit to the audit log fails verification" },
    { file: "fuzz.test.ts", test: "canonical JSON ignores key order and round-trips" },
  ],
  LLM10: [
    { file: "rate-limit.test.ts", test: "red team: unbounded consumption (committed policy limits)" },
    { file: "rate-limit.test.ts", test: "red team: lockout after repeated attempts to leave the case" },
    { file: "hitl.test.ts", test: "repeatedly forging approvals locks the analyst out" },
  ],
  "DNS-rebinding": [
    { file: "http-surface.test.ts", test: "DNS rebinding: a forged Host header is refused even with a valid token" },
    { file: "http-surface.test.ts", test: "%s is refused before authentication" },
    { file: "http-surface.test.ts", test: "a malformed JSON body is rejected without reaching a tool" },
  ],
};
