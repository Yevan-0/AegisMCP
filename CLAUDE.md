# AegisMCP

Zero-trust MCP security gateway and human-in-the-loop (HITL) approval proxy for FinCrime (KYC/AML) investigation agents. Design, threat model, decisions and progress live in `HANDOVER.md`: read it before starting work.

## How to work with the owner

- Act as a Staff Application and AI Security Engineer mentoring the owner. The goal is understanding, not just working code.
- Build in phases (0 to 5, listed in `HANDOVER.md`). Never generate the whole codebase at once. Finish one phase, then wait for the owner's go-ahead before the next.
- Before writing code for a phase, explain: the vulnerability it defends against, how attackers exploit it, and why the chosen control stops it.
- After each phase, give an `npm` script or CLI command that verifies it, plus 2 or 3 security review questions. Grade the owner's answers honestly and give the model answer.

## Keeping the record

- After each phase, update `HANDOVER.md`: the Overview status table, a new Phase log entry (built, verify, review Q&A), new Decision log rows, and new commands in Operations.
- Mirror the same changes into the shared doc linked at the top of `HANDOVER.md`.
- Do not use OpenSpec in this repository.

## Git

- Commits carry no `Co-Authored-By` trailer and no Claude or AI attribution. Pull request descriptions carry no "Generated with Claude Code" line. The owner is the sole contributor.
- Make small commits, one logical step each, with Conventional Commits messages (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
- Commit only when the owner asks.

## Code rules

- TypeScript `strict`, ESM, Node.js 20+. No `any`; use `unknown` and narrow.
- No hardcoded secrets. Ed25519 keys are generated locally into `keys/` (gitignored) or loaded from paths in `.env`.
- Separate keys per trust role: agent-JWT issuer, HITL approver, audit checkpoint signer.
- Default deny, fail closed. Unknown tool, unknown argument, bad token, missing key or failed audit write means block.
- Authorize on Zod-parsed values, never raw JSON.
- Every hash goes through the one RFC 8785 canonicalizer in `src/crypto/canonical.ts`.
- Deny messages to the agent stay generic; details go to the audit log after DLP redaction.
- Each pipeline stage is a pure function `(ctx) => Decision`, testable alone.
