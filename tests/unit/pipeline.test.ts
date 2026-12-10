import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import type { AgentClaims } from "../../src/authz/agent-jwt.js";
import { foreignCustomerIds, isRequestInScope } from "../../src/authz/case-scope.js";
import { authorizeCall, authorizeResponse } from "../../src/gateway/pipeline.js";
import type { TrustedTool } from "../../src/pinning/verify.js";

const claims: AgentClaims = { analystId: "AN-0107", allowedCaseId: "CUS-00482", tokenId: "t", issuedAt: 0, expiresAt: 0 };

const trusted = new Map<string, TrustedTool>([
  ["get_customer_profile", { definition: { name: "get_customer_profile", inputSchema: { type: "object" } }, policy: { tag: "READ_PII", purpose: "p", case_argument: "customer_id" }, pin: "x" }],
  ["lookup_sanctions_list", { definition: { name: "lookup_sanctions_list", inputSchema: { type: "object" } }, policy: { tag: "READ_PUBLIC", purpose: "p" }, pin: "x" }],
  ["hold_payment", { definition: { name: "hold_payment", inputSchema: { type: "object" } }, policy: { tag: "WRITE_CRITICAL", purpose: "p", case_argument: "customer_id" }, pin: "x" }],
]);
const lookup = (name: string) => trusted.get(name);
const call = (toolName: string, rawArgs: unknown) => authorizeCall({ claims, toolName, rawArgs }, lookup);
const text = (t: string): CallToolResult => ({ content: [{ type: "text", text: t }] });

describe("authorizeCall", () => {
  it("allows an in-scope read and returns the parsed arguments", () => {
    expect(call("get_customer_profile", { customer_id: "CUS-00482" })).toEqual({
      kind: "allow",
      value: { tool: trusted.get("get_customer_profile"), args: { customer_id: "CUS-00482" }, requiresApproval: false },
    });
  });

  it("marks an in-scope write for the HITL gate instead of deciding it", () => {
    expect(call("hold_payment", { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "r" })).toMatchObject({
      kind: "allow",
      value: { requiresApproval: true },
    });
  });

  it("allows a public tool with no case argument", () => {
    expect(call("lookup_sanctions_list", { name: "Kestrel" }).kind).toBe("allow");
  });

  it.each([
    ["an untrusted tool", "export_customer_records", {}, "TOOL_NOT_TRUSTED"],
    ["invalid arguments", "get_customer_profile", { customer_id: "CUS-00482", x: 1 }, "INVALID_ARGUMENTS"],
    ["another customer's id", "get_customer_profile", { customer_id: "CUS-00999" }, "CASE_SCOPE_VIOLATION"],
    ["an out-of-scope write (scope checked before approval)", "hold_payment", { customer_id: "CUS-00999", transaction_id: "TX-200511", reason: "r" }, "CASE_SCOPE_VIOLATION"],
  ])("denies %s", (_label, tool, args, code) => {
    expect(call(tool, args)).toMatchObject({ kind: "deny", code });
  });
});

describe("case scope helpers", () => {
  it("requires an own string property equal to the allowed case", () => {
    expect(isRequestInScope({ customer_id: "CUS-00482" }, "customer_id", "CUS-00482")).toBe(true);
    expect(isRequestInScope({}, "customer_id", "CUS-00482")).toBe(false);
    expect(isRequestInScope(Object.create({ customer_id: "CUS-00482" }) as Record<string, unknown>, "customer_id", "CUS-00482")).toBe(false);
  });

  it("finds foreign ids anywhere in a result, including malformed ones", () => {
    const result: CallToolResult = {
      content: [{ type: "text", text: '{"rows":[{"customerId":"CUS-00482"},{"customerId":"CUS-00999"}]}' }],
      structuredContent: { nested: { ref: "CUS-004821" } },
    };
    expect(foreignCustomerIds(result, "CUS-00482")).toEqual(["CUS-00999", "CUS-004821"]);
  });
});

describe("authorizeResponse", () => {
  it("passes a result that only mentions the allowed case", () => {
    expect(authorizeResponse(text('{"customerId":"CUS-00482"}'), claims).kind).toBe("allow");
  });

  it("blocks a result that mentions any other customer", () => {
    expect(authorizeResponse(text('[{"customerId":"CUS-00482"},{"customerId":"CUS-00999"}]'), claims)).toMatchObject({
      kind: "deny",
      code: "RESPONSE_SCOPE_VIOLATION",
    });
  });
});
