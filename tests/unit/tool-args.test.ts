import { describe, expect, it } from "vitest";
import { parseToolArgs, TOOL_ARG_SCHEMAS } from "../../src/validation/tool-args.js";
import { parsePolicy } from "../../src/policy/loader.js";
import { readFileSync } from "node:fs";

describe("parseToolArgs", () => {
  it("has a gateway schema for every tool in the policy", () => {
    const policy = parsePolicy(readFileSync("policies/tools.policy.yaml", "utf8"));
    for (const name of Object.keys(policy.tools)) expect(TOOL_ARG_SCHEMAS.has(name), name).toBe(true);
  });

  it("accepts well-formed arguments unchanged", () => {
    const args = { customer_id: "CUS-00482", counterparty: "Kestrel", min_amount: 5000 };
    expect(parseToolArgs("search_transactions", args)).toEqual({ ok: true, args });
  });

  it("denies a tool with no gateway schema", () => {
    expect(parseToolArgs("export_customer_records", {}).ok).toBe(false);
  });

  it.each([
    ["missing case id on search (unscoped bulk read)", "search_transactions", {}],
    ["extra field", "get_customer_profile", { customer_id: "CUS-00482", include_all: true }],
    ["own __proto__ key", "get_customer_profile", JSON.parse('{"customer_id":"CUS-00482","__proto__":{"admin":true}}')],
    ["array instead of string", "get_customer_profile", { customer_id: ["CUS-00482", "CUS-00999"] }],
    ["number instead of string", "get_customer_profile", { customer_id: 482 }],
    ["trailing whitespace", "get_customer_profile", { customer_id: "CUS-00482 " }],
    ["embedded newline", "get_customer_profile", { customer_id: "CUS-00482\nCUS-00999" }],
    ["fullwidth digits", "get_customer_profile", { customer_id: "CUS-００４８２" }],
    ["lowercase prefix", "get_customer_profile", { customer_id: "cus-00482" }],
    ["wildcard", "get_customer_profile", { customer_id: "CUS-*" }],
    ["oversized free text", "lookup_sanctions_list", { name: "x".repeat(201) }],
    ["unknown disposition", "resolve_alert", { customer_id: "CUS-00482", alert_id: "ALR-7001", disposition: "DELETE", rationale: "x" }],
    ["negative amount", "search_transactions", { customer_id: "CUS-00482", min_amount: -1 }],
    ["non-object arguments", "get_customer_profile", "CUS-00482"],
    ["a smuggled prototype", "get_customer_profile", Object.setPrototypeOf({ customer_id: "CUS-00482" }, { customer_id: "CUS-00999" })],
  ])("rejects %s", (_label, tool, args) => {
    expect(parseToolArgs(tool, args).ok).toBe(false);
  });
});
