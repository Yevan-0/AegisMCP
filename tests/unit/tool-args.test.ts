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
    ["transaction id with a prefix", "hold_payment", { customer_id: "CUS-00482", transaction_id: "XTX-100231", reason: "x" }],
    ["transaction id with a extra digit", "hold_payment", { customer_id: "CUS-00482", transaction_id: "TX-1002310", reason: "x" }],
    ["alert id with a prefix", "resolve_alert", { customer_id: "CUS-00482", alert_id: "XALR-7001", disposition: "FALSE_POSITIVE", rationale: "x" }],
    ["alert id with a extra digit", "resolve_alert", { customer_id: "CUS-00482", alert_id: "ALR-70011", disposition: "FALSE_POSITIVE", rationale: "x" }],
    ["negative amount", "search_transactions", { customer_id: "CUS-00482", min_amount: -1 }],
    ["non-object arguments", "get_customer_profile", "CUS-00482"],
    ["a smuggled prototype", "get_customer_profile", Object.setPrototypeOf({ customer_id: "CUS-00482" }, { customer_id: "CUS-00999" })],
  ])("rejects %s", (_label, tool, args) => {
    expect(parseToolArgs(tool, args).ok).toBe(false);
  });

  it.each(["FALSE_POSITIVE", "ESCALATED_SAR", "NO_FURTHER_ACTION"])("accepts the disposition %s", (disposition) => {
    const args = { customer_id: "CUS-00482", alert_id: "ALR-7001", disposition, rationale: "x" };
    expect(parseToolArgs("resolve_alert", args)).toEqual({ ok: true, args });
  });

  it("accepts an object without a prototype (it has nothing to smuggle)", () => {
    const args: unknown = Object.assign(Object.create(null), { customer_id: "CUS-00482" });
    expect(parseToolArgs("get_customer_profile", args)).toEqual({ ok: true, args: { customer_id: "CUS-00482" } });
  });

  // The issues go to the audit log: they are how an operator learns what was wrong.
  it.each([
    ["an unknown tool", "nope", {}, 'no gateway schema for tool "nope"'],
    ["null", "get_customer_profile", null, "(root): arguments must be a plain JSON object"],
    ["an array", "get_customer_profile", [], "(root): arguments must be a plain JSON object"],
    ["absent arguments", "get_customer_profile", undefined, expect.stringMatching(/^customer_id: /)],
    ["an unknown key", "get_customer_profile", { customer_id: "CUS-00482", all: true }, expect.stringMatching(/^\(root\): .*all/)],
    ["a control character", "lookup_sanctions_list", { name: "a\u0007" }, "name: control and invisible formatting characters are not allowed"],
  ])("explains %s", (_label, tool, args, issue) => {
    expect(parseToolArgs(tool, args)).toEqual({ ok: false, issues: [issue] });
  });
});
