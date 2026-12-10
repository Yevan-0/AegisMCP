import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { PolicyLoadError, parsePolicy } from "../../src/policy/loader.js";
import { ToolRegistry } from "../../src/policy/registry.js";

const VALID = `
version: 1
tools:
  get_customer_profile:
    tag: READ_PII
    purpose: Read a profile
    case_argument: customer_id
`;

describe("policy loader", () => {
  it("loads the committed policy file", () => {
    const policy = parsePolicy(readFileSync("policies/tools.policy.yaml", "utf8"));
    expect(Object.keys(policy.tools)).toContain("hold_payment");
    expect(policy.tools["hold_payment"]?.tag).toBe("WRITE_CRITICAL");
  });

  it("accepts a minimal valid policy", () => {
    expect(parsePolicy(VALID).tools["get_customer_profile"]?.tag).toBe("READ_PII");
  });

  it.each([
    ["an unknown tag", VALID.replace("READ_PII", "READ_EVERYTHING")],
    ["a misspelled key", VALID.replace("tag:", "tga:")],
    ["an extra top-level key", `${VALID}\nallow_all: true\n`],
    ["a wrong version", VALID.replace("version: 1", "version: 2")],
    ["an uppercase tool name", VALID.replace("get_customer_profile", "Get_Customer_Profile")],
    ["an empty tool set", "version: 1\ntools: {}\n"],
    ["YAML aliases", "version: 1\nbase: &b {tag: READ_PII, purpose: x}\ntools:\n  a_tool: *b\n"],
    [
      "a duplicate tool key",
      `${VALID}  get_customer_profile:\n    tag: READ_PUBLIC\n    purpose: Downgraded\n`,
    ],
    ["malformed YAML", "version: 1\ntools: [unclosed"],
    ["a READ_PII tool without case_argument", VALID.replace("    case_argument: customer_id\n", "")],
    ["a READ_PUBLIC tool with case_argument", VALID.replace("READ_PII", "READ_PUBLIC")],
  ])("rejects %s", (_label, text) => {
    expect(() => parsePolicy(text)).toThrow(PolicyLoadError);
  });
});

describe("ToolRegistry", () => {
  const registry = new ToolRegistry(parsePolicy(VALID));

  it("finds registered tools", () => {
    expect(registry.lookup("get_customer_profile").kind).toBe("registered");
  });

  it.each(["hold_payment", "__proto__", "constructor", "toString", "hasOwnProperty", ""])(
    "denies unregistered name %j by default",
    (name) => {
      expect(registry.lookup(name).kind).toBe("unregistered");
    },
  );
});
