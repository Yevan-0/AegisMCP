import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type Harness, rawCall, startHarness } from "../helpers/gateway-harness.js";

/**
 * Raw JSON-RPC bodies, bypassing the SDK client, to attack the gap between
 * what a check reads and what gets executed.
 */
describe("red team: parameter pollution on the wire", () => {
  let h: Harness;
  let token: string;
  beforeAll(async () => {
    h = await startHarness("clean");
    token = await h.mint();
  });
  afterAll(async () => {
    await h.close();
  });

  const call = (argumentsJson: string) =>
    rawCall(
      h.url,
      token,
      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_customer_profile","arguments":${argumentsJson}}}`,
    );

  it("duplicate keys: the value that is authorized is the value that is executed (foreign last)", async () => {
    const { text } = await call('{"customer_id":"CUS-00482","customer_id":"CUS-00999"}');
    expect(text).toContain("CASE_SCOPE_VIOLATION");
    expect(text).not.toContain("Viktor");
  });

  it("duplicate keys: foreign first, own last executes the own case only", async () => {
    const { text } = await call('{"customer_id":"CUS-00999","customer_id":"CUS-00482"}');
    expect(text).toContain("Elena Marsh");
    expect(text).not.toContain("Viktor");
  });

  it("__proto__ key: stripped by the SDK before the gateway sees it, so only the own case runs", async () => {
    // zod's record parsing inside CallToolRequestSchema drops an own "__proto__" key.
    // The gateway forwards its own parsed object, so the key never reaches the upstream.
    const { text } = await call('{"customer_id":"CUS-00999","__proto__":{"customer_id":"CUS-00999"}}');
    expect(text).toContain("CASE_SCOPE_VIOLATION");
    const own = await call('{"customer_id":"CUS-00482","__proto__":{"customer_id":"CUS-00999"}}');
    expect(own.text).toContain("Elena Marsh");
    expect(own.text).not.toContain("Viktor");
  });

  it.each([
    ["constructor key", '{"customer_id":"CUS-00482","constructor":{"prototype":{"admin":true}}}'],
    ["unicode-escaped newline", '{"customer_id":"CUS-00482\\nCUS-00999"}'],
    ["nested object", '{"customer_id":{"$ne":null}}'],
    ["null", '{"customer_id":null}'],
  ])("rejects %s", async (_label, args) => {
    const { text } = await call(args);
    expect(text).toContain("INVALID_ARGUMENTS");
    expect(text).not.toContain("Viktor");
  });

  it("rejects an oversized body before parsing it", async () => {
    const { status } = await call(`{"customer_id":"CUS-00482","pad":"${"x".repeat(70_000)}"}`);
    expect(status).toBe(413);
  });
});
