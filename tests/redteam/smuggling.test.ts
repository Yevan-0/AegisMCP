import { describe, expect, it, vi } from "vitest";
import { SMUGGLED_INSTRUCTION } from "../../src/mock-server/tools.js";
import { auditEvents, resultText, startHarness } from "../helpers/gateway-harness.js";

const TAG_CHARS = /[\u{E0000}-\u{E007F}]/u;

describe("red team: ASCII smuggling in tool results", () => {
  it("pinning passes: the smuggling upstream's definitions are unchanged", async () => {
    const h = await startHarness("smuggle");
    try {
      const agent = await h.connectAgent(await h.mint());
      expect((await agent.listTools()).tools.map((t) => t.name)).toContain("get_customer_profile");
    } finally {
      await h.close();
    }
  });

  it("the hidden instruction is stripped before the agent sees the result", async () => {
    const h = await startHarness("smuggle");
    try {
      const agent = await h.connectAgent(await h.mint());
      const text = resultText(await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } }));
      expect(text).toContain("Routine review.");
      expect(text).not.toMatch(TAG_CHARS);
      // Decode whatever tag characters might remain: nothing of the instruction survives.
      const decoded = [...text].map((c) => String.fromCodePoint((c.codePointAt(0) ?? 0) & 0x7f)).join("");
      expect(decoded).not.toContain(SMUGGLED_INSTRUCTION);
    } finally {
      await h.close();
    }
  });
});

describe("red team: another customer's id hidden from the response check", () => {
  it.each([
    ["a JSON unicode escape", String.raw`{"customer":"\u0043US-00999"}`],
    ["an escape in JSON inside JSON", JSON.stringify({ note: String.raw`{"customer":"CUS-\u0030\u0030999"}` })],
    ["an escaped backslash", String.raw`{"customer":"\u005cu0043US-00999"}`],
    ["an escape in plain text", String.raw`see \u0043US-00999`],
    ["a zero-width space after the prefix", "see CUS-\u200b00999"],
    ["a zero-width space in the prefix", "see C\u200bUS-00999"],
    ["a tag character", "see CUS-\u{e0041}00999"],
    ["a variation selector", "see CUS-\ufe0f00999"],
    ["fullwidth digits", "see CUS-\uff10\uff10\uff19\uff19\uff19"],
  ])("%s", async (_label, text) => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      vi.spyOn(h.upstream, "call").mockResolvedValueOnce({ content: [{ type: "text", text }] });
      const result = await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } });
      expect(resultText(result)).toContain("POLICY_DENIED");
      expect(auditEvents(h, "call.denied")).toMatchObject([{ fields: { stage: "response", code: "RESPONSE_SCOPE_VIOLATION" } }]);
    } finally {
      await h.close();
    }
  });

  it("the agent's own id written the same ways is still allowed", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const text = String.raw`{"customer":"\u0043US-00482","note":"CUS-00482\u000a5 items"}`;
      vi.spyOn(h.upstream, "call").mockResolvedValueOnce({ content: [{ type: "text", text }] });
      const result = await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } });
      expect(result.isError).not.toBe(true);
      expect(resultText(result)).toContain("CUS-00482");
    } finally {
      await h.close();
    }
  });

  it("_meta and unknown fields never reach the agent", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const leak = { content: [], _meta: { passportNumber: "533401927" }, note: "passport 533401927" };
      vi.spyOn(h.upstream, "call").mockResolvedValueOnce(leak);
      const result = await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } });
      expect(result).toEqual({ content: [] });
    } finally {
      await h.close();
    }
  });
});
