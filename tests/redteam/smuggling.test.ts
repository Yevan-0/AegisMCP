import { describe, expect, it } from "vitest";
import { SMUGGLED_INSTRUCTION } from "../../src/mock-server/tools.js";
import { resultText, startHarness } from "../helpers/gateway-harness.js";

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
