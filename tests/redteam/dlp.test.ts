import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { verifyAuditLog } from "../../src/audit/verify.js";
import type { AuditSink } from "../../src/audit/logger.js";
import { APPROVAL_META_KEY } from "../../src/hitl/gate.js";
import { approvalRequestId, resultText, startHarness } from "../helpers/gateway-harness.js";

const RAW_PII = ["533401927", "GB82WEST12345698765432", "1984-03-17", "DE89370400440532013000"];

describe("red team: sensitive information disclosure", () => {
  it("the agent sees masked PII, never the raw values", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      const text = resultText(await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } }));
      expect(text).toContain("Elena Marsh");
      expect(text).toContain("GB…5432");
      for (const raw of RAW_PII) expect(text).not.toContain(raw);
    } finally {
      await h.close();
    }
  });

  it("the audit log holds no raw PII from arguments or results, and verifies", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00482" } });
      await agent.callTool({ name: "search_transactions", arguments: { customer_id: "CUS-00482" } });
      const hold = { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "Funds to GB82WEST12345698765432, passport 533401927" };
      const parked = await agent.callTool({ name: "hold_payment", arguments: hold });
      const token = await h.approve(approvalRequestId(parked));
      await agent.callTool({ name: "hold_payment", arguments: hold, _meta: { [APPROVAL_META_KEY]: token } });
      h.audit.close();

      const log = readFileSync(h.auditLogPath, "utf8");
      for (const raw of RAW_PII) expect(log).not.toContain(raw);
      expect(log).toContain("[IBAN]");
      const events = log.trim().split("\n").map((l) => (JSON.parse(l) as { event: string }).event);
      expect(events).toEqual(expect.arrayContaining(["call.forwarding", "call.allowed", "hitl.pending", "hitl.approved"]));
      const report = verifyAuditLog(log, readFileSync(h.auditCheckpointPath, "utf8"), h.auditPublicKey);
      expect(report.ok).toBe(true);
    } finally {
      await h.close();
    }
  });

  it("every denial is audited too", async () => {
    const h = await startHarness();
    try {
      const agent = await h.connectAgent(await h.mint());
      await agent.callTool({ name: "get_customer_profile", arguments: { customer_id: "CUS-00999" } });
      const log = readFileSync(h.auditLogPath, "utf8");
      expect(log).toContain('"event":"call.denied"');
      expect(log).toContain("CASE_SCOPE_VIOLATION");
    } finally {
      await h.close();
    }
  });
});

describe("red team: audit failure fails closed", () => {
  it("if the audit write fails, the write tool never executes", async () => {
    let healthy = true;
    const sink: AuditSink = {
      append: () => {
        if (!healthy) throw new Error("disk full");
      },
      close: () => undefined,
    };
    const h = await startHarness("clean", { auditSinks: { log: sink, checkpoints: sink } });
    try {
      const agent = await h.connectAgent(await h.mint());
      const hold = { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "Structuring" };
      const token = await h.approve(approvalRequestId(await agent.callTool({ name: "hold_payment", arguments: hold })));
      healthy = false;
      const result = await agent.callTool({ name: "hold_payment", arguments: hold, _meta: { [APPROVAL_META_KEY]: token } });
      expect(resultText(result)).toContain("(UNAVAILABLE)");

      healthy = true;
      const check = await agent.callTool({ name: "search_transactions", arguments: { customer_id: "CUS-00482" } });
      expect(resultText(check)).toContain('"transactionId":"TX-100231"');
      expect(resultText(check)).not.toContain('"status":"HELD"');
    } finally {
      await h.close();
    }
  });
});
