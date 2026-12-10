import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { type Findings, redactText, redactValue } from "./redact.js";

export interface RedactedResult {
  readonly result: CallToolResult;
  readonly findings: Findings;
}

/**
 * Stage 9: DLP on a result before the agent sees it. Pure.
 * Text and structured content are masked. Content the gateway cannot inspect
 * (image, audio, binary resources) is replaced, not passed through: default deny.
 */
export function redactToolResult(result: CallToolResult): RedactedResult {
  const findings: Findings = {};
  const content = result.content.map((item) => {
    if (item.type === "text") return { type: "text" as const, text: redactText(item.text, "mask", findings) };
    if (item.type === "resource" && "text" in item.resource) {
      return { ...item, resource: { ...item.resource, text: redactText(item.resource.text, "mask", findings) } };
    }
    findings.UNINSPECTABLE_CONTENT = (findings.UNINSPECTABLE_CONTENT ?? 0) + 1;
    return { type: "text" as const, text: "[content removed by AegisMCP: not inspectable]" };
  });
  const redacted: CallToolResult = { ...result, content };
  if (result.structuredContent !== undefined) {
    redacted.structuredContent = redactValue(result.structuredContent, "mask", findings) as Record<string, unknown>;
  }
  return { result: redacted, findings };
}
