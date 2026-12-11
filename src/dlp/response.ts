import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { type Finding, type Findings, redactText, redactValue } from "./redact.js";

export interface RedactedResult {
  readonly result: CallToolResult;
  readonly findings: Findings;
}

/**
 * Stage 9: DLP on a result before the agent sees it. Pure.
 * Text and structured content are masked. Content the gateway cannot inspect
 * (image, audio, binary resources) is replaced, not passed through: default deny.
 *
 * The result is rebuilt from known fields only. `_meta`, annotations and any
 * field the gateway does not know are dropped: they would reach the agent unread.
 */
export function redactToolResult(result: CallToolResult): RedactedResult {
  const findings: Findings = {};
  const content = result.content.map((item) => {
    if (item.type === "text") return { type: "text" as const, text: redactText(item.text, "mask", findings) };
    if (item.type === "resource" && "text" in item.resource) {
      const { uri, mimeType, text } = item.resource;
      return {
        type: "resource" as const,
        resource: {
          uri: redactText(uri, "mask", findings),
          ...(mimeType === undefined ? {} : { mimeType: redactText(mimeType, "mask", findings) }),
          text: redactText(text, "mask", findings),
        },
      };
    }
    findings.UNINSPECTABLE_CONTENT = (findings.UNINSPECTABLE_CONTENT ?? 0) + 1;
    return { type: "text" as const, text: "[content removed by AegisMCP: not inspectable]" };
  });
  const redacted: CallToolResult = { content, ...(result.isError === undefined ? {} : { isError: result.isError }) };
  if (result.structuredContent !== undefined) {
    redacted.structuredContent = redactValue(result.structuredContent, "mask", findings) as Record<string, unknown>;
  }
  return { result: redacted, findings };
}

/**
 * Findings as audit-log fields. A list, not { PASSPORT: 1 }: the audit log
 * redacts by key name, so it would replace the count with "[PASSPORT]".
 */
export function findingCounts(findings: Findings): { kind: Finding; count: number }[] {
  return Object.entries(findings).map(([kind, count]) => ({ kind: kind as Finding, count }));
}
