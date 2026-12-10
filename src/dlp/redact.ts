import { findPii, kindForKey, type PiiKind } from "./detectors.js";

/**
 * mask:   for the agent. Keeps enough to tell values apart (country and last 4 of
 *         an IBAN, birth year) and drops the rest.
 * remove: for the audit log. Only the kind survives: "[IBAN]". No hash either:
 *         a 9-digit passport number hashed without a secret key is reversed by
 *         trying all 10^9 values.
 */
export type RedactionMode = "mask" | "remove";

export type Finding = PiiKind | "INVISIBLE_CHARS" | "UNINSPECTABLE_CONTENT";
export type Findings = Partial<Record<Finding, number>>;

function bump(findings: Findings, kind: Finding, by = 1): void {
  findings[kind] = (findings[kind] ?? 0) + by;
}

export function maskValue(kind: PiiKind, value: string, mode: RedactionMode): string {
  if (mode === "remove") return `[${kind}]`;
  const compact = value.replace(/[ -]/g, "");
  switch (kind) {
    case "IBAN":
      return `${compact.slice(0, 2)}…${compact.slice(-4)}`;
    case "PAN":
      return `…${compact.slice(-4)}`;
    case "PASSPORT":
      return `…${compact.slice(-3)}`;
    case "DOB": {
      const year = /\d{4}/.exec(value)?.[0] ?? "****";
      return `${year}-**-**`;
    }
  }
}

/**
 * Unicode control (Cc, except tab and newline) and format (Cf) characters.
 * Cf includes the tag block U+E0000..U+E007F used for "ASCII smuggling":
 * instructions invisible to a human reviewer but read by the model.
 */
const INVISIBLE = /(?![\t\n])[\p{Cc}\p{Cf}]/gu;

export function redactText(text: string, mode: RedactionMode, findings: Findings): string {
  const visible = text.replace(INVISIBLE, () => {
    bump(findings, "INVISIBLE_CHARS");
    return "";
  });

  // JSON payloads are redacted structurally, so field names like "passportNumber" count.
  const trimmed = visible.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(visible);
      return JSON.stringify(redactValue(parsed, mode, findings));
    } catch {
      // Not JSON after all: fall through to text detection.
    }
  }

  let out = "";
  let last = 0;
  for (const match of findPii(visible)) {
    out += visible.slice(last, match.start) + maskValue(match.kind, match.value, mode);
    last = match.end;
    bump(findings, match.kind);
  }
  return out + visible.slice(last);
}

/** Recursively redacts a JSON value. Keys are checked as well as values. */
export function redactValue(value: unknown, mode: RedactionMode, findings: Findings, key?: string): unknown {
  const keyKind = key === undefined ? undefined : kindForKey(key);
  if (keyKind !== undefined && (typeof value === "string" || typeof value === "number")) {
    bump(findings, keyKind);
    return maskValue(keyKind, String(value), mode);
  }
  if (typeof value === "string") return redactText(value, mode, findings);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, mode, findings));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      out[redactText(k, mode, findings)] = redactValue(v, mode, findings, k);
    }
    return out;
  }
  return value;
}
