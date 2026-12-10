/**
 * PII detectors. Pure functions over strings and key names.
 *
 * DLP here is a safety net against ACCIDENTAL disclosure (an over-sharing
 * upstream, a verbose log line). It is not a barrier against an adversary who
 * controls the data: base64, spelling digits out or splitting a value across
 * fields defeats any pattern matcher. Case scope (Phase 2) is the control that
 * keeps other customers' data out; DLP minimises what the in-scope data exposes.
 */
export const PII_KINDS = ["IBAN", "PASSPORT", "DOB", "PAN"] as const;
export type PiiKind = (typeof PII_KINDS)[number];

/** Field names whose value is PII whatever it looks like. Compared lowercased with _ and - removed. */
const KEY_KINDS: ReadonlyArray<readonly [RegExp, PiiKind]> = [
  [/iban/, "IBAN"],
  [/passport/, "PASSPORT"],
  [/^(dateofbirth|dob|birthdate|birthday)$/, "DOB"],
  [/^(pan|cardnumber|cardno)$/, "PAN"],
];

export function kindForKey(key: string): PiiKind | undefined {
  const normalised = key.toLowerCase().replace(/[_-]/g, "");
  return KEY_KINDS.find(([pattern]) => pattern.test(normalised))?.[1];
}

/** ISO 13616 check: move the first 4 characters to the end, letters to 10..35, then mod 97 must be 1. */
export function isValidIban(candidate: string): boolean {
  const iban = candidate.replace(/ /g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  let remainder = 0;
  for (const ch of iban.slice(4) + iban.slice(0, 4)) {
    const digits = /\d/.test(ch) ? ch : String(ch.charCodeAt(0) - 55);
    for (const d of digits) remainder = (remainder * 10 + Number(d)) % 97;
  }
  return remainder === 1;
}

/** Luhn check for payment card numbers. */
export function isValidPan(candidate: string): boolean {
  const digits = candidate.replace(/[ -]/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

export interface TextMatch {
  readonly kind: PiiKind;
  readonly start: number;
  readonly end: number;
  readonly value: string;
}

interface TextDetector {
  readonly kind: PiiKind;
  /** Must be global. Group "v" (if present) is the PII part of the match. */
  readonly pattern: RegExp;
  readonly validate?: (value: string) => boolean;
}

const TEXT_DETECTORS: readonly TextDetector[] = [
  // Compact or grouped in fours: GB82WEST12345698765432, GB82 WEST 1234 5698 7654 32.
  { kind: "IBAN", pattern: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g, validate: isValidIban },
  { kind: "PAN", pattern: /\b\d(?:[ -]?\d){12,18}\b/g, validate: isValidPan },
  // Passport numbers have no checksum we can rely on across countries, so only with a keyword nearby,
  // and with at least one digit, so the word in "passportNumber" is not taken for a number.
  { kind: "PASSPORT", pattern: /\bpassport(?:\s*(?:no\.?|number|#))?\s*[:#]?\s*(?<v>(?=[A-Z0-9]*\d)[A-Z0-9]{6,9})\b/gi },
  // Dates are everywhere (booking times); only a date introduced as a birth date counts.
  {
    kind: "DOB",
    pattern: /\b(?:DOB|date of birth|born(?: on)?)\s*[:-]?\s*(?<v>\d{4}-\d{2}-\d{2}|\d{2}[/.]\d{2}[/.]\d{4})/gi,
  },
];

/** Every PII occurrence in free text, left to right, without overlaps. */
export function findPii(text: string): TextMatch[] {
  const found: TextMatch[] = [];
  for (const detector of TEXT_DETECTORS) {
    for (const match of text.matchAll(detector.pattern)) {
      const value = match.groups?.["v"] ?? match[0];
      const start = (match.index ?? 0) + match[0].lastIndexOf(value);
      if (detector.validate !== undefined && !detector.validate(value)) continue;
      found.push({ kind: detector.kind, start, end: start + value.length, value });
    }
  }
  found.sort((a, b) => a.start - b.start || b.end - a.end);
  const result: TextMatch[] = [];
  for (const m of found) if (result.length === 0 || m.start >= (result.at(-1)?.end ?? 0)) result.push(m);
  return result;
}
