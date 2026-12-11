import { describe, expect, it } from "vitest";
import { findPii, isValidIban, isValidPan, kindForKey } from "../../src/dlp/detectors.js";
import { type Findings, redactText, redactValue } from "../../src/dlp/redact.js";
import { redactToolResult } from "../../src/dlp/response.js";

const mask = (text: string) => redactText(text, "mask", {});
const remove = (text: string) => redactText(text, "remove", {});

describe("checksums", () => {
  it("validates IBANs with mod 97, compact or grouped", () => {
    expect(isValidIban("GB82WEST12345698765432")).toBe(true);
    expect(isValidIban("GB82 WEST 1234 5698 7654 32")).toBe(true);
    expect(isValidIban("GB82WEST12345698765433")).toBe(false);
  });

  it("validates card numbers with Luhn", () => {
    expect(isValidPan("4111 1111 1111 1111")).toBe(true);
    expect(isValidPan("4111111111111112")).toBe(false);
  });
});

describe("findPii", () => {
  it("finds an IBAN, a keyword passport and a keyword birth date", () => {
    const kinds = findPii("Pay GB82WEST12345698765432; passport no. 533401927, DOB: 1984-03-17").map((m) => m.kind);
    expect(kinds).toEqual(["IBAN", "PASSPORT", "DOB"]);
  });

  it("leaves ordinary ids and timestamps alone", () => {
    expect(findPii("TX-100231 booked 2026-11-28T09:14:00Z for CUS-00482, alert ALR-7001")).toEqual([]);
  });

  it("ignores IBAN-shaped strings with a bad checksum", () => {
    expect(findPii("ref GB00WEST12345698765432")).toEqual([]);
  });
});

describe("redaction", () => {
  it("masks for the agent and removes for the audit log", () => {
    expect(mask("to GB82WEST12345698765432")).toBe("to GB…5432");
    expect(remove("to GB82WEST12345698765432")).toBe("to [IBAN]");
    expect(mask("card 4111 1111 1111 1111")).toBe("card …1111");
  });

  it("redacts JSON by key name even when the value has no pattern", () => {
    const text = '{"fullName":"Elena Marsh","dateOfBirth":"1984-03-17","passportNumber":"533401927","iban":"GB82WEST12345698765432"}';
    expect(JSON.parse(mask(text))).toEqual({ fullName: "Elena Marsh", dateOfBirth: "1984-**-**", passportNumber: "…927", iban: "GB…5432" });
    expect(remove(text)).not.toMatch(/533401927|1984|GB82/);
  });

  it("recurses through nested values and counts findings", () => {
    const findings: Findings = {};
    redactValue({ rows: [{ counterpartyIban: "DE89370400440532013000" }, { note: "DOB 1971-11-02" }] }, "remove", findings);
    expect(findings).toEqual({ IBAN: 1, DOB: 1 });
  });

  it("matches key names case- and separator-insensitively", () => {
    expect(kindForKey("Passport_Number")).toBe("PASSPORT");
    expect(kindForKey("date-of-birth")).toBe("DOB");
    expect(kindForKey("bookedAt")).toBeUndefined();
  });

  it("strips invisible characters, including Unicode tag smuggling", () => {
    const smuggled = `ok${String.fromCodePoint(0xe0049, 0xe0067, 0xe006e)}​ done`;
    const findings: Findings = {};
    expect(redactText(smuggled, "mask", findings)).toBe("ok done");
    expect(findings.INVISIBLE_CHARS).toBe(4);
  });

  it("does not let a zero-width space split an IBAN past the detector", () => {
    expect(remove("GB82WEST1234​5698765432")).toBe("[IBAN]");
  });
});

describe("redactToolResult", () => {
  it("rebuilds the result from known fields, dropping what it cannot vouch for", () => {
    const pii = "GB82WEST12345698765432";
    const { result, findings } = redactToolResult({
      isError: true,
      content: [
        { type: "text", text: "ok", _meta: { pii } },
        { type: "resource", resource: { uri: `case://${pii}`, mimeType: "text/plain", text: "note", _meta: { pii } } },
      ],
      _meta: { pii },
      note: pii,
    });
    expect(result).toEqual({
      isError: true,
      content: [
        { type: "text", text: "ok" },
        { type: "resource", resource: { uri: "case://GB…5432", mimeType: "text/plain", text: "note" } },
      ],
    });
    expect(findings).toEqual({ IBAN: 1 });
  });

  it("masks text and structured content and drops content it cannot inspect", () => {
    const { result, findings } = redactToolResult({
      content: [
        { type: "text", text: '{"iban":"GB82WEST12345698765432"}' },
        { type: "image", data: "AAAA", mimeType: "image/png" },
      ],
      structuredContent: { passportNumber: "533401927" },
    });
    expect(result.content).toEqual([
      { type: "text", text: '{"iban":"GB…5432"}' },
      { type: "text", text: "[content removed by AegisMCP: not inspectable]" },
    ]);
    expect(result.structuredContent).toEqual({ passportNumber: "…927" });
    expect(findings).toEqual({ IBAN: 1, PASSPORT: 1, UNINSPECTABLE_CONTENT: 1 });
  });
});
