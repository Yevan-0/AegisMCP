import { describe, expect, it } from "vitest";
import { CanonicalizationError, canonicalize } from "../../src/crypto/canonical.js";
import { hashCanonical } from "../../src/crypto/hash.js";

describe("canonicalize (RFC 8785)", () => {
  it("sorts keys so key order cannot change the hash", () => {
    const a = { customer_id: "CUS-00482", amount: 10, nested: { z: 1, a: [3, 2, 1] } };
    const b = { nested: { a: [3, 2, 1], z: 1 }, amount: 10, customer_id: "CUS-00482" };
    expect(canonicalize(a)).toBe(canonicalize(b));
    expect(hashCanonical(a)).toBe(hashCanonical(b));
  });

  it("keeps array order significant", () => {
    expect(canonicalize([1, 2])).not.toBe(canonicalize([2, 1]));
  });

  it("emits no whitespace", () => {
    expect(canonicalize({ b: [true, null], a: "x" })).toBe('{"a":"x","b":[true,null]}');
  });

  it("formats numbers per ECMAScript", () => {
    expect(canonicalize([1e21, 0.000001, -0, 1.5, 100])).toBe("[1e+21,0.000001,0,1.5,100]");
  });

  it("sorts keys by UTF-16 code units", () => {
    expect(canonicalize({ "\u20ac": 1, "\r": 2, "\ud83d\ude00": 3, "1": 4 })).toBe(
      '{"\\r":2,"1":4,"\u20ac":1,"\ud83d\ude00":3}',
    );
  });

  it.each([
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["undefined member", { a: undefined }],
    ["BigInt", 10n],
    ["function", () => 1],
    ["Date", new Date(0)],
    ["Map", new Map()],
    ["lone surrogate", "\ud800"],
  ])("rejects %s", (_label, value) => {
    expect(() => canonicalize(value)).toThrow(CanonicalizationError);
  });

  it("rejects nesting deeper than the limit", () => {
    let deep: unknown = 0;
    for (let i = 0; i < 100; i += 1) deep = [deep];
    expect(() => canonicalize(deep)).toThrow(/Nesting/);
  });
});
