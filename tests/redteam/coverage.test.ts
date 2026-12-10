import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ATTACK_CATALOG } from "./catalog.js";

const DIR = "tests/redteam";

/** First token of each row's Threat column in HANDOVER.md's threat-model table. */
function threatIds(): string[] {
  const lines = readFileSync("HANDOVER.md", "utf8").split("\n");
  const header = lines.findIndex((l) => l.startsWith("| Threat | Attack on AegisMCP |"));
  if (header < 0) throw new Error("Threat model table not found in HANDOVER.md");
  const ids: string[] = [];
  for (const line of lines.slice(header + 2)) {
    if (!line.startsWith("|")) break;
    const first = line.slice(1).trim().split(/[\s/(]/)[0];
    if (first !== undefined && first.length > 0) ids.push(first);
  }
  return ids;
}

describe("red team: threat-model coverage", () => {
  const ids = threatIds();

  it("reads the threat model", () => {
    expect(ids.length).toBeGreaterThanOrEqual(10);
  });

  it.each(ids)("threat %s has at least one attack test", (id) => {
    expect(ATTACK_CATALOG[id]?.length ?? 0).toBeGreaterThan(0);
  });

  it("every catalogued attack names a test that exists", () => {
    const missing = Object.values(ATTACK_CATALOG)
      .flat()
      .filter((ref) => !readFileSync(join(DIR, ref.file), "utf8").includes(`"${ref.test}"`));
    expect(missing).toEqual([]);
  });

  it("every red-team file is in the catalog", () => {
    const catalogued = new Set(Object.values(ATTACK_CATALOG).flat().map((ref) => ref.file));
    const files = readdirSync(DIR).filter((f) => f.endsWith(".test.ts") && f !== "coverage.test.ts");
    expect(files.filter((f) => !catalogued.has(f))).toEqual([]);
  });

  it("every catalogued threat is in the threat model", () => {
    expect(Object.keys(ATTACK_CATALOG).filter((id) => !ids.includes(id))).toEqual([]);
  });
});
