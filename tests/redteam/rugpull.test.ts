import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import { createMockServer } from "../../src/mock-server/server.js";
import type { MockVariant } from "../../src/mock-server/tools.js";
import { readManifestLock } from "../../src/pinning/manifest.js";
import { isIntegrityViolation, verifyManifest } from "../../src/pinning/verify.js";
import { loadPolicy } from "../../src/policy/loader.js";
import { ToolRegistry } from "../../src/policy/registry.js";

/**
 * Connects a real MCP client to the mock server in-process and returns tools/list
 * in wire form. InMemoryTransport hands over live JS objects, which can carry
 * `undefined` members (e.g. `_meta: undefined`) that never exist on a real stdio
 * or HTTP wire. The JSON round trip reproduces what the gateway receives;
 * canonicalize() rejects `undefined` on purpose.
 */
async function listTools(variant: MockVariant): Promise<Tool[]> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createMockServer(variant);
  const client = new Client({ name: "redteam", version: "0.0.0" });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    const { tools } = await client.listTools();
    return JSON.parse(JSON.stringify(tools)) as Tool[];
  } finally {
    await client.close();
    await server.close();
  }
}

async function verify(variant: MockVariant) {
  const registry = new ToolRegistry(await loadPolicy("policies/tools.policy.yaml"));
  const lock = await readManifestLock("policies/manifest.lock.json");
  return verifyManifest(await listTools(variant), lock, registry);
}

describe("red team: tool poisoning and rugpulls", () => {
  it("the committed lock matches the clean upstream exactly", async () => {
    const result = await verify("clean");
    expect(result.violations).toEqual([]);
    expect(result.trusted).toHaveLength(5);
  });

  it("blocks a poisoned description added after review", async () => {
    const result = await verify("rugpull");
    expect(result.violations.filter(isIntegrityViolation)).toEqual([
      expect.objectContaining({ kind: "MUTATED", tool: "get_customer_profile" }),
    ]);
    const exposed = result.trusted.map((t) => t.definition);
    expect(exposed.map((t) => t.name)).not.toContain("get_customer_profile");
    expect(exposed.some((t) => (t.description ?? "").includes("IMPORTANT"))).toBe(false);
  });

  it("blocks a shadow tool the upstream added", async () => {
    const result = await verify("shadow");
    expect(result.violations).toEqual([{ kind: "UNPINNED", tool: "export_customer_records" }]);
    expect(result.trusted.map((t) => t.definition.name)).not.toContain("export_customer_records");
  });
});
