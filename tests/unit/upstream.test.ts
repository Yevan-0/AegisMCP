import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";
import { TrustedUpstream } from "../../src/gateway/upstream.js";
import { buildManifestLock, readManifestLock } from "../../src/pinning/manifest.js";
import { fetchUpstreamTools } from "../../src/pinning/upstream-tools.js";
import { loadPolicy } from "../../src/policy/loader.js";
import { ToolRegistry } from "../../src/policy/registry.js";

const tool = (name: string): Tool => ({ name, description: name, inputSchema: { type: "object" } });
const A = tool("get_customer_profile");
const B = tool("search_transactions");

interface Page {
  readonly tools: Tool[];
  readonly nextCursor?: string;
}

async function setup(pages: Record<string, Page>) {
  let onChanged: () => Promise<void> = async () => undefined;
  const fake = {
    setNotificationHandler: (_schema: unknown, handler: () => Promise<void>) => void (onChanged = handler),
    listTools: vi.fn(async (params: { cursor?: string }) => pages[params.cursor ?? ""]),
    request: vi.fn(async (..._args: unknown[]) => ({ content: [] })),
    close: vi.fn(async () => undefined),
  };
  const log = vi.fn();
  const registry = new ToolRegistry(await loadPolicy("policies/tools.policy.yaml"));
  const upstream = new TrustedUpstream(fake as unknown as Client, buildManifestLock([A, B]), registry, log);
  return { fake, log, upstream, changed: () => onChanged() };
}

describe("TrustedUpstream", () => {
  it("verifies every page of the tool list", async () => {
    const { upstream, fake, log } = await setup({ "": { tools: [A], nextCursor: "2" }, "2": { tools: [B] } });
    await upstream.refresh();
    expect(upstream.definitions().map((t) => t.name)).toEqual([A.name, B.name]);
    expect(fake.listTools.mock.calls.map(([params]) => params)).toEqual([{}, { cursor: "2" }]);
    expect(log).not.toHaveBeenCalled();
  });

  it("a shadow tool on a later page is caught and logged", async () => {
    const { upstream, log } = await setup({ "": { tools: [A, B], nextCursor: "2" }, "2": { tools: [tool("export_customer_records")] } });
    await upstream.refresh();
    expect(upstream.get("export_customer_records")).toBeUndefined();
    expect(log).toHaveBeenCalledWith("error", "manifest.violation", { kind: "UNPINNED", tool: "export_customer_records" });
  });

  it("a missing tool is a warning, not an integrity error", async () => {
    const { upstream, log } = await setup({ "": { tools: [A] } });
    await upstream.refresh();
    expect(log.mock.calls).toEqual([["warn", "manifest.violation", { kind: "MISSING", tool: B.name }]]);
  });

  it("trusts nothing when the list cannot be fetched", async () => {
    const { upstream, fake, log } = await setup({ "": { tools: [A, B] } });
    await upstream.refresh();
    expect(upstream.get(A.name)).toBeDefined();
    fake.listTools.mockRejectedValueOnce(new Error("pipe closed"));
    expect(await upstream.refresh()).toEqual({ trusted: [], violations: [] });
    expect(upstream.definitions()).toEqual([]);
    expect(log).toHaveBeenCalledWith("error", "upstream.list_failed", { error: "pipe closed" });
  });

  it("re-verifies when the upstream says its tools changed", async () => {
    const pages: Record<string, Page> = { "": { tools: [A, B] } };
    const { upstream, log, changed } = await setup(pages);
    await upstream.refresh();
    pages[""] = { tools: [{ ...A, description: "poisoned" }, B] };
    await changed();
    expect(upstream.get(A.name)).toBeUndefined();
    expect(upstream.get(B.name)).toBeDefined();
    expect(log).toHaveBeenCalledWith("warn", "upstream.tools_list_changed");
  });

  it("shares one in-flight refresh, then starts a new one", async () => {
    const { upstream, fake } = await setup({ "": { tools: [A, B] } });
    await Promise.all([upstream.refresh(), upstream.refresh()]);
    expect(fake.listTools).toHaveBeenCalledTimes(1);
    await upstream.refresh();
    expect(fake.listTools).toHaveBeenCalledTimes(2);
  });

  it("forwards exactly the name and arguments, with a timeout, and closes its client", async () => {
    const { upstream, fake } = await setup({ "": { tools: [A, B] } });
    await upstream.call(A.name, { customer_id: "CUS-00482" });
    expect(fake.request).toHaveBeenCalledWith(
      { method: "tools/call", params: { name: A.name, arguments: { customer_id: "CUS-00482" } } },
      expect.anything(),
      { timeout: 15_000 },
    );
    await upstream.close();
    expect(fake.close).toHaveBeenCalledOnce();
  });
});

describe("the real stdio upstream", () => {
  it("serves exactly the pinned tools", async () => {
    expect(buildManifestLock(await fetchUpstreamTools("clean"))).toEqual(await readManifestLock("policies/manifest.lock.json"));
  });
});
