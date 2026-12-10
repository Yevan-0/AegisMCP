import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import type { MockVariant } from "../mock-server/tools.js";

const MOCK_SERVER_ENTRY = fileURLToPath(new URL("../mock-server/server.ts", import.meta.url));

/**
 * Spawns the mock upstream over stdio and returns a connected MCP client.
 *
 * The child gets getDefaultEnvironment() (PATH, HOME and similar) plus
 * MOCK_VARIANT, not a copy of process.env: secrets in the parent's environment
 * never reach the upstream process. stdio also means the upstream has no
 * network listener the agent could reach around the gateway.
 */
export async function connectMockUpstream(variant: MockVariant, clientName = "aegis"): Promise<Client> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ["--import", "tsx", MOCK_SERVER_ENTRY],
    env: { ...getDefaultEnvironment(), MOCK_VARIANT: variant },
    stderr: "pipe",
  });
  const client = new Client({ name: clientName, version: "0.2.0" });
  await client.connect(transport);
  return client;
}

/** Returns the upstream's full tools/list, following pagination. */
export async function fetchUpstreamTools(variant: MockVariant): Promise<Tool[]> {
  const client = await connectMockUpstream(variant, "aegis-pin");
  try {
    const tools: Tool[] = [];
    let cursor: string | undefined;
    do {
      const page = await client.listTools(cursor === undefined ? {} : { cursor });
      tools.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor !== undefined);
    return tools;
  } finally {
    await client.close();
  }
}
