import { pathToFileURL } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createStore } from "./data.js";
import { MockVariant, registerFinCrimeTools } from "./tools.js";

export function createMockServer(variant: MockVariant = "clean"): McpServer {
  const server = new McpServer({ name: "mock-fincrime", version: "0.1.0" });
  registerFinCrimeTools(server, createStore(), variant);
  return server;
}

async function main(): Promise<void> {
  const parsed = MockVariant.safeParse(process.env["MOCK_VARIANT"] ?? "clean");
  if (!parsed.success) {
    // stdout carries the MCP protocol; diagnostics go to stderr only.
    console.error(`Invalid MOCK_VARIANT. Expected one of: ${MockVariant.options.join(", ")}`);
    process.exit(1);
  }
  const server = createMockServer(parsed.data);
  await server.connect(new StdioServerTransport());
  console.error(`mock-fincrime MCP server running on stdio (variant: ${parsed.data})`);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error: unknown) => {
    console.error(error);
    process.exit(1);
  });
}
