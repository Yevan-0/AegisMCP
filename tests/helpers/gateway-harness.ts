import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { RegisteredTool } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { type CryptoKey, generateKeyPair } from "jose";
import { type MintRequest, mintAgentToken, type TokenSettings } from "../../src/authz/agent-jwt.js";
import { silentLogger } from "../../src/gateway/log.js";
import { createGatewayHttpServer } from "../../src/gateway/server.js";
import { TrustedUpstream } from "../../src/gateway/upstream.js";
import { createMockServerWithHandles } from "../../src/mock-server/server.js";
import type { MockVariant } from "../../src/mock-server/tools.js";
import { readManifestLock } from "../../src/pinning/manifest.js";
import { loadPolicy } from "../../src/policy/loader.js";
import { ToolRegistry } from "../../src/policy/registry.js";

export const TOKEN_SETTINGS: TokenSettings = { issuer: "test-idp", audience: "aegis-gateway", maxTtlSeconds: 900 };

export interface Harness {
  readonly url: string;
  readonly issuerPrivateKey: CryptoKey;
  readonly issuerPublicKey: CryptoKey;
  readonly upstream: TrustedUpstream;
  readonly mockTools: ReadonlyMap<string, RegisteredTool>;
  mint(overrides?: Partial<MintRequest>): Promise<string>;
  connectAgent(token: string): Promise<Client>;
  close(): Promise<void>;
}

/**
 * Full gateway over real HTTP on an ephemeral port, with the mock upstream
 * linked in-process. Fresh keys per harness: no test depends on keys/ on disk.
 */
export async function startHarness(variant: MockVariant = "clean"): Promise<Harness> {
  const { privateKey, publicKey } = await generateKeyPair("EdDSA", { extractable: true });
  const mock = createMockServerWithHandles(variant);
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  // InMemoryTransport hands over live objects (with undefined members). Round-trip
  // every upstream message through JSON so the gateway sees exactly what stdio delivers.
  const sendLive = serverSide.send.bind(serverSide);
  serverSide.send = (message, options) => sendLive(JSON.parse(JSON.stringify(message)) as typeof message, options);
  await mock.server.connect(serverSide);
  const upstreamClient = new Client({ name: "harness-gateway", version: "0.0.0" });
  await upstreamClient.connect(clientSide);

  const upstream = new TrustedUpstream(
    upstreamClient,
    await readManifestLock("policies/manifest.lock.json"),
    new ToolRegistry(await loadPolicy("policies/tools.policy.yaml")),
    silentLogger,
  );
  await upstream.refresh();

  // Filled in once the ephemeral port is known; the gateway reads it per request.
  const allowedHosts: string[] = [];
  const server = createGatewayHttpServer({
    upstream,
    agentPublicKey: publicKey,
    tokenSettings: TOKEN_SETTINGS,
    log: silentLogger,
    allowedHosts,
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  allowedHosts.push(`127.0.0.1:${port}`);
  const url = `http://127.0.0.1:${port}/mcp`;
  const agents: Client[] = [];

  return {
    url,
    issuerPrivateKey: privateKey,
    issuerPublicKey: publicKey,
    upstream,
    mockTools: mock.tools,
    mint: (overrides = {}) =>
      mintAgentToken(privateKey, TOKEN_SETTINGS, {
        analystId: "AN-0107",
        allowedCaseId: "CUS-00482",
        ttlSeconds: 300,
        ...overrides,
      }),
    async connectAgent(token) {
      const client = new Client({ name: "test-agent", version: "0.0.0" });
      await client.connect(
        new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }),
      );
      agents.push(client);
      return client;
    },
    async close() {
      await Promise.all(agents.map((a) => a.close()));
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await upstream.close();
      await mock.server.close();
    },
  };
}

/** Text of the first content block of a tool result. */
export function resultText(result: unknown): string {
  const content = (result as CallToolResult).content;
  const first = content[0];
  return first !== undefined && first.type === "text" ? first.text : "";
}

/** Sends a raw JSON-RPC body, bypassing the SDK client's serialization. */
export async function rawCall(url: string, token: string, body: string): Promise<{ status: number; text: string }> {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body,
  });
  return { status: response.status, text: await response.text() };
}
