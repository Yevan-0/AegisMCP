import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { RegisteredTool } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { type CryptoKey, generateKeyPair } from "jose";
import { type MintRequest, mintAgentToken, type TokenSettings } from "../../src/authz/agent-jwt.js";
import { type Logger, silentLogger } from "../../src/gateway/log.js";
import { createGatewayHttpServer } from "../../src/gateway/server.js";
import { TrustedUpstream } from "../../src/gateway/upstream.js";
import { createMockServerWithHandles } from "../../src/mock-server/server.js";
import type { MockVariant } from "../../src/mock-server/tools.js";
import { readManifestLock } from "../../src/pinning/manifest.js";
import { loadPolicy } from "../../src/policy/loader.js";
import { ToolRegistry } from "../../src/policy/registry.js";
import type { RateLimitPolicy } from "../../src/policy/schema.js";
import { Throttle } from "../../src/ratelimit/throttle.js";

export const TOKEN_SETTINGS: TokenSettings = { issuer: "test-idp", audience: "aegis-gateway", maxTtlSeconds: 900 };

/**
 * Limits high enough that suites not about rate limiting never hit them, while
 * still running every throttle code path.
 */
export const GENEROUS_LIMITS: RateLimitPolicy = {
  per_analyst: { units_per_minute: 100_000, burst: 100_000, max_concurrent: 1_000 },
  per_client_pre_auth: { requests_per_minute: 100_000, burst: 100_000 },
  cost: { READ_PUBLIC: 1, READ_PII: 2, WRITE_CRITICAL: 5, unknown_tool: 5, list_tools: 1 },
  lockout: { deny_codes: ["CASE_SCOPE_VIOLATION"], threshold: 1_000, window_minutes: 10, duration_minutes: 15 },
  max_tracked_keys: 10_000,
};

/** A clock the test moves by hand. */
export interface FakeClock {
  now(): number;
  advance(ms: number): void;
}

export function fakeClock(start = Date.UTC(2026, 11, 11)): FakeClock {
  let t = start;
  return { now: () => t, advance: (ms) => void (t += ms) };
}

export interface HarnessOptions {
  /** Rate limits to enforce. Default: GENEROUS_LIMITS. Use "policy" for the committed policy's limits. */
  readonly rateLimits?: RateLimitPolicy | "policy";
  readonly clock?: FakeClock;
  readonly log?: Logger;
}

export interface Harness {
  readonly url: string;
  readonly issuerPrivateKey: CryptoKey;
  readonly issuerPublicKey: CryptoKey;
  readonly upstream: TrustedUpstream;
  readonly mockTools: ReadonlyMap<string, RegisteredTool>;
  readonly clock: FakeClock;
  mint(overrides?: Partial<MintRequest>): Promise<string>;
  connectAgent(token: string): Promise<Client>;
  close(): Promise<void>;
}

/**
 * Full gateway over real HTTP on an ephemeral port, with the mock upstream
 * linked in-process. Fresh keys per harness: no test depends on keys/ on disk.
 */
export async function startHarness(variant: MockVariant = "clean", options: HarnessOptions = {}): Promise<Harness> {
  const clock = options.clock ?? fakeClock();
  const policy = await loadPolicy("policies/tools.policy.yaml");
  const limits = options.rateLimits === "policy" ? policy.rate_limits : (options.rateLimits ?? GENEROUS_LIMITS);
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
    new ToolRegistry(policy),
    silentLogger,
  );
  await upstream.refresh();

  // Filled in once the ephemeral port is known; the gateway reads it per request.
  const allowedHosts: string[] = [];
  const server = createGatewayHttpServer({
    upstream,
    agentPublicKey: publicKey,
    tokenSettings: TOKEN_SETTINGS,
    log: options.log ?? silentLogger,
    throttle: new Throttle(limits, clock.now),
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
    clock,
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
