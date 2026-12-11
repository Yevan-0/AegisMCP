import { request } from "node:http";
import { describe, expect, it } from "vitest";
import { startHarness } from "../helpers/gateway-harness.js";

interface RawResponse {
  readonly status: number;
  readonly body: string;
}

/** node:http rather than fetch, so the Host header and method can be forged freely. */
function send(url: string, init: { method?: string; path?: string; headers?: Record<string, string>; body?: string }): Promise<RawResponse> {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: target.hostname,
        port: target.port,
        method: init.method ?? "POST",
        path: init.path ?? target.pathname,
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...init.headers },
      },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => (body += chunk));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
      },
    );
    req.on("error", reject);
    req.end(init.body);
  });
}

const LIST = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
const call = (id: number, customer: string) => ({
  jsonrpc: "2.0",
  id,
  method: "tools/call",
  params: { name: "get_customer_profile", arguments: { customer_id: customer } },
});

describe("red team: HTTP surface of the gateway", () => {
  it("DNS rebinding: a forged Host header is refused even with a valid token", async () => {
    const h = await startHarness();
    try {
      const token = await h.mint();
      const res = await send(h.url, { headers: { authorization: `Bearer ${token}`, host: "attacker.example:80" }, body: LIST });
      expect(res.status).toBe(403);
    } finally {
      await h.close();
    }
  });

  it("a token in the query string is not accepted (it would end up in proxy logs)", async () => {
    const h = await startHarness();
    try {
      const token = await h.mint();
      const res = await send(h.url, { path: `/mcp?access_token=${token}`, body: LIST });
      expect(res.status).toBe(401);
    } finally {
      await h.close();
    }
  });

  it.each([
    ["GET on the MCP path", "GET", "/mcp", 405],
    ["DELETE on the MCP path", "DELETE", "/mcp", 405],
    ["an unknown path", "POST", "/admin", 404],
    ["a path traversal attempt", "POST", "/mcp/../admin", 404],
  ])("%s is refused before authentication", async (_label, method, path, status) => {
    const h = await startHarness();
    try {
      expect((await send(h.url, { method, path, body: LIST })).status).toBe(status);
    } finally {
      await h.close();
    }
  });

  it("a JSON-RPC batch cannot smuggle a foreign read past per-call checks", async () => {
    const h = await startHarness();
    try {
      const token = await h.mint();
      const res = await send(h.url, {
        headers: { authorization: `Bearer ${token}` },
        body: JSON.stringify([call(1, "CUS-00482"), call(2, "CUS-00999")]),
      });
      // The SDK transport accepts batches; each call runs the whole pipeline on its own.
      expect(res.status).toBe(200);
      expect(res.body).toContain("Elena Marsh");
      expect(res.body).toContain("CASE_SCOPE_VIOLATION");
      expect(res.body).not.toContain("Viktor Hale");
      expect(res.body).not.toContain("C01X00T47");
    } finally {
      await h.close();
    }
  });

  it.each<[string, (token: string) => Record<string, string>]>([
    ["no Authorization header", () => ({})],
    ["another scheme", () => ({ authorization: "Basic dXNlcjpwYXNz" })],
    ["a Bearer token after another scheme", (t) => ({ authorization: `Basic x, Bearer ${t}` })],
    ["trailing text after the token", (t) => ({ authorization: `Bearer ${t} extra` })],
  ])("%s gets 401, even when a valid token is embedded", async (_label, headersFor) => {
    const h = await startHarness();
    try {
      const res = await send(h.url, { headers: headersFor(await h.mint()), body: LIST });
      expect(res.status).toBe(401);
      expect(JSON.parse(res.body)).toEqual({ error: "invalid_token" });
    } finally {
      await h.close();
    }
  });

  it("a malformed JSON body is rejected without reaching a tool", async () => {
    const h = await startHarness();
    try {
      const token = await h.mint();
      const res = await send(h.url, { headers: { authorization: `Bearer ${token}` }, body: '{"jsonrpc":"2.0","id":1,"method":"tools/call",' });
      expect(res.status).toBe(400);
      expect(res.body).not.toContain("Elena Marsh");
    } finally {
      await h.close();
    }
  });
});
