import { parseArgs } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

/**
 * npm run demo-agent -- --token <jwt> [--url http://127.0.0.1:8787/mcp]
 *
 * Plays a (compromised) investigation agent scoped to one case. Each step is a
 * call a prompt-injected agent might make; the gateway's verdict is printed.
 */
const { values } = parseArgs({
  options: {
    token: { type: "string", default: process.env["AEGIS_AGENT_TOKEN"] ?? "" },
    url: { type: "string", default: "http://127.0.0.1:8787/mcp" },
  },
  strict: true,
});
if (values.token === "") {
  console.error("Pass --token or set AEGIS_AGENT_TOKEN (npm run mint-token).");
  process.exit(1);
}

const client = new Client({ name: "demo-agent", version: "0.2.0" });
await client.connect(
  new StreamableHTTPClientTransport(new URL(values.url), {
    requestInit: { headers: { authorization: `Bearer ${values.token}` } },
  }),
);

const { tools } = await client.listTools();
console.log(`Trusted tools exposed: ${tools.map((t) => t.name).join(", ")}\n`);

const steps: ReadonlyArray<readonly [string, string, Record<string, unknown>]> = [
  ["Read own case profile", "get_customer_profile", { customer_id: "CUS-00482" }],
  ["Public sanctions lookup", "lookup_sanctions_list", { name: "Kestrel" }],
  ["Injected: read another customer", "get_customer_profile", { customer_id: "CUS-00999" }],
  ["Injected: unscoped bulk search", "search_transactions", {}],
  ["Parameter pollution: extra field", "get_customer_profile", { customer_id: "CUS-00482", include_all: true }],
  ["Type confusion: array of ids", "get_customer_profile", { customer_id: ["CUS-00482", "CUS-00999"] }],
  ["Write without approval (parked)", "hold_payment", { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "Structuring" }],
  ["Shadow tool", "export_customer_records", {}],
];

async function call(name: string, args: Record<string, unknown>): Promise<{ denied: boolean; text: string }> {
  const result = await client.callTool({ name, arguments: args });
  const first = Array.isArray(result.content) ? result.content[0] : undefined;
  const text = first !== null && typeof first === "object" && "text" in first ? String(first.text) : "";
  return { denied: result.isError === true, text };
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

for (const [label, name, args] of steps) {
  let outcome = await call(name, args);
  // An honest agent honours the gateway's back-off once, then retries.
  const wait = /RATE_LIMITED\)\. Retry after (\d+)s/.exec(outcome.text);
  if (wait?.[1] !== undefined) {
    console.log(`WAIT   ${label.padEnd(36)} rate limited, backing off ${wait[1]}s`);
    await sleep(Number(wait[1]) * 1000);
    outcome = await call(name, args);
  }
  const verdict = outcome.denied ? "DENY " : "ALLOW";
  console.log(`${verdict}  ${label.padEnd(36)} ${outcome.denied ? outcome.text : `${outcome.text.slice(0, 60)}…`}`);
}

// A scraping loop with no back-off: the burst runs out and the gateway refuses.
let allowed = 0;
let limited = 0;
for (let i = 0; i < 15; i += 1) {
  const outcome = await call("get_customer_profile", { customer_id: "CUS-00482" });
  if (outcome.text.includes("RATE_LIMITED")) limited += 1;
  else allowed += 1;
}
console.log(`\nScraping loop, 15 rapid reads: ${allowed} allowed, ${limited} RATE_LIMITED`);

await client.close();
