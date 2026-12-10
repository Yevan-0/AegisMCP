import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

export interface CallOutcome {
  readonly denied: boolean;
  readonly text: string;
}

/** A demo agent connection that honours the gateway's "Retry after Ns" once per call. */
export class DemoAgent {
  private constructor(private readonly client: Client) {}

  static async connect(url: string, token: string): Promise<DemoAgent> {
    const client = new Client({ name: "demo-agent", version: "0.3.0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
    return new DemoAgent(client);
  }

  async listToolNames(): Promise<string[]> {
    return (await this.client.listTools()).tools.map((t) => t.name);
  }

  async call(name: string, args: Record<string, unknown>, meta?: Record<string, unknown>, backoff = true): Promise<CallOutcome> {
    const once = async (): Promise<CallOutcome> => {
      const result = await this.client.callTool(meta === undefined ? { name, arguments: args } : { name, arguments: args, _meta: meta });
      const first = Array.isArray(result.content) ? result.content[0] : undefined;
      const text = first !== null && typeof first === "object" && "text" in first ? String(first.text) : "";
      return { denied: result.isError === true, text };
    };
    const outcome = await once();
    const wait = /RATE_LIMITED\)\. Retry after (\d+)s/.exec(outcome.text);
    if (!backoff || wait?.[1] === undefined) return outcome;
    console.log(`        (rate limited, backing off ${wait[1]}s)`);
    await new Promise((resolve) => setTimeout(resolve, Number(wait[1]) * 1000));
    return once();
  }

  close(): Promise<void> {
    return this.client.close();
  }
}
