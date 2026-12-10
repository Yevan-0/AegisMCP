import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  type CallToolResult,
  CallToolResultSchema,
  type Tool,
  ToolListChangedNotificationSchema,
} from "@modelcontextprotocol/sdk/types.js";
import type { ManifestLock } from "../pinning/manifest.js";
import { isIntegrityViolation, type ManifestVerification, type TrustedTool, verifyManifest } from "../pinning/verify.js";
import type { ToolRegistry } from "../policy/registry.js";
import type { Logger } from "./log.js";

const UPSTREAM_TIMEOUT_MS = 15_000;

/**
 * Holds the upstream MCP client and the CURRENT trusted tool set.
 *
 * The trusted set is re-verified at startup, on every agent tools/list, and on
 * every notifications/tools/list_changed from the upstream. Each refresh swaps
 * the whole Map at once, so a concurrent call sees either the old or the new
 * set, never a half-updated one. A tool that fails verification disappears
 * from the set and calls to it are denied.
 */
export class TrustedUpstream {
  #trusted: ReadonlyMap<string, TrustedTool> = new Map();
  #refreshing: Promise<ManifestVerification> | undefined;

  constructor(
    private readonly client: Client,
    private readonly lock: ManifestLock,
    private readonly registry: ToolRegistry,
    private readonly log: Logger,
  ) {
    client.setNotificationHandler(ToolListChangedNotificationSchema, async () => {
      log("warn", "upstream.tools_list_changed");
      await this.refresh();
    });
  }

  /** Re-verifies the live tool list. Concurrent callers share one in-flight refresh. */
  refresh(): Promise<ManifestVerification> {
    this.#refreshing ??= this.#doRefresh().finally(() => {
      this.#refreshing = undefined;
    });
    return this.#refreshing;
  }

  async #doRefresh(): Promise<ManifestVerification> {
    let live: Tool[];
    try {
      live = await this.#listAll();
    } catch (error: unknown) {
      // Cannot verify, so trust nothing.
      this.#trusted = new Map();
      this.log("error", "upstream.list_failed", { error: error instanceof Error ? error.message : String(error) });
      return { trusted: [], violations: [] };
    }
    const result = verifyManifest(live, this.lock, this.registry);
    this.#trusted = new Map(result.trusted.map((t) => [t.definition.name, t]));
    for (const v of result.violations) {
      this.log(isIntegrityViolation(v) ? "error" : "warn", "manifest.violation", { kind: v.kind, tool: v.tool });
    }
    return result;
  }

  async #listAll(): Promise<Tool[]> {
    const tools: Tool[] = [];
    let cursor: string | undefined;
    do {
      const page = await this.client.listTools(cursor === undefined ? {} : { cursor }, { timeout: UPSTREAM_TIMEOUT_MS });
      tools.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor !== undefined);
    return tools;
  }

  get(name: string): TrustedTool | undefined {
    return this.#trusted.get(name);
  }

  /** The reviewed definitions only: the agent never sees the live upstream list. */
  definitions(): Tool[] {
    return [...this.#trusted.values()].map((t) => t.definition);
  }

  async call(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
    return this.client.request(
      { method: "tools/call", params: { name, arguments: args } },
      CallToolResultSchema,
      { timeout: UPSTREAM_TIMEOUT_MS },
    );
  }

  async close(): Promise<void> {
    await this.client.close();
  }
}
