import type { PolicyFile, ToolPolicy } from "./schema.js";

export type RegistryLookup =
  | { readonly kind: "registered"; readonly name: string; readonly policy: ToolPolicy }
  | { readonly kind: "unregistered"; readonly name: string };

/**
 * Default-deny tool registry.
 *
 * Backed by a Map, not a plain object: a lookup of "__proto__", "constructor" or
 * "toString" on a plain object finds inherited members and could read as
 * "registered". A Map only holds what the policy file put in it.
 */
export class ToolRegistry {
  readonly #tools: ReadonlyMap<string, ToolPolicy>;

  constructor(policy: PolicyFile) {
    this.#tools = new Map(Object.entries(policy.tools));
  }

  lookup(name: string): RegistryLookup {
    const policy = this.#tools.get(name);
    return policy === undefined ? { kind: "unregistered", name } : { kind: "registered", name, policy };
  }

  names(): string[] {
    return [...this.#tools.keys()].sort();
  }
}
