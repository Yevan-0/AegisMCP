import { readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { z } from "zod";

const RevocationFile = z.strictObject({
  version: z.literal(1),
  /** token id (jti) -> the token's exp, in seconds; entries past exp can be pruned. */
  revoked: z.record(z.string().min(1).max(128), z.number().int()),
});
type RevocationFile = z.infer<typeof RevocationFile>;

/**
 * Revoked access-token ids, read from a JSON file that operators edit with
 * `npm run revoke`. Access tokens are bearer tokens reused until exp; this lets
 * an operator kill a stolen one early.
 *
 * Re-read only when the file's mtime changes. Fails closed: if the file exists
 * but cannot be parsed, every token is treated as revoked until it is fixed.
 */
export class RevocationList {
  #mtimeMs = -1;
  #revoked: ReadonlySet<string> = new Set();
  #broken = false;

  constructor(private readonly path: string) {}

  isRevoked(tokenId: string): boolean {
    this.#reload();
    return this.#broken || this.#revoked.has(tokenId);
  }

  #reload(): void {
    let mtimeMs: number;
    try {
      mtimeMs = statSync(this.path).mtimeMs;
    } catch {
      this.#mtimeMs = -1;
      this.#revoked = new Set();
      this.#broken = false;
      return;
    }
    if (mtimeMs === this.#mtimeMs) return;
    this.#mtimeMs = mtimeMs;
    const parsed = RevocationFile.safeParse(safeJson(readFileSync(this.path, "utf8")));
    this.#broken = !parsed.success;
    this.#revoked = parsed.success ? new Set(Object.keys(parsed.data.revoked)) : new Set();
  }
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Adds a token id and prunes expired entries. Writes atomically (temp file, then rename). */
export function revokeToken(path: string, tokenId: string, expiresAtSec: number, nowSec: number): void {
  let current: RevocationFile = { version: 1, revoked: {} };
  try {
    current = RevocationFile.parse(JSON.parse(readFileSync(path, "utf8")));
  } catch (error: unknown) {
    if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error;
  }
  const revoked = Object.fromEntries(Object.entries(current.revoked).filter(([, exp]) => exp > nowSec));
  revoked[tokenId] = expiresAtSec;
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ version: 1, revoked }, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}
