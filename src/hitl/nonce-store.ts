/**
 * Single-use token ids. A signature proves who approved; only a nonce store
 * proves it has not been used before. Entries live until the token's own expiry,
 * after which the token is rejected as expired anyway.
 *
 * Fails closed: if the store is full of unexpired entries, consume() refuses
 * rather than forgetting a nonce that could then be replayed.
 */
export class NonceStore {
  readonly #seen = new Map<string, number>();

  constructor(private readonly maxEntries: number) {}

  /** Records the id. Returns false if it was already used or cannot be recorded. */
  consume(id: string, expiresAtMs: number, now: number): boolean {
    if (this.#seen.has(id)) return false;
    if (this.#seen.size >= this.maxEntries) {
      for (const [key, expiry] of this.#seen) if (expiry <= now) this.#seen.delete(key);
      if (this.#seen.size >= this.maxEntries) return false;
    }
    this.#seen.set(id, expiresAtMs);
    return true;
  }

  has(id: string): boolean {
    return this.#seen.has(id);
  }
}
