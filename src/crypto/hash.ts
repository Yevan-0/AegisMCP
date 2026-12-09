import { createHash } from "node:crypto";
import { canonicalize } from "./canonical.js";

/** SHA-256 of a UTF-8 string or raw bytes, as lowercase hex. */
export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** SHA-256 of the RFC 8785 canonical form of a JSON value, as lowercase hex. */
export function hashCanonical(value: unknown): string {
  return sha256Hex(canonicalize(value));
}

export const SHA256_HEX = /^[0-9a-f]{64}$/;
