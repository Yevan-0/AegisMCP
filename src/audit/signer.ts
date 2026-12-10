import { KeyObject, sign, verify } from "node:crypto";
import type { CryptoKey } from "jose";
import { canonicalize } from "../crypto/canonical.js";
import { type Checkpoint, checkpointPayload } from "./chain.js";

/**
 * Checkpoint signing is synchronous on purpose: the audit append path is
 * synchronous so that entries are written in exactly the order they are made.
 */
export function signCheckpoint(privateKey: CryptoKey, cp: Omit<Checkpoint, "sig">): Checkpoint {
  const data = Buffer.from(canonicalize(checkpointPayload(cp)), "utf8");
  const sig = sign(null, data, KeyObject.from(privateKey)).toString("base64url");
  return { ...cp, sig };
}

export function verifyCheckpoint(publicKey: CryptoKey, cp: Checkpoint): boolean {
  const data = Buffer.from(canonicalize(checkpointPayload(cp)), "utf8");
  try {
    return verify(null, data, KeyObject.from(publicKey), Buffer.from(cp.sig, "base64url"));
  } catch {
    return false;
  }
}
