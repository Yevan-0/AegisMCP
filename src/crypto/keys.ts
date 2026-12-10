import { readFile } from "node:fs/promises";
import { type CryptoKey, importPKCS8, importSPKI } from "jose";

/** Every signature in AegisMCP is Ed25519, identified in JOSE headers as "EdDSA". */
export const SIGNING_ALG = "EdDSA";

/**
 * Trust roles. Each has its own keypair so that a leak of one key cannot forge
 * another role's signatures: a stolen agent-issuer key mints tokens but cannot
 * approve a write.
 */
export const KEY_ROLES = ["agent-issuer", "hitl-approver", "audit-signer"] as const;
export type KeyRole = (typeof KEY_ROLES)[number];

export class KeyLoadError extends Error {
  override readonly name = "KeyLoadError";
}

async function readPem(path: string): Promise<string> {
  try {
    return await readFile(path, "utf8");
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    throw new KeyLoadError(`Cannot read key file ${path}: ${message}. Run "npm run keygen" first.`);
  }
}

export async function loadPublicKey(path: string): Promise<CryptoKey> {
  try {
    return await importSPKI(await readPem(path), SIGNING_ALG);
  } catch (error: unknown) {
    if (error instanceof KeyLoadError) throw error;
    throw new KeyLoadError(`File ${path} is not an Ed25519 SPKI public key`);
  }
}

export async function loadPrivateKey(path: string): Promise<CryptoKey> {
  try {
    return await importPKCS8(await readPem(path), SIGNING_ALG);
  } catch (error: unknown) {
    if (error instanceof KeyLoadError) throw error;
    throw new KeyLoadError(`File ${path} is not an Ed25519 PKCS#8 private key`);
  }
}
