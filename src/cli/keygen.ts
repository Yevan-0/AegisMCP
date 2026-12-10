import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { KEY_ROLES } from "../crypto/keys.js";

/**
 * npm run keygen [-- --force]
 *
 * Writes one Ed25519 keypair per trust role into keys/ (gitignored):
 *   keys/<role>.key.pem  PKCS#8 private key, mode 0600
 *   keys/<role>.pub.pem  SPKI public key
 * Refuses to overwrite existing keys unless --force is given: silently rotating
 * a key would invalidate every token or approval signed with the old one.
 */
const { values } = parseArgs({ options: { force: { type: "boolean", default: false } }, strict: true });
const dir = "keys";
mkdirSync(dir, { recursive: true, mode: 0o700 });

for (const role of KEY_ROLES) {
  const privatePath = join(dir, `${role}.key.pem`);
  const publicPath = join(dir, `${role}.pub.pem`);
  if (!values.force && (existsSync(privatePath) || existsSync(publicPath))) {
    console.log(`skip    ${role} (exists; use --force to rotate)`);
    continue;
  }
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(privatePath, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  writeFileSync(publicPath, publicKey.export({ type: "spki", format: "pem" }), { mode: 0o644 });
  console.log(`wrote   ${privatePath}, ${publicPath}`);
}
