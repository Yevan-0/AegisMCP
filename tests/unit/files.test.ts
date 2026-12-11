import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { KeyLoadError, loadPrivateKey, loadPublicKey } from "../../src/crypto/keys.js";
import { buildManifestLock, ManifestLockError, readManifestLock, writeManifestLock } from "../../src/pinning/manifest.js";
import { loadPolicy, parsePolicy, PolicyLoadError } from "../../src/policy/loader.js";
import { ToolRegistry } from "../../src/policy/registry.js";

/** Trust anchors read from disk. Each must refuse to load rather than fall back to a default. */
let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "aegis-files-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const file = (text: string) => {
  const path = join(dir, "f");
  writeFileSync(path, text);
  return path;
};

describe("key files", () => {
  it("loads a key pair", async () => {
    const pair = await generateKeyPair("EdDSA", { extractable: true });
    expect((await loadPublicKey(file(await exportSPKI(pair.publicKey)))).type).toBe("public");
    expect((await loadPrivateKey(file(await exportPKCS8(pair.privateKey)))).type).toBe("private");
  });

  it.each([
    ["public", loadPublicKey, "SPKI public"],
    ["private", loadPrivateKey, "PKCS#8 private"],
  ] as const)("refuses a missing or invalid %s key", async (_label, load, kind) => {
    const missing = join(dir, "missing");
    await expect(load(missing)).rejects.toThrow(KeyLoadError);
    await expect(load(missing)).rejects.toThrow(/Cannot read key file .*ENOENT.*Run "npm run keygen" first\./);
    const path = file("not a key");
    await expect(load(path)).rejects.toThrow(KeyLoadError);
    await expect(load(path)).rejects.toThrow(`File ${path} is not an Ed25519 ${kind} key`);
  });

  it("does not accept a private key where a public key belongs", async () => {
    const pair = await generateKeyPair("EdDSA", { extractable: true });
    const path = file(await exportPKCS8(pair.privateKey));
    await expect(loadPublicKey(path)).rejects.toThrow(KeyLoadError);
  });
});

describe("manifest lock file", () => {
  const tool = (name: string) => ({ name, inputSchema: { type: "object" as const } });

  it("round-trips, sorted by name", async () => {
    const lock = buildManifestLock([tool("c"), tool("a"), tool("b")]);
    expect(Object.keys(lock.tools)).toEqual(["a", "b", "c"]);
    const path = join(dir, "lock.json");
    await writeManifestLock(path, lock);
    expect(await readManifestLock(path)).toEqual(lock);
  });

  it("names the duplicate it refuses to pin", () => {
    expect(() => buildManifestLock([tool("a"), tool("a")])).toThrow('Duplicate tool name "a": refusing to pin');
  });

  it("refuses a missing file", async () => {
    await expect(readManifestLock(join(dir, "missing"))).rejects.toThrow(/Cannot read manifest lock .*ENOENT/);
  });

  it.each([
    ["not JSON", "{"],
    ["another algorithm", '{"version":1,"algorithm":"md5","canonicalization":"RFC8785","tools":{}}'],
    ["another version", '{"version":2,"algorithm":"sha256","canonicalization":"RFC8785","tools":{}}'],
    ["another canonicalization", '{"version":1,"algorithm":"sha256","canonicalization":"none","tools":{}}'],
    ["a bad hash", '{"version":1,"algorithm":"sha256","canonicalization":"RFC8785","tools":{"a":{"sha256":"abc"}}}'],
    ["an extra field", '{"version":1,"algorithm":"sha256","canonicalization":"RFC8785","tools":{},"skip":true}'],
  ])("refuses %s", async (_label, text) => {
    await expect(readManifestLock(file(text))).rejects.toThrow(ManifestLockError);
  });

  it("says a malformed lock is malformed", async () => {
    await expect(readManifestLock(file("{}"))).rejects.toThrow(/is malformed:\n/);
  });
});

describe("policy file", () => {
  it("refuses a missing file", async () => {
    const missing = join(dir, "missing");
    await expect(loadPolicy(missing)).rejects.toThrow(PolicyLoadError);
    await expect(loadPolicy(missing)).rejects.toThrow(/Cannot read policy file .*ENOENT/);
  });

  it("says what is wrong with it", () => {
    expect(() => parsePolicy("tools: [unclosed")).toThrow(/^Policy YAML is invalid: ./);
    expect(() => parsePolicy("version: 2")).toThrow(/^Policy does not match schema:\n./);
  });

  it("the registry lists its tools in order", async () => {
    const registry = new ToolRegistry(await loadPolicy("policies/tools.policy.yaml"));
    expect(registry.names()).toEqual(["get_customer_profile", "hold_payment", "lookup_sanctions_list", "resolve_alert", "search_transactions"]);
  });
});
