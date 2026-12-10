import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { verifyAuditLog } from "../audit/verify.js";
import { loadEnv } from "../config/env.js";
import { loadPublicKey } from "../crypto/keys.js";

/**
 * npm run verify-audit [-- --log <path> --checkpoints <path>]
 *
 * Verifies the hash chain and every signed checkpoint. Exit 0 if intact,
 * 1 on any break. Needs only the audit-signer PUBLIC key, so auditors can run
 * it without being able to forge checkpoints.
 */
const env = loadEnv();
const { values } = parseArgs({
  options: {
    log: { type: "string", default: env.AEGIS_AUDIT_LOG_PATH },
    checkpoints: { type: "string", default: env.AEGIS_AUDIT_CHECKPOINT_PATH },
  },
  strict: true,
});

const read = (path: string): string => {
  try {
    return readFileSync(path, "utf8");
  } catch {
    console.error(`Cannot read ${path}`);
    process.exit(1);
  }
};

const report = verifyAuditLog(read(values.log), read(values.checkpoints), await loadPublicKey(env.AEGIS_AUDIT_SIGNER_PUBLIC_KEY_PATH));
console.log(`Entries: ${report.entries}  Checkpoints: ${report.checkpoints}  Head: ${report.headHash}`);
if (!report.ok) {
  for (const failure of report.failures) console.error(`FAIL ${JSON.stringify(failure)}`);
  console.error("Audit log failed verification.");
  process.exit(1);
}
const unprotected = report.entries - report.checkpointedSeq;
if (unprotected > 0) console.log(`Warning: last ${unprotected} entries are after the last signed checkpoint (truncation not detectable).`);
console.log("Audit log verified.");
