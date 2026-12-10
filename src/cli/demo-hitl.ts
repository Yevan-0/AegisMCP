import { parseArgs } from "node:util";
import { mintAgentToken } from "../authz/agent-jwt.js";
import { approvalsDir, loadEnv } from "../config/env.js";
import { loadPrivateKey } from "../crypto/keys.js";
import { signApproval } from "../hitl/approval-token.js";
import { loadPendingForApproval } from "../hitl/approver.js";
import { APPROVAL_META_KEY } from "../hitl/gate.js";
import { loadPolicy } from "../policy/loader.js";
import { DemoAgent } from "./agent-client.js";

/**
 * npm run demo-hitl [-- --url http://127.0.0.1:8787/mcp]
 *
 * Scripted HITL walkthrough against a running gateway. It plays the agent AND,
 * where marked, the human approver (it reads keys/hitl-approver.key.pem), so it
 * needs no second terminal. For the real human step use `npm run approve`.
 */
const { values } = parseArgs({ options: { url: { type: "string", default: "http://127.0.0.1:8787/mcp" } }, strict: true });
const env = loadEnv();
const policy = await loadPolicy(env.AEGIS_POLICY_PATH);
const tokenSettings = { issuer: env.AEGIS_JWT_ISSUER, audience: env.AEGIS_JWT_AUDIENCE, maxTtlSeconds: env.AEGIS_MAX_TOKEN_TTL_SECONDS };
const approvalSettings = { audience: env.AEGIS_JWT_AUDIENCE, maxTtlSeconds: policy.hitl.approval_token_ttl_seconds };
const issuerKey = await loadPrivateKey(env.AEGIS_AGENT_JWT_PRIVATE_KEY_PATH);
const approverKey = await loadPrivateKey(env.AEGIS_APPROVER_PRIVATE_KEY_PATH);

const accessToken = await mintAgentToken(issuerKey, tokenSettings, { analystId: "AN-0107", allowedCaseId: "CUS-00482", ttlSeconds: 600 });
const agent = await DemoAgent.connect(values.url, accessToken);

const show = (label: string, outcome: { denied: boolean; text: string }) =>
  console.log(`${outcome.denied ? "DENY " : "ALLOW"}  ${label.padEnd(44)} ${outcome.text.slice(0, 110)}`);

/** Plays the human: reads the pending request and signs it. */
async function humanApproves(requestId: string, approverId: string): Promise<string> {
  const record = loadPendingForApproval(approvalsDir(env), requestId);
  return signApproval(approverKey, { ...record, requestingAnalystId: record.analystId }, approverId, approvalSettings, Date.now());
}

const hold = { customer_id: "CUS-00482", transaction_id: "TX-100231", reason: "Structuring below 10k to a sanctioned counterparty" };

const first = await agent.call("hold_payment", hold);
show("1. Agent requests a payment hold", first);
const requestId = /Approval request: ([0-9a-f-]{36})/.exec(first.text)?.[1];
if (requestId === undefined) throw new Error("Gateway did not return an approval request id");

const approval = await humanApproves(requestId, "AN-0300");
console.log(`       2. Human AN-0300 reviews ${requestId} and signs an approval`);

show("3. Tampered: approved TX-100231, sends TX-100232", await agent.call("hold_payment", { ...hold, transaction_id: "TX-100232" }, { [APPROVAL_META_KEY]: approval }));
show("4. Approved call executes", await agent.call("hold_payment", hold, { [APPROVAL_META_KEY]: approval }));
show("5. Replay of the same approval", await agent.call("hold_payment", hold, { [APPROVAL_META_KEY]: approval }));

const resolve = { customer_id: "CUS-00482", alert_id: "ALR-7001", disposition: "FALSE_POSITIVE", rationale: "Agent says it is fine" };
const parked = await agent.call("resolve_alert", resolve);
const resolveId = /Approval request: ([0-9a-f-]{36})/.exec(parked.text)?.[1] ?? "";
show("6. Agent requests closing alert ALR-7001", parked);
show("7. Self-approval by requester AN-0107", await agent.call("resolve_alert", resolve, { [APPROVAL_META_KEY]: await humanApproves(resolveId, "AN-0107") }));

const asAccess = await fetch(values.url, {
  method: "POST",
  headers: { authorization: `Bearer ${approval}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
  body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
});
console.log(`${asAccess.status === 401 ? "DENY " : "ALLOW"}  ${"8. Approval token used as an access token".padEnd(44)} HTTP ${asAccess.status}`);

await agent.close();
