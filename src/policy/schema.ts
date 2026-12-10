import { z } from "zod";

/** Sensitivity tags. Later phases attach controls to each tag. */
export const ToolTag = z.enum(["READ_PUBLIC", "READ_PII", "WRITE_CRITICAL"]);
export type ToolTag = z.infer<typeof ToolTag>;

/** MCP tool names allowed in policy: lowercase snake_case, max 64 characters. */
export const ToolName = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/, "tool name must be lowercase snake_case");

/** Argument names follow the same shape as tool names. */
const ArgumentName = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/, "argument name must be lowercase snake_case");

export const ToolPolicy = z
  .strictObject({
    tag: ToolTag,
    purpose: z.string().min(1).max(200),
    /**
     * The argument that names the customer the call touches. The gateway
     * requires it to equal the token's allowed_case_id. Mandatory for any tool
     * that reads customer data or changes state; forbidden on public tools.
     */
    case_argument: ArgumentName.optional(),
  })
  .superRefine((tool, ctx) => {
    if (tool.tag !== "READ_PUBLIC" && tool.case_argument === undefined) {
      ctx.addIssue({ code: "custom", message: `${tool.tag} tools must declare case_argument`, path: ["case_argument"] });
    }
    if (tool.tag === "READ_PUBLIC" && tool.case_argument !== undefined) {
      ctx.addIssue({ code: "custom", message: "READ_PUBLIC tools must not declare case_argument", path: ["case_argument"] });
    }
  });
export type ToolPolicy = z.infer<typeof ToolPolicy>;

const PositiveInt = z.number().int().positive();

/** Request-side denials that may count toward a lockout. */
export const LockoutDenyCode = z.enum([
  "CASE_SCOPE_VIOLATION",
  "INVALID_ARGUMENTS",
  "TOOL_NOT_TRUSTED",
  "APPROVAL_REQUIRED",
  "APPROVAL_INVALID",
]);
export type LockoutDenyCode = z.infer<typeof LockoutDenyCode>;

/**
 * Rate limits are part of the reviewed policy, not environment variables: a
 * quietly raised limit is a security change.
 */
export const RateLimitPolicy = z
  .strictObject({
    per_analyst: z.strictObject({
      units_per_minute: PositiveInt.max(100_000),
      burst: PositiveInt.max(100_000),
      max_concurrent: PositiveInt.max(1_000),
    }),
    per_client_pre_auth: z.strictObject({
      requests_per_minute: PositiveInt.max(100_000),
      burst: PositiveInt.max(100_000),
    }),
    cost: z.strictObject({
      READ_PUBLIC: PositiveInt,
      READ_PII: PositiveInt,
      WRITE_CRITICAL: PositiveInt,
      unknown_tool: PositiveInt,
      list_tools: PositiveInt,
    }),
    lockout: z.strictObject({
      deny_codes: z.array(LockoutDenyCode).min(1),
      threshold: PositiveInt.max(1_000),
      window_minutes: PositiveInt.max(1_440),
      duration_minutes: PositiveInt.max(1_440),
    }),
    max_tracked_keys: PositiveInt.max(1_000_000),
  })
  .superRefine((limits, ctx) => {
    // A cost above the burst could never be paid: that tool would be silently unusable.
    for (const [name, cost] of Object.entries(limits.cost)) {
      if (cost > limits.per_analyst.burst) {
        ctx.addIssue({ code: "custom", message: `cost ${cost} exceeds per_analyst.burst`, path: ["cost", name] });
      }
    }
  });
export type RateLimitPolicy = z.infer<typeof RateLimitPolicy>;

/**
 * Human-in-the-loop settings for WRITE_CRITICAL tools.
 * - approval_token_ttl_seconds: how long a signed approval stays usable.
 * - pending_ttl_seconds: how long a parked request waits for a human.
 * - require_distinct_approver: the approver must not be the requesting analyst.
 */
export const HitlPolicy = z
  .strictObject({
    approval_token_ttl_seconds: PositiveInt.max(3_600),
    pending_ttl_seconds: PositiveInt.max(86_400),
    max_pending_per_analyst: PositiveInt.max(100),
    max_pending_total: PositiveInt.max(10_000),
    require_distinct_approver: z.boolean(),
  })
  .refine((h) => h.approval_token_ttl_seconds <= h.pending_ttl_seconds, {
    message: "approval_token_ttl_seconds must not exceed pending_ttl_seconds",
    path: ["approval_token_ttl_seconds"],
  });
export type HitlPolicy = z.infer<typeof HitlPolicy>;

/**
 * The policy file. `strictObject` rejects unknown keys at every level, so a typo
 * such as `tga: WRITE_CRITICAL` fails loudly instead of leaving a tool untagged.
 */
export const PolicyFile = z.strictObject({
  version: z.literal(1),
  rate_limits: RateLimitPolicy,
  hitl: HitlPolicy,
  tools: z.record(ToolName, ToolPolicy).refine((tools) => Object.keys(tools).length > 0, {
    message: "policy must register at least one tool",
  }),
});
export type PolicyFile = z.infer<typeof PolicyFile>;
