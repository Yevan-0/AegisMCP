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

/**
 * The policy file. `strictObject` rejects unknown keys at every level, so a typo
 * such as `tga: WRITE_CRITICAL` fails loudly instead of leaving a tool untagged.
 */
export const PolicyFile = z.strictObject({
  version: z.literal(1),
  tools: z.record(ToolName, ToolPolicy).refine((tools) => Object.keys(tools).length > 0, {
    message: "policy must register at least one tool",
  }),
});
export type PolicyFile = z.infer<typeof PolicyFile>;
