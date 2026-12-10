/** A valid rate_limits block to append to inline test policies. */
export const RATE_LIMITS_YAML = `
rate_limits:
  per_analyst: { units_per_minute: 60, burst: 20, max_concurrent: 3 }
  per_client_pre_auth: { requests_per_minute: 120, burst: 30 }
  cost: { READ_PUBLIC: 1, READ_PII: 2, WRITE_CRITICAL: 5, unknown_tool: 5, list_tools: 1 }
  lockout: { deny_codes: [CASE_SCOPE_VIOLATION], threshold: 5, window_minutes: 10, duration_minutes: 15 }
  max_tracked_keys: 10000
hitl:
  approval_token_ttl_seconds: 300
  pending_ttl_seconds: 900
  max_pending_per_analyst: 5
  max_pending_total: 1000
  require_distinct_approver: true
`;
