/**
 * Minimal structured event log on stderr. Phase 4 replaces this with the
 * redacting, hash-chained audit log.
 *
 * Callers pass identifiers and decision codes only, never raw arguments or
 * results: those can hold PII until Phase 4's DLP is in place.
 */
export type LogLevel = "info" | "warn" | "error";
export type LogFields = Readonly<Record<string, string | number | boolean | readonly string[] | undefined>>;
export type Logger = (level: LogLevel, event: string, fields?: LogFields) => void;

export const stderrLogger: Logger = (level, event, fields = {}) => {
  console.error(JSON.stringify({ ts: new Date().toISOString(), level, event, ...fields }));
};

export const silentLogger: Logger = () => undefined;
