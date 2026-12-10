/**
 * The gateway's event log interface. In the running gateway this is the
 * redacting, hash-chained audit log (src/audit/logger.ts); tests may pass a
 * capturing or silent logger.
 *
 * Fields may hold parsed arguments: the audit log DLP-redacts every field
 * before it is hashed or written. A Logger may throw (a failed audit write):
 * callers treat that as "block".
 */
export type LogLevel = "info" | "warn" | "error";
export type LogFields = Readonly<Record<string, unknown>>;
export type Logger = (level: LogLevel, event: string, fields?: LogFields) => void;

export const silentLogger: Logger = () => undefined;

/** Calls every logger; the first to throw still stops the caller, after all have run. */
export function teeLogger(...loggers: readonly Logger[]): Logger {
  return (level, event, fields) => {
    let failure: unknown;
    for (const log of loggers) {
      try {
        log(level, event, fields);
      } catch (error: unknown) {
        failure ??= error;
      }
    }
    if (failure !== undefined) throw failure;
  };
}

/** Last resort when the audit log itself has failed: stderr, identifiers only. */
export function emergencyLog(event: string, detail: string): void {
  console.error(JSON.stringify({ ts: new Date().toISOString(), level: "error", event, detail }));
}
