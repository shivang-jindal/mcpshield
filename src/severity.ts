import type { Severity } from "./types.ts";

/** Ordered from least to most severe. */
export const SEVERITIES: readonly Severity[] = ["info", "low", "medium", "high", "critical"];

const RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function rank(severity: Severity): number {
  return RANK[severity];
}

/** Compare by severity, most severe first. */
export function compareSeverity(a: Severity, b: Severity): number {
  return RANK[b] - RANK[a];
}

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

/** Parse a `--min-severity` value, returning undefined for unknown levels. */
export function parseSeverity(value: string): Severity | undefined {
  const normalized = value.trim().toLowerCase();
  return isSeverity(normalized) ? normalized : undefined;
}

/** The severity that makes the process exit 1. */
export const FAIL_SEVERITY: Severity = "high";

export function shouldFail(severities: Iterable<Severity>): boolean {
  for (const severity of severities) {
    if (RANK[severity] >= RANK[FAIL_SEVERITY]) return true;
  }
  return false;
}
