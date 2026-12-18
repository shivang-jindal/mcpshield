import type { AuditResult, ConfigError, ConfigFile, Finding, Severity } from "./types.ts";
import { ALL_RULES } from "./rules/index.ts";
import { FAIL_SEVERITY, compareSeverity, shouldFail } from "./severity.ts";

export interface AuditOptions {
  /** Base directory for shortening paths in messages. Defaults to process.cwd(). */
  cwd?: string;
  /** Configs that could not be read or parsed. */
  errors?: ConfigError[];
}

/** Most severe first, then file, server and rule id for a stable order. */
export function compareFindings(a: Finding, b: Finding): number {
  return (
    compareSeverity(a.severity, b.severity) ||
    a.file.localeCompare(b.file) ||
    a.server.localeCompare(b.server) ||
    a.rule.localeCompare(b.rule) ||
    a.message.localeCompare(b.message)
  );
}

export function emptySeverityCounts(): Record<Severity, number> {
  return { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
}

/** Run every rule over the parsed configs. Pure: no filesystem or network access. */
export function audit(configs: ConfigFile[], options: AuditOptions = {}): AuditResult {
  const cwd = options.cwd ?? process.cwd();
  const servers = configs.flatMap((config) => config.servers);

  const findings = ALL_RULES.flatMap((rule) => rule.run({ servers, configs, cwd })).sort(
    compareFindings,
  );

  const bySeverity = emptySeverityCounts();
  for (const finding of findings) bySeverity[finding.severity] += 1;

  return {
    configs,
    findings,
    errors: options.errors ?? [],
    summary: {
      files: configs.length,
      servers: servers.length,
      findings: findings.length,
      filesWithFindings: new Set(findings.map((finding) => finding.file)).size,
      bySeverity,
    },
  };
}

/** Rebuild an audit result around a different finding list (filter, suppress, re-rank). */
export function withFindings(result: AuditResult, findings: Finding[]): AuditResult {
  const bySeverity = emptySeverityCounts();
  for (const finding of findings) bySeverity[finding.severity] += 1;
  return {
    ...result,
    findings,
    summary: {
      ...result.summary,
      findings: findings.length,
      filesWithFindings: new Set(findings.map((finding) => finding.file)).size,
      bySeverity,
    },
  };
}

/**
 * 0 - no findings at or above the failure threshold
 * 1 - at least one finding at or above the failure threshold (default: high)
 * 2 - the audit could not complete (usage or parse error)
 */
export function exitCodeFor(
  result: AuditResult,
  failOn: Severity = FAIL_SEVERITY,
): 0 | 1 | 2 {
  if (shouldFail(result.findings.map((finding) => finding.severity), failOn)) return 1;
  if (result.errors.length > 0) return 2;
  return 0;
}
