import type { AllowEntry, AuditResult, Finding, Severity } from "./types.ts";
import { ALL_RULES } from "./rules/index.ts";
import { compareFindings, withFindings } from "./audit.ts";
import { parseSeverity } from "./severity.ts";
import { parseJsonc } from "./jsonc.ts";

/**
 * `mcpshield.json` - per-project policy.
 *
 * A policy can replace a rule's severity, switch a rule off entirely, accept
 * specific rules for named servers, and set the exit threshold. It is passed
 * explicitly with `--policy`, so auditing one directory never silently changes
 * because of a file in another.
 */

export type RuleSetting = Severity | "off";

export interface Policy {
  /** Absolute path of the policy file, for reporting. */
  file: string;
  /** Exit threshold from the policy, if set. `--fail-on` wins over it. */
  failOn?: Severity;
  /** Rule id to severity override, or "off" to drop its findings. */
  rules: Record<string, RuleSetting>;
  /** Accepted server/rule pairs, each with a written reason. */
  allow: AllowEntry[];
}

const KNOWN_RULES = new Set(ALL_RULES.map((rule) => rule.id));
const TOP_LEVEL_KEYS = new Set(["$schema", "failOn", "rules", "allow"]);
const ALLOW_KEYS = new Set(["server", "rules", "reason"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseAllow(raw: unknown, fail: (message: string) => never): AllowEntry[] {
  if (!Array.isArray(raw)) fail("allow must be an array of { server, rules, reason } entries");
  const entries: AllowEntry[] = [];

  raw.forEach((item, index) => {
    const at = `allow[${index}]`;
    if (!isRecord(item)) fail(`${at} must be an object`);
    for (const key of Object.keys(item)) {
      if (!ALLOW_KEYS.has(key)) fail(`${at}: unknown key "${key}" (expected server, rules or reason)`);
    }
    const server = item.server;
    if (typeof server !== "string" || server.trim() === "") {
      fail(`${at}.server must be a non-empty server name`);
    }

    let rules: "all" | string[] = "all";
    if (item.rules !== undefined) {
      if (item.rules === "all") {
        rules = "all";
      } else if (Array.isArray(item.rules)) {
        if (item.rules.length === 0) fail(`${at}.rules must name at least one rule or be "all"`);
        for (const id of item.rules) {
          if (typeof id !== "string" || !KNOWN_RULES.has(id)) {
            fail(`${at}.rules: unknown rule "${String(id)}"`);
          }
        }
        rules = [...new Set(item.rules as string[])];
      } else {
        fail(`${at}.rules must be "all" or an array of rule ids`);
      }
    }

    const reason = item.reason;
    if (typeof reason !== "string" || reason.trim() === "") {
      fail(`${at}.reason must be a non-empty string explaining why this server is trusted`);
    }
    entries.push({ server, rules, reason });
  });

  return entries;
}

/** Parse and validate a policy document. Throws with a path-prefixed message. */
export function parsePolicy(text: string, file: string): Policy {
  const fail = (message: string): never => {
    throw new Error(`${file}: ${message}`);
  };

  let doc: unknown;
  try {
    doc = parseJsonc(text);
  } catch (error) {
    return fail(error instanceof Error ? error.message : String(error));
  }
  if (!isRecord(doc)) fail("policy must be a JSON object");

  const record = doc as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!TOP_LEVEL_KEYS.has(key)) {
      fail(`unknown key "${key}" (expected $schema, failOn, rules or allow)`);
    }
  }

  let failOn: Severity | undefined;
  if (record.failOn !== undefined) {
    const parsed = typeof record.failOn === "string" ? parseSeverity(record.failOn) : undefined;
    if (!parsed) fail(`failOn must be one of info, low, medium, high or critical`);
    failOn = parsed;
  }

  const rules: Record<string, RuleSetting> = {};
  if (record.rules !== undefined) {
    if (!isRecord(record.rules)) fail("rules must be an object mapping rule ids to a severity or \"off\"");
    for (const [id, raw] of Object.entries(record.rules as Record<string, unknown>)) {
      if (!KNOWN_RULES.has(id)) fail(`unknown rule "${id}" in rules`);
      if (raw === "off") {
        rules[id] = "off";
        continue;
      }
      const parsed = typeof raw === "string" ? parseSeverity(raw) : undefined;
      if (!parsed) {
        fail(`rules.${id} must be a severity (info, low, medium, high, critical) or "off"`);
      }
      rules[id] = parsed;
    }
  }

  const allow = record.allow === undefined ? [] : parseAllow(record.allow, fail);

  return { file, failOn, rules, allow };
}

/** Does an allowlist entry accept this finding? Server names match exactly. */
export function isAllowed(finding: Finding, allow: readonly AllowEntry[]): boolean {
  return allow.some(
    (entry) =>
      entry.server === finding.server && (entry.rules === "all" || entry.rules.includes(finding.rule)),
  );
}

/**
 * Apply a policy to an audit: override severities, drop disabled rules, drop
 * allowlisted server/rule pairs, then re-sort and recount. The original result
 * is not mutated.
 */
export function applyPolicy(result: AuditResult, policy: Policy): AuditResult {
  const findings: Finding[] = [];
  let suppressed = 0;
  let allowed = 0;

  for (const finding of result.findings) {
    const setting = policy.rules[finding.rule];
    if (setting === "off") {
      suppressed++;
      continue;
    }
    if (isAllowed(finding, policy.allow)) {
      allowed++;
      continue;
    }
    findings.push(setting ? { ...finding, severity: setting } : finding);
  }
  findings.sort(compareFindings);

  const updated = withFindings(result, findings);
  return {
    ...updated,
    policy: {
      file: policy.file,
      failOn: policy.failOn,
      rules: policy.rules,
      suppressed,
      allow: policy.allow,
      allowed,
    },
  };
}
