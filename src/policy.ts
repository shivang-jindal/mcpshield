import type { AuditResult, Finding, Severity } from "./types.ts";
import { ALL_RULES } from "./rules/index.ts";
import { compareFindings, withFindings } from "./audit.ts";
import { parseSeverity } from "./severity.ts";
import { parseJsonc } from "./jsonc.ts";

/**
 * `mcpshield.json` - per-project policy.
 *
 * A policy can replace a rule's severity, switch a rule off entirely, and set
 * the exit threshold. It is passed explicitly with `--policy`, so auditing one
 * directory never silently changes because of a file in another.
 */

export type RuleSetting = Severity | "off";

export interface Policy {
  /** Absolute path of the policy file, for reporting. */
  file: string;
  /** Exit threshold from the policy, if set. `--fail-on` wins over it. */
  failOn?: Severity;
  /** Rule id to severity override, or "off" to drop its findings. */
  rules: Record<string, RuleSetting>;
}

const KNOWN_RULES = new Set(ALL_RULES.map((rule) => rule.id));
const TOP_LEVEL_KEYS = new Set(["$schema", "failOn", "rules"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
      fail(`unknown key "${key}" (expected $schema, failOn or rules)`);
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

  return { file, failOn, rules };
}

/**
 * Apply a policy to an audit: override severities, drop disabled rules, then
 * re-sort and recount. The original result is not mutated.
 */
export function applyPolicy(result: AuditResult, policy: Policy): AuditResult {
  const findings: Finding[] = [];
  for (const finding of result.findings) {
    const setting = policy.rules[finding.rule];
    if (setting === "off") continue;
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
      suppressed: result.findings.length - findings.length,
    },
  };
}
