import type { AuditResult, Severity } from "./types.ts";
import { ALL_RULES } from "./rules/index.ts";
import { displayPath } from "./paths.ts";
import { fingerprintHash, fingerprintKey } from "./fingerprint.ts";
import { rank } from "./severity.ts";
import { VERSION } from "./version.ts";

/**
 * SARIF 2.1.0 output, for GitHub code scanning and other SARIF consumers.
 *
 * Every finding becomes a result with a rule index, a severity level and a
 * partial fingerprint. Lines are not tracked, so results carry a file location
 * without a region rather than pointing at an arbitrary line.
 */

export interface SarifOptions {
  cwd: string;
  minSeverity: Severity;
}

type SarifLevel = "error" | "warning" | "note";

const LEVEL: Record<Severity, SarifLevel> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

/** Scores GitHub code scanning understands for `security-severity`. */
const SECURITY_SCORE: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
  info: "0.0",
};

const INFORMATION_URI = "https://github.com/shivang-jindal/mcpshield";

function artifactUri(path: string): string {
  return encodeURI(path);
}

export function renderSarif(result: AuditResult, options: SarifOptions): string {
  const visible = result.findings.filter(
    (finding) => rank(finding.severity) >= rank(options.minSeverity),
  );

  const usedRules = ALL_RULES.filter((rule) =>
    visible.some((finding) => finding.rule === rule.id),
  );
  const ruleIndex = new Map(usedRules.map((rule, index) => [rule.id, index]));

  const rules = usedRules.map((rule) => ({
    id: rule.id,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    help: {
      text: `${rule.description}\n\nFix: ${rule.remediation}`,
      markdown: `${rule.description}\n\n**Fix:** ${rule.remediation}`,
    },
    defaultConfiguration: { level: LEVEL[rule.severity] },
    properties: {
      "security-severity": SECURITY_SCORE[rule.severity],
      tags: ["security", "mcp"],
    },
  }));

  const results = visible.map((finding) => {
    const file = displayPath(options.cwd, finding.file);
    return {
      ruleId: finding.rule,
      ruleIndex: ruleIndex.get(finding.rule)!,
      level: LEVEL[finding.severity],
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri(file) },
          },
        },
      ],
      partialFingerprints: {
        "mcpshield/v1": fingerprintHash(
          fingerprintKey(finding.rule, file, finding.server, finding.message),
        ),
      },
      properties: {
        server: finding.server,
        severity: finding.severity,
        fix: finding.fix,
      },
    };
  });

  const run = {
    tool: {
      driver: {
        name: "mcpshield",
        informationUri: INFORMATION_URI,
        version: VERSION,
        rules,
      },
    },
    invocations: [
      {
        executionSuccessful: result.errors.length === 0,
        toolExecutionNotifications: result.errors.map((error) => ({
          level: "error",
          message: { text: `${displayPath(options.cwd, error.file)}: ${error.message}` },
        })),
      },
    ],
    results,
  };

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [run],
  };

  return JSON.stringify(sarif, null, 2);
}
