#!/usr/bin/env node
/**
 * mcpshield - static audit for MCP server configs.
 *
 * Reads configuration files only. It never installs, starts or contacts an MCP
 * server: no command from a config is executed, no URL is fetched.
 */

import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";

import { discoverConfigs } from "./discover.ts";
import { parseConfigText } from "./config.ts";
import { audit, exitCodeFor, withFindings } from "./audit.ts";
import { applyPolicy, parsePolicy } from "./policy.ts";
import { applyBaseline, readBaseline, writeBaseline } from "./baseline.ts";
import { ALL_RULES } from "./rules/index.ts";
import { renderGithub, renderJson, renderText, type RenderOptions } from "./report.ts";
import { renderSarif } from "./sarif.ts";
import { FAIL_SEVERITY, parseSeverity } from "./severity.ts";
import { VERSION } from "./version.ts";
import type { ConfigError, ConfigFile, Severity } from "./types.ts";
import type { Policy } from "./policy.ts";

const USAGE = `mcpshield ${VERSION} - static audit for MCP server configs

Usage:
  mcpshield [path] [--json | --sarif | --github] [--min-severity <level>] [--fail-on <level>] [--fix-hints]

  path                 File or directory to audit. Defaults to auto-discovery
                       in the current directory.

Options:
  --json               Machine-readable JSON output
  --sarif              SARIF 2.1.0 output (GitHub code scanning)
  --github             GitHub Actions annotations (file-level)
  --min-severity       Only show findings at or above: info, low, medium, high, critical
  --fail-on            Exit 1 at or above this severity (default: high)
  --policy <file>      Policy file with per-rule severity overrides and failOn
  --baseline <file>    Suppress findings recorded in a baseline file
  --write-baseline     Replace the --baseline file with the current findings
  --explain <rule>     Explain what a rule catches and how to fix it
  --fix-hints          Show a remediation hint under each finding
  -h, --help           Show this help
  -v, --version        Print the version

Discovers:
  claude_desktop_config.json, .claude.json, .mcp.json, opencode.json, opencode.jsonc,
  .cursor/mcp.json, .vscode/mcp.json, .windsurf/mcp.json, mcp.json,
  .continue/config.json, .gemini/settings.json, .qwen/settings.json

Exit codes:
  0  no high or critical findings
  1  at least one high or critical finding
  2  usage error, or a config could not be read/parsed

mcpshield is a static analyzer. It never runs, installs or connects to a
server: commands in configs are inspected as text, URLs are never fetched.`;

interface CliOptions extends RenderOptions {
  json: boolean;
}

function fail(message: string): number {
  process.stderr.write(`mcpshield: ${message}\n\n${USAGE}\n`);
  return 2;
}

/** `--explain <rule>`: print one rule's documentation. */
function explain(id: string, json: boolean): number {
  const rule = ALL_RULES.find((entry) => entry.id.toLowerCase() === id.trim().toLowerCase());
  if (!rule) {
    process.stderr.write(
      `mcpshield: unknown rule "${id}" (known: ${ALL_RULES.map((entry) => entry.id).join(", ")})\n`,
    );
    return 2;
  }

  if (json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          tool: "mcpshield",
          version: VERSION,
          rule: {
            id: rule.id,
            severity: rule.severity,
            title: rule.title,
            description: rule.description,
            remediation: rule.remediation,
          },
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  process.stdout.write(
    `${rule.id}  ${rule.title}\nseverity: ${rule.severity}\n\n${rule.description}\n\nFix: ${rule.remediation}\n`,
  );
  return 0;
}

function main(argv: string[]): number {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        json: { type: "boolean" },
        sarif: { type: "boolean" },
        github: { type: "boolean" },
        "min-severity": { type: "string" },
        "fail-on": { type: "string" },
        policy: { type: "string" },
        baseline: { type: "string" },
        "write-baseline": { type: "boolean" },
        explain: { type: "string" },
        "fix-hints": { type: "boolean" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    });
  } catch (error) {
    return fail(error instanceof Error ? error.message : String(error));
  }

  const { values, positionals } = parsed;

  if (values.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (values.explain !== undefined) {
    return explain(values.explain, values.json ?? false);
  }
  if (values.sarif && values.json) {
    return fail("--json and --sarif are mutually exclusive");
  }
  if (values.github && (values.json || values.sarif)) {
    return fail("--github cannot be combined with --json or --sarif");
  }
  if (positionals.length > 1) {
    return fail("expected at most one path");
  }

  const minSeverity = parseSeverity(values["min-severity"] ?? "info");
  if (!minSeverity) {
    return fail(
      `unknown severity "${values["min-severity"]}" (expected info, low, medium, high or critical)`,
    );
  }

  let cliFailOn: Severity | undefined;
  if (values["fail-on"] !== undefined) {
    cliFailOn = parseSeverity(values["fail-on"]);
    if (!cliFailOn) {
      return fail(
        `unknown severity "${values["fail-on"]}" for --fail-on (expected info, low, medium, high or critical)`,
      );
    }
  }

  let policy: Policy | undefined;
  if (values.policy !== undefined) {
    const policyPath = resolve(values.policy);
    if (!existsSync(policyPath)) return fail(`policy file not found: ${policyPath}`);
    try {
      policy = parsePolicy(readFileSync(policyPath, "utf8"), policyPath);
    } catch (error) {
      return fail(error instanceof Error ? error.message : String(error));
    }
  }

  const failOn = cliFailOn ?? policy?.failOn ?? FAIL_SEVERITY;

  if (values["write-baseline"] && values.baseline === undefined) {
    return fail("--write-baseline requires --baseline <file>");
  }

  const explicitPath = positionals.length === 1;
  const target = explicitPath ? resolve(positionals[0]!) : process.cwd();
  if (!existsSync(target)) {
    return fail(`path not found: ${target}`);
  }

  let stats;
  try {
    stats = statSync(target);
  } catch (error) {
    return fail(
      `could not read ${target}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  let files: string[];
  if (stats.isFile()) files = [target];
  else if (stats.isDirectory()) files = discoverConfigs(target);
  else return fail(`not a file or directory: ${target}`);

  const options: CliOptions = {
    json: values.json ?? false,
    cwd: process.cwd(),
    minSeverity,
    failOn,
    fixHints: values["fix-hints"] ?? false,
    color: Boolean(process.stdout.isTTY) && !("NO_COLOR" in process.env),
  };
  if (files.length === 0 && explicitPath) {
    return fail(`no MCP config files found under ${target}`);
  }

  const configs: ConfigFile[] = [];
  const errors: ConfigError[] = [];
  for (const file of files) {
    try {
      configs.push(parseConfigText(readFileSync(file, "utf8"), file));
    } catch (error) {
      errors.push({ file, message: error instanceof Error ? error.message : String(error) });
    }
  }

  let result = audit(configs, { cwd: process.cwd(), errors });
  if (policy) result = applyPolicy(result, policy);

  if (values.baseline !== undefined) {
    const baselinePath = resolve(values.baseline);
    const written = values["write-baseline"] ?? false;
    try {
      if (written) {
        writeBaseline(baselinePath, result.findings);
      } else if (!existsSync(baselinePath)) {
        return fail(`baseline file not found: ${baselinePath}`);
      }
      const baseline = readBaseline(baselinePath);
      const outcome = applyBaseline(result.findings, baseline, baselinePath);
      result = withFindings(result, outcome.findings);
      options.baseline = {
        file: baselinePath,
        suppressed: outcome.suppressed,
        stale: outcome.stale,
        written,
      };
    } catch (error) {
      return fail(error instanceof Error ? error.message : String(error));
    }
  }

  const rendered = values.sarif
    ? renderSarif(result, options)
    : values.github
      ? renderGithub(result, options)
      : options.json
        ? renderJson(result, options)
        : renderText(result, options);
  process.stdout.write(`${rendered}\n`);
  return exitCodeFor(result, failOn);
}

process.exitCode = main(process.argv.slice(2));
