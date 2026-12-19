import type { AuditResult, Finding, McpServer, Severity } from "./types.ts";
import { displayPath } from "./paths.ts";
import { redactText } from "./rules/secrets.ts";
import { invocation } from "./rules/helpers.ts";
import { exitCodeFor } from "./audit.ts";
import { FAIL_SEVERITY, rank, SEVERITIES } from "./severity.ts";
import { VERSION } from "./version.ts";

export interface BaselineInfo {
  file: string;
  suppressed: number;
  stale: number;
  written: boolean;
}

export interface RenderOptions {
  cwd: string;
  minSeverity: Severity;
  fixHints: boolean;
  /** ANSI color. The CLI enables it only for a TTY without NO_COLOR. */
  color: boolean;
  /** Severity that makes the exit code 1. Defaults to high. */
  failOn?: Severity;
  /** Baseline suppression details, when one was used. */
  baseline?: BaselineInfo;
}

const ANSI: Record<Severity, string> = {
  info: "\x1b[36m",
  low: "\x1b[34m",
  medium: "\x1b[33m",
  high: "\x1b[31m",
  critical: "\x1b[1;31m",
};

function paint(text: string, severity: Severity, enabled: boolean): string {
  return enabled ? `${ANSI[severity]}${text}\x1b[0m` : text;
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function short(value: string, max = 96): string {
  const redacted = redactText(value);
  return redacted.length <= max ? redacted : `${redacted.slice(0, max - 3)}...`;
}

function wrap(text: string, width: number): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    if (!line) line = word;
    else if (line.length + 1 + word.length <= width) line += ` ${word}`;
    else {
      lines.push(line);
      line = word;
    }
  }
  if (line) lines.push(line);
  return lines;
}

function visibleFindings(result: AuditResult, minSeverity: Severity): Finding[] {
  return result.findings.filter((finding) => rank(finding.severity) >= rank(minSeverity));
}

function serverIndex(result: AuditResult): Map<string, McpServer> {
  const index = new Map<string, McpServer>();
  for (const config of result.configs) {
    for (const server of config.servers) {
      const key = `${config.file}\0${server.name}`;
      if (!index.has(key)) index.set(key, server);
    }
  }
  return index;
}

function serverLabel(server: McpServer): string {
  if (server.kind === "unknown") return `${server.name} (unknown)`;
  return `${server.name} (${server.kind}: ${short(invocation(server))})`;
}

function severityTable(result: AuditResult, options: RenderOptions): string[] {
  const lines = [`${"Severity".padEnd(9)}Count`, `${"-".repeat(9)}-----`];
  for (const severity of [...SEVERITIES].reverse()) {
    lines.push(
      `${paint(severity.padEnd(9), severity, options.color)}${String(result.summary.bySeverity[severity]).padStart(5)}`,
    );
  }
  lines.push(`${"-".repeat(9)}-----`);
  lines.push(`${"total".padEnd(9)}${String(result.summary.findings).padStart(5)}`);
  return lines;
}

/** Human-readable report, grouped by config file and then by server. */
export function renderText(result: AuditResult, options: RenderOptions): string {
  const lines: string[] = [];
  const visible = visibleFindings(result, options.minSeverity);

  lines.push(
    `mcpshield ${VERSION}  static audit of MCP configs - no server is ever executed`,
  );
  lines.push("");

  if (result.configs.length === 0) {
    lines.push(
      result.errors.length > 0 ? "No configs could be audited." : "No MCP config files found.",
    );
  } else {
    lines.push(
      `Audited ${plural(result.summary.files, "config")}, ${plural(result.summary.servers, "server")}`,
    );
  }
  lines.push("");

  if (visible.length === 0) {
    const hidden = result.findings.length;
    const suppressed = (result.policy?.suppressed ?? 0) + (options.baseline?.suppressed ?? 0);
    lines.push(
      hidden > 0
        ? `No findings at or above ${options.minSeverity} (${hidden} lower-severity finding${hidden === 1 ? "" : "s"} hidden).`
        : suppressed > 0
          ? `No findings left after ${plural(suppressed, "suppressed finding")}.`
          : "No findings.",
    );
    lines.push("");
  } else {
    const index = serverIndex(result);
    const byFile = new Map<string, Finding[]>();
    for (const finding of visible) {
      const group = byFile.get(finding.file) ?? [];
      group.push(finding);
      byFile.set(finding.file, group);
    }

    const files = [...byFile.keys()].sort((a, b) =>
      displayPath(options.cwd, a).localeCompare(displayPath(options.cwd, b)),
    );
    for (const file of files) {
      lines.push(`  ${displayPath(options.cwd, file)}`);

      const byServer = new Map<string, Finding[]>();
      for (const finding of byFile.get(file)!) {
        const group = byServer.get(finding.server) ?? [];
        group.push(finding);
        byServer.set(finding.server, group);
      }

      for (const serverName of [...byServer.keys()].sort((a, b) => a.localeCompare(b))) {
        const server = index.get(`${file}\0${serverName}`);
        lines.push(`    ${server ? serverLabel(server) : serverName}`);

        for (const finding of byServer.get(serverName)!) {
          lines.push(
            `      ${paint(finding.severity.toUpperCase().padEnd(8), finding.severity, options.color)}  ${finding.rule.padEnd(6)}  ${finding.message}`,
          );
          if (options.fixHints) {
            const indent = " ".repeat(24);
            for (const [index, hint] of wrap(finding.fix, 76).entries()) {
              lines.push(`${indent}${index === 0 ? "fix  " : "     "}${hint}`);
            }
          }
        }
      }
      lines.push("");
    }
  }

  if (result.errors.length > 0) {
    lines.push("Could not audit:");
    for (const error of result.errors) {
      lines.push(`  ${displayPath(options.cwd, error.file)} - ${error.message}`);
    }
    lines.push("");
  }

  if (result.policy) {
    const overrides = Object.keys(result.policy.rules).length;
    const parts = [
      overrides > 0 ? `${plural(overrides, "rule")} overridden` : undefined,
      result.policy.suppressed > 0
        ? `${plural(result.policy.suppressed, "finding")} suppressed`
        : undefined,
      result.policy.allowed > 0
        ? `${plural(result.policy.allowed, "finding")} allowlisted`
        : undefined,
      result.policy.failOn ? `failOn ${result.policy.failOn}` : undefined,
    ].filter(Boolean);
    lines.push(
      `policy: ${displayPath(options.cwd, result.policy.file)}${parts.length > 0 ? ` (${parts.join(", ")})` : ""}`,
    );
    lines.push("");
  }

  if (options.baseline) {
    const { file, suppressed, stale, written } = options.baseline;
    const shown = displayPath(options.cwd, file);
    if (written) lines.push(`baseline written: ${plural(suppressed, "finding")} -> ${shown}`);
    const details = [
      `${suppressed} suppressed`,
      stale > 0 ? `${stale} stale ${stale === 1 ? "entry" : "entries"}` : undefined,
    ].filter(Boolean);
    lines.push(`baseline: ${shown} (${details.join(", ")})`);
    lines.push("");
  }

  const hidden = result.findings.length - visible.length;
  if (hidden > 0) {
    lines.push(
      `Showing ${visible.length} of ${result.findings.length} findings (min severity: ${options.minSeverity}).`,
    );
  }

  lines.push(...severityTable(result, options));
  lines.push("");
  lines.push(
    `${plural(result.summary.findings, "finding")} in ${result.summary.filesWithFindings} of ${plural(result.summary.files, "config")} (${plural(result.summary.servers, "server")})`,
  );

  const code = exitCodeFor(result, options.failOn);
  if (code === 0) lines.push(`exit 0 - no findings at or above ${options.failOn ?? FAIL_SEVERITY}`);
  else if (code === 1)
    lines.push(`exit 1 - at least one finding at or above ${options.failOn ?? FAIL_SEVERITY}`);
  else lines.push(`exit 2 - ${plural(result.errors.length, "config")} could not be audited`);

  return lines.join("\n");
}

const GITHUB_LEVEL: Record<Severity, "error" | "warning" | "notice"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "notice",
  info: "notice",
};

function escapeGithubData(value: string): string {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function escapeGithubProperty(value: string): string {
  return escapeGithubData(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

/**
 * GitHub Actions workflow commands, one file-level annotation per visible
 * finding. Config findings have no line number, so the file is the location.
 */
export function renderGithub(result: AuditResult, options: RenderOptions): string {
  return visibleFindings(result, options.minSeverity)
    .map((finding) => {
      const level = GITHUB_LEVEL[finding.severity];
      const title = escapeGithubProperty(`${finding.rule} ${finding.server} (${finding.severity})`);
      const file = escapeGithubProperty(displayPath(options.cwd, finding.file));
      const message = options.fixHints ? `${finding.message} Fix: ${finding.fix}` : finding.message;
      return `::${level} file=${file},title=${title}::${escapeGithubData(message)}`;
    })
    .join("\n");
}

/** Machine-readable report. Secrets are never included: env/header values are key names only. */
export function renderJson(result: AuditResult, options: RenderOptions): string {
  const visible = visibleFindings(result, options.minSeverity);

  const payload = {
    tool: "mcpshield",
    version: VERSION,
    cwd: options.cwd,
    minSeverity: options.minSeverity,
    configs: [...result.configs]
      .sort((a, b) => displayPath(options.cwd, a.file).localeCompare(displayPath(options.cwd, b.file)))
      .map((config) => ({
        file: displayPath(options.cwd, config.file),
        servers: config.servers.map((server) => ({
          name: server.name,
          source: server.source,
          kind: server.kind,
          command: server.command === undefined ? undefined : redactText(server.command),
          args: server.args.map((arg) => redactText(arg)),
          url: server.url === undefined ? undefined : redactText(server.url),
          envKeys: Object.keys(server.env).sort(),
          headerKeys: Object.keys(server.headers).sort(),
        })),
      })),
    findings: visible.map((finding) => ({
      rule: finding.rule,
      severity: finding.severity,
      server: finding.server,
      file: displayPath(options.cwd, finding.file),
      message: finding.message,
      fix: finding.fix,
    })),
    errors: result.errors.map((error) => ({
      file: displayPath(options.cwd, error.file),
      message: error.message,
    })),
    policy: result.policy
      ? {
          file: displayPath(options.cwd, result.policy.file),
          failOn: result.policy.failOn,
          rules: result.policy.rules,
          suppressed: result.policy.suppressed,
          allow: result.policy.allow,
          allowed: result.policy.allowed,
        }
      : undefined,
    baseline: options.baseline
      ? { ...options.baseline, file: displayPath(options.cwd, options.baseline.file) }
      : undefined,
    summary: {
      ...result.summary,
      failOn: options.failOn ?? FAIL_SEVERITY,
      exitCode: exitCodeFor(result, options.failOn),
      shownFindings: visible.length,
    },
  };

  return JSON.stringify(payload, null, 2);
}
