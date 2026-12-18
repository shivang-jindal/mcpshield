/** Shared types for the mcpshield static auditor. */

export type Severity = "info" | "low" | "medium" | "high" | "critical";

/** A single MCP server entry, normalized from whatever shape the config used. */
export interface McpServer {
  /** Server name as written in the config. */
  name: string;
  /** Absolute path of the config file that declared it. */
  file: string;
  /** JSON key path the entry came from, e.g. `mcpServers` or `mcp.servers`. */
  source: string;
  kind: "stdio" | "remote" | "unknown";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
}

/** One parsed config file and the servers it declares. */
export interface ConfigFile {
  /** Absolute path. */
  file: string;
  servers: McpServer[];
}

/** A rule match. `file` is absolute on the inside, relativized on output. */
export interface Finding {
  rule: string;
  severity: Severity;
  server: string;
  file: string;
  message: string;
  fix: string;
}

/** A finding before the rule registry stamps `rule` and `severity`. */
export type FindingDraft = Pick<Finding, "server" | "file" | "message" | "fix">;

/** A config that could not be read or parsed. */
export interface ConfigError {
  file: string;
  message: string;
}

export interface AuditSummary {
  files: number;
  servers: number;
  findings: number;
  filesWithFindings: number;
  bySeverity: Record<Severity, number>;
}

/** Effective policy settings recorded on an audit result. */
export interface AllowEntry {
  /** MCP server name the entry applies to, exactly as written in the config. */
  server: string;
  /** Rule ids the entry accepts, or "all". */
  rules: "all" | string[];
  /** Why this server is trusted for those rules. Required. */
  reason: string;
}

export interface PolicyInfo {
  /** Absolute path of the policy file. */
  file: string;
  failOn?: Severity;
  rules: Record<string, Severity | "off">;
  /** Findings dropped because their rule is off. */
  suppressed: number;
  /** The safe-server allowlist from the policy. */
  allow: AllowEntry[];
  /** Findings dropped because of the allowlist. */
  allowed: number;
}

export interface AuditResult {
  configs: ConfigFile[];
  findings: Finding[];
  errors: ConfigError[];
  summary: AuditSummary;
  /** Present when a policy file was applied. */
  policy?: PolicyInfo;
}
