import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { AuditResult, ConfigFile, McpServer } from "../src/types.ts";
import { audit } from "../src/audit.ts";

let counter = 0;

/** A fresh temp directory, unique per call. */
export function tempDir(prefix = "mcpshield-test-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

/** A path in a fresh temp directory that does not need to exist. */
export function tempFile(name = ".mcp.json"): string {
  return join(tempDir(), `${counter++}`, name);
}

/** Build a normalized server with sensible defaults. */
export function server(overrides: Partial<McpServer> = {}): McpServer {
  return {
    name: "demo",
    file: tempFile(),
    source: "mcpServers",
    kind: "stdio",
    command: "npx",
    args: [],
    env: {},
    headers: {},
    ...overrides,
  };
}

/** Group servers into configs and run the full audit. */
export function auditServers(servers: McpServer[], cwd = process.cwd()): AuditResult {
  const byFile = new Map<string, ConfigFile>();
  for (const entry of servers) {
    const config = byFile.get(entry.file) ?? { file: entry.file, servers: [] };
    config.servers.push(entry);
    byFile.set(entry.file, config);
  }
  return audit([...byFile.values()], { cwd });
}

/** Findings for one rule id. */
export function findingsFor(rule: string, servers: McpServer[], cwd?: string) {
  return auditServers(servers, cwd).findings.filter((finding) => finding.rule === rule);
}

/** Write a file, creating parent directories. */
export function write(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

/** Write a JSON file, creating parent directories. */
export function writeJson(path: string, value: unknown): void {
  write(path, JSON.stringify(value, null, 2));
}

/**
 * Fake credentials are assembled at runtime so no committed file contains a
 * string that GitHub's push protection would treat as a live token.
 */
export const fake = {
  openai: (): string => `sk-${"a".repeat(24)}`,
  github: (): string => `ghp_${"b".repeat(36)}`,
  aws: (): string => `AKIA${"C".repeat(16)}`,
  bearer: (): string => `Bearer ${"d".repeat(24)}`,
  generic: (): string => `${"e".repeat(20)}`,
};
