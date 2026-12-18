import type { Finding, McpServer } from "../types.ts";
import { displayPath } from "../paths.ts";
import { gitStatus } from "../gitignore.ts";
import type { Rule, RuleContext } from "./helpers.ts";
import { invocation } from "./helpers.ts";
import { detectSecrets, redactText } from "./secrets.ts";

/**
 * MCP007 - the file contains a plaintext secret *and* git would happily commit
 * it. MCP004 says "this is a secret"; MCP007 says "it is one `git add .` away
 * from being published".
 */
export const MCP007: Rule = {
  id: "MCP007",
  severity: "high",
  title: "Config with a secret is committable",
  description:
    "The config contains a plaintext secret and sits in a git repository that does not ignore it: one `git add .` away from being published.",
  remediation:
    "Add the config to .gitignore (or .git/info/exclude), replace the secret with an environment reference, and rotate anything that may have leaked.",
  run({ configs }: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const seen = new Set<string>();

    for (const config of configs) {
      const status = gitStatus(config.file);
      if (!status.repo || status.ignored) continue;

      for (const server of config.servers) {
        const secrets = detectSecrets(server);
        if (secrets.length === 0) continue;
        const key = `${server.file}\0${server.name}`;
        if (seen.has(key)) continue;
        seen.add(key);

        findings.push({
          rule: "MCP007",
          severity: "high",
          server: server.name,
          file: server.file,
          message: `${secrets.length} plaintext secret${secrets.length === 1 ? "" : "s"} in a file git does not ignore - it can be committed and published`,
          fix: "add this config to .gitignore (or .git/info/exclude) and replace the secret with an environment reference",
        });
      }
    }

    return findings;
  },
};

function signature(server: McpServer): string {
  if (server.kind === "stdio") {
    return `stdio:${server.command ?? ""} ${server.args.join(" ")}`.trim();
  }
  if (server.kind === "remote") return `remote:${server.url ?? ""}`;
  return `unknown:${server.name}`;
}

function short(value: string, max = 72): string {
  const redacted = redactText(value);
  return redacted.length <= max ? redacted : `${redacted.slice(0, max - 1)}…`;
}

/**
 * MCP009 - the same server name means different things in different configs.
 * Whichever client loads which file gets a different binary, which makes
 * "it worked on my machine" a security question rather than an inconvenience.
 */
export const MCP009: Rule = {
  id: "MCP009",
  severity: "low",
  title: "Duplicate server with a different command",
  description:
    "The same server name is defined with a different command or URL in different configs, so which client loads which file changes what actually runs.",
  remediation: "Give each variant a distinct name, or keep one definition in a shared config.",
  run({ servers, cwd }: RuleContext): Finding[] {
    const byName = new Map<string, McpServer[]>();
    for (const server of servers) {
      const group = byName.get(server.name) ?? [];
      group.push(server);
      byName.set(server.name, group);
    }

    const findings: Finding[] = [];
    for (const [name, group] of [...byName].sort(([a], [b]) => a.localeCompare(b))) {
      if (group.length < 2) continue;

      // One representative per config file keeps "across configs" honest: two
      // entries in the same file are the same admin's problem, not drift.
      const byFile = new Map<string, McpServer>();
      for (const server of [...group].sort((a, b) => a.file.localeCompare(b.file))) {
        if (!byFile.has(server.file)) byFile.set(server.file, server);
      }
      const files = [...byFile.keys()];
      if (files.length < 2) continue;

      const original = byFile.get(files[0]!)!;
      for (const file of files.slice(1)) {
        const server = byFile.get(file)!;
        if (signature(server) === signature(original)) continue;

        findings.push({
          rule: "MCP009",
          severity: "low",
          server: name,
          file: server.file,
          message: `server "${name}" is defined differently here (${short(invocation(server))}) than in ${displayPath(cwd, original.file)} (${short(invocation(original))})`,
          fix: "give each variant a distinct name, or keep one definition in a shared config",
        });
      }
    }

    return findings;
  },
};
