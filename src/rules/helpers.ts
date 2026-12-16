import type { ConfigFile, Finding, FindingDraft, McpServer, Severity } from "../types.ts";

export interface RuleContext {
  servers: McpServer[];
  configs: ConfigFile[];
  /** Base directory used to shorten paths in messages. */
  cwd: string;
}

export interface Rule {
  id: string;
  severity: Severity;
  title: string;
  run(ctx: RuleContext): Finding[];
}

/** Build a rule that inspects each server independently. */
export function serverRule(
  id: string,
  severity: Severity,
  title: string,
  check: (server: McpServer) => FindingDraft[],
): Rule {
  return {
    id,
    severity,
    title,
    run({ servers }) {
      return servers.flatMap((server) =>
        check(server).map((draft) => ({ rule: id, severity, ...draft })),
      );
    },
  };
}

/** Shorthand for a finding attached to one server. */
export function draft(server: McpServer, message: string, fix: string): FindingDraft {
  return { server: server.name, file: server.file, message, fix };
}

/** `command arg arg` for a stdio server, or the URL for a remote one. */
export function invocation(server: McpServer): string {
  if (server.kind === "stdio") {
    return [server.command ?? "", ...server.args].join(" ").trim();
  }
  return server.url ?? "";
}

/** Lowercased executable name without path or Windows extension. */
export function commandName(command: string): string {
  const base = command.split(/[\\/]/).pop() ?? command;
  return base.replace(/\.(cmd|exe|bat|ps1)$/i, "").toLowerCase();
}
