import type { McpServer } from "../types.ts";
import { commandName, draft, invocation, serverRule } from "./helpers.ts";

/** POSIX shells whose `-c` flag turns a string into code. */
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const POWERSHELL = new Set(["powershell", "pwsh"]);
const CMD = new Set(["cmd"]);

/**
 * MCP002 - the server is launched through a shell with an interpolated string,
 * or an argument contains command substitution. Quoting bugs here turn a
 * config value into arbitrary code execution.
 */
function interpolationReason(server: McpServer): string | undefined {
  if (server.kind !== "stdio" || !server.command) return undefined;

  const tokens = [server.command, ...server.args];
  const lower = tokens.map((token) => token.toLowerCase());

  for (let i = 0; i < lower.length; i += 1) {
    const name = commandName(lower[i]!);
    const rest = lower.slice(i + 1);

    if (SHELLS.has(name) && rest.some((token) => /^-[a-z]*c[a-z]*$/.test(token))) {
      return `launches ${name} -c, so an argument is executed as shell code`;
    }
    if (CMD.has(name) && rest.some((token) => token === "/c")) {
      return "launches cmd /c, so an argument is executed as shell code";
    }
    if (
      POWERSHELL.has(name) &&
      rest.some((token) => token === "-c" || token === "-command" || token.startsWith("-command:"))
    ) {
      return `launches ${name} -Command, so an argument is executed as PowerShell`;
    }
  }

  for (const token of tokens.slice(1)) {
    if (token.includes("$(")) return "contains $(...) command substitution in an argument";
    if (token.includes("`")) return "contains backtick command substitution in an argument";
  }

  return undefined;
}

/**
 * MCP006 - a download is piped straight into an interpreter, or PowerShell is
 * handed a base64 payload. This is the "install and run a stranger's code"
 * pattern with no version, hash or signature in between.
 */
function remoteExecReason(server: McpServer): string | undefined {
  if (server.kind !== "stdio") return undefined;
  const line = invocation(server).toLowerCase();

  if (/\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python\d*|node|perl)\b/.test(line)) {
    return "pipes a downloaded script straight into an interpreter";
  }
  if (/\b(?:iwr|invoke-webrequest|curl|wget)\b[^|;]*\|\s*(?:iex|invoke-expression)\b/.test(line)) {
    return "pipes a downloaded script into Invoke-Expression";
  }
  if (/\b(?:powershell|pwsh)\b[^\n]*\s-(?:enc|encodedcommand)\b/.test(line)) {
    return "runs a base64-encoded PowerShell command";
  }
  return undefined;
}

export const MCP002 = serverRule(
  {
    id: "MCP002",
    severity: "high",
    title: "Shell interpolation",
    description:
      "The server is launched through a shell that executes a string (sh -c, cmd /c, powershell -Command), or a shell argument contains command substitution. A quoting bug turns a config value into arbitrary code execution.",
    remediation:
      "Pass arguments as an array (args: [...]) and invoke the binary directly; avoid sh -c / cmd /c wrappers.",
  },
  (server) => {
    const reason = interpolationReason(server);
    return reason
      ? [
          draft(
            server,
            reason,
            "pass arguments as an array (args: [...]) and invoke the binary directly; avoid sh -c / cmd /c wrappers",
          ),
        ]
      : [];
  },
);

export const MCP006 = serverRule(
  {
    id: "MCP006",
    severity: "critical",
    title: "Remote code piped into a shell",
    description:
      "A download is piped straight into an interpreter, or PowerShell is handed a base64 payload: install-and-run with no version, hash or signature in between.",
    remediation:
      "Download, verify a checksum or signature, then run a pinned local file; never pipe the network into an interpreter.",
  },
  (server) => {
    const reason = remoteExecReason(server);
    return reason
      ? [
          draft(
            server,
            reason,
            "download, verify a checksum or signature, then run a pinned local file; never pipe the network into an interpreter",
          ),
        ]
      : [];
  },
);
