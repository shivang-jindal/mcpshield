import type { McpServer } from "../types.ts";
import { commandName, draft, serverRule } from "./helpers.ts";

/** Hostnames and address ranges that are not publicly routable. */
export function isPrivateHost(hostname: string): boolean {
  let host = hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);

  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "0.0.0.0" || host === "::" || host === "::1") return true;
  if (host === "host.docker.internal") return true;
  if (/\.(?:local|internal|lan|home\.arpa)$/.test(host)) return true;

  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 169 && b === 254) return true;
  }

  // Only treat these as IPv6 when the host actually looks like IPv6.
  if (host.includes(":")) {
    if (host.startsWith("fe80") || host.startsWith("fc") || host.startsWith("fd")) return true;
  }

  return false;
}

function parseUrl(server: McpServer): URL | undefined {
  if (!server.url) return undefined;
  try {
    return new URL(server.url);
  } catch {
    return undefined;
  }
}

export const MCP003 = serverRule(
  {
    id: "MCP003",
    severity: "medium",
    title: "Plaintext remote transport",
    description:
      "A remote MCP endpoint uses http:// or ws://, so headers, tokens and tool traffic travel unencrypted.",
    remediation: "Use https:// (or wss://) and terminate TLS at the server.",
  },
  (server) => {
    const url = server.url?.trim().toLowerCase();
    if (!url) return [];
    if (url.startsWith("http://")) {
      return [
        draft(
          server,
          "remote MCP uses plaintext http:// - traffic, headers and tokens are readable on the wire",
          "use https:// (or wss://) and terminate TLS at the server",
        ),
      ];
    }
    if (url.startsWith("ws://")) {
      return [
        draft(
          server,
          "remote MCP uses plaintext ws:// - messages and credentials are readable on the wire",
          "use wss:// instead",
        ),
      ];
    }
    return [];
  },
);

export const MCP008 = serverRule(
  {
    id: "MCP008",
    severity: "info",
    title: "Remote points at a private host",
    description:
      "The remote endpoint points at localhost, a private address range or an internal hostname. Fine for local development, surprising in a shared config.",
    remediation:
      "If this config is shared, point it at a public hostname; keep localhost endpoints in a personal, gitignored config.",
  },
  (server) => {
    const url = parseUrl(server);
    if (!url) return [];
    if (!isPrivateHost(url.hostname)) return [];
    return [
      draft(
        server,
        `remote MCP points at a private address (${url.hostname}) - fine for local dev, unexpected in a shared config`,
        "if this config is shared, point it at a public hostname; keep localhost endpoints in a personal, gitignored config",
      ),
    ];
  },
);

/** Env vars that weaken TLS/code-loading guarantees, with a human reason. */
function suspiciousEnv(server: McpServer): Array<{ key: string; reason: string }> {
  const out: Array<{ key: string; reason: string }> = [];
  for (const [key, raw] of Object.entries(server.env)) {
    const name = key.toUpperCase();
    const value = raw.trim().toLowerCase();

    if (name === "NODE_TLS_REJECT_UNAUTHORIZED" && (value === "0" || value === "false")) {
      out.push({ key, reason: "disables TLS certificate verification for the whole Node process" });
    } else if (name === "PYTHONHTTPSVERIFY" && value === "0") {
      out.push({ key, reason: "disables HTTPS certificate verification for Python" });
    } else if (name === "GIT_SSL_NO_VERIFY" && value === "true") {
      out.push({ key, reason: "disables TLS verification for git" });
    } else if (name === "NPM_CONFIG_STRICT_SSL" && value === "false") {
      out.push({ key, reason: "disables TLS verification for npm" });
    } else if ((name === "LD_PRELOAD" || name === "DYLD_INSERT_LIBRARIES") && raw.trim() !== "") {
      out.push({ key, reason: "injects a native library into the server process" });
    } else if (
      name === "NODE_OPTIONS" &&
      /--(?:require|import|inspect|experimental-loader)\b/.test(value)
    ) {
      out.push({ key, reason: "loads extra code or opens a debugger through NODE_OPTIONS" });
    }
  }
  return out;
}

export const MCP010 = serverRule(
  {
    id: "MCP010",
    severity: "medium",
    title: "TLS verification disabled or code injection env",
    description:
      "Environment variables disable TLS certificate verification or inject native libraries and extra code into the server process.",
    remediation:
      "Remove the variable; if a private CA is needed use NODE_EXTRA_CA_CERTS instead of disabling verification.",
  },
  (server) => {
    const findings = suspiciousEnv(server).map(({ key, reason }) =>
      draft(
        server,
        `${key} ${reason}`,
        `remove ${key}; if a private CA is needed use NODE_EXTRA_CA_CERTS instead of disabling verification`,
      ),
    );

    if (server.kind === "stdio" && server.command && commandName(server.command) === "curl") {
      if (server.args.some((arg) => arg === "-k" || arg === "--insecure")) {
        findings.push(
          draft(
            server,
            "curl runs with -k/--insecure, so TLS certificate errors are ignored",
            "drop -k and trust the CA properly",
          ),
        );
      }
    }

    return findings;
  },
);
