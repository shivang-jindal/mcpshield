import type { ConfigFile, McpServer } from "./types.ts";
import { parseJsonc } from "./jsonc.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Coerce a JSON object into a string map, keeping only scalar values. */
function stringRecord(value: unknown): Record<string, string> {
  if (!isRecord(value)) return {};
  const out: Record<string, string> = {};
  for (const [key, raw] of Object.entries(value)) {
    if (typeof raw === "string") out[key] = raw;
    else if (typeof raw === "number" || typeof raw === "boolean") out[key] = String(raw);
  }
  return out;
}

/** Coerce an args value (array or single string) into a string list. */
function stringList(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") out.push(item);
    else if (typeof item === "number") out.push(String(item));
  }
  return out;
}

export interface ServerEntry {
  name: string;
  /** JSON key path the entry was found under. */
  source: string;
  value: unknown;
}

/**
 * Pull server entries out of every shape we know about:
 *
 * - `mcpServers`      Claude Desktop, Cursor, Windsurf, `.mcp.json`
 * - `servers`         VS Code (`.vscode/mcp.json`)
 * - `mcp.servers`     opencode, per the documented shape
 * - `mcp.<name>`      opencode's flat server map (when `mcp.servers` is absent)
 * - `context_servers` Zed (`context_servers` in `.zed/settings.json`)
 * - `projects.<path>.mcpServers` Claude Code's user config (`~/.claude.json`)
 *
 * A document may contain several; all are returned.
 */
export function extractServerEntries(doc: unknown): ServerEntry[] {
  if (!isRecord(doc)) return [];

  const entries: ServerEntry[] = [];
  const addMap = (map: unknown, source: string, onlyServers = false): void => {
    if (!isRecord(map)) return;
    for (const [name, value] of Object.entries(map)) {
      if (onlyServers && !looksLikeServer(value)) continue;
      entries.push({ name, source, value });
    }
  };

  addMap(doc.mcpServers, "mcpServers");
  addMap(doc.servers, "servers");
  // Zed's map also holds extension-provided servers, which have no command to audit.
  addMap(doc.context_servers, "context_servers", true);

  // Claude Code's user config keeps project-scoped servers under projects.<path>.
  if (isRecord(doc.projects)) {
    for (const [projectPath, project] of Object.entries(doc.projects)) {
      if (!isRecord(project)) continue;
      addMap(project.mcpServers, `projects[${JSON.stringify(projectPath)}].mcpServers`);
    }
  }

  if (isRecord(doc.mcp)) {
    if (isRecord(doc.mcp.servers)) {
      addMap(doc.mcp.servers, "mcp.servers");
    } else {
      const values = Object.values(doc.mcp);
      const looksLikeServerMap =
        values.length > 0 &&
        values.every(
          (value) =>
            isRecord(value) && ("command" in value || "url" in value || "type" in value),
        );
      if (looksLikeServerMap) addMap(doc.mcp, "mcp");
    }
  }

  return entries;
}

/** A config entry with something to run or connect to. */
function looksLikeServer(value: unknown): boolean {
  return isRecord(value) && ("command" in value || "url" in value);
}

/**
 * Normalize one raw entry into a server. Handles command arrays (opencode),
 * command objects (older Zed: `{ path, args, env }`), `environment` as an
 * alias of `env`, and string-or-array args.
 */
export function toServer(
  file: string,
  entry: ServerEntry,
): McpServer | undefined {
  if (!isRecord(entry.value)) return undefined;

  const env: Record<string, string> = {
    ...stringRecord(entry.value.env),
    ...stringRecord(entry.value.environment),
  };
  const headers = stringRecord(entry.value.headers);

  let command: string | undefined;
  let args: string[] = [];
  if (Array.isArray(entry.value.command)) {
    const parts = stringList(entry.value.command);
    command = parts[0];
    args = parts.slice(1);
  } else if (isRecord(entry.value.command)) {
    const spec = entry.value.command;
    command =
      typeof spec.path === "string"
        ? spec.path
        : typeof spec.command === "string"
          ? spec.command
          : undefined;
    args = stringList(spec.args);
    if (args.length === 0) args = stringList(entry.value.args);
    Object.assign(env, stringRecord(spec.env));
  } else if (typeof entry.value.command === "string") {
    command = entry.value.command;
    args = stringList(entry.value.args);
  }

  const url = typeof entry.value.url === "string" ? entry.value.url : undefined;

  const base = {
    name: entry.name,
    file,
    source: entry.source,
    args,
    env,
    headers,
  };

  if (command) return { ...base, kind: "stdio", command };
  if (url) return { ...base, kind: "remote", url };
  return { ...base, kind: "unknown" };
}

/** Parse a JSON/JSONC config document. Throws on malformed input. */
export function parseConfigText(text: string, file: string): ConfigFile {
  const doc = parseJsonc(text);
  const servers: McpServer[] = [];
  for (const entry of extractServerEntries(doc)) {
    const server = toServer(file, entry);
    if (server) servers.push(server);
  }
  return { file, servers };
}
