import { homedir } from "node:os";
import { posix, win32 } from "node:path";
import type { McpServer } from "../types.ts";
import { draft, serverRule } from "./helpers.ts";

/**
 * MCP005 - a filesystem-capable server is given write access to `/`, a drive
 * root, or an ancestor of the user's home directory. One compromised tool call
 * then reaches every file the user can write.
 */

const WRITE_FLAGS = new Set([
  "--allow-write",
  "--write",
  "--rw",
  "--read-write",
  "--allow-write-paths",
]);

function expandHome(value: string): string {
  const home = homedir();
  return value
    .trim()
    .replace(/^~(?=$|[\\/])/, home)
    .replace(/^\$\{HOME\}(?=$|[\\/])/, home)
    .replace(/^\$HOME(?=$|[\\/])/, home)
    .replace(/^%USERPROFILE%/i, home);
}

function looksWindows(value: string): boolean {
  return /^[A-Za-z]:[\\/]/.test(value) || value.startsWith("\\\\");
}

function normalize(value: string): string {
  const expanded = expandHome(value);
  return looksWindows(expanded) ? win32.normalize(expanded) : posix.normalize(expanded);
}

function isFilesystemRoot(value: string): boolean {
  if (looksWindows(value)) return /^[A-Za-z]:\\$/.test(win32.normalize(value));
  const normalized = posix.normalize(value);
  return normalized === "/" || normalized === "//";
}

/** True when a path is a root or an ancestor of (or equal to) the home dir. */
export function isBroadPath(raw: string): boolean {
  if (!raw.trim()) return false;
  const path = normalize(raw);
  if (!path) return false;
  if (isFilesystemRoot(path)) return true;
  if (isUserHomeRoot(path)) return true;

  const home = normalize(homedir());
  if (path === home) return true;

  const sep = looksWindows(path) ? "\\" : "/";
  const prefix = path.endsWith(sep) ? path : `${path}${sep}`;
  return home.startsWith(prefix);
}

/**
 * Machine-independent user roots: `/home/<name>`, `/Users/<name>`, `/root`,
 * `C:\Users\<name>` and the parent directories. The scanned config may come
 * from another machine, where comparing against this machine's homedir fails.
 */
function isUserHomeRoot(path: string): boolean {
  if (looksWindows(path)) {
    const normalized = win32.normalize(path).replace(/\\$/, "");
    return /^[A-Za-z]:\\Users(?:\\[^\\]+)?$/i.test(normalized);
  }
  const normalized = posix.normalize(path);
  if (normalized === "/root" || normalized === "/home" || normalized === "/Users") return true;
  return /^\/(?:home|Users)\/[^/]+$/.test(normalized);
}

/** Host side of a docker-style `host:container[:opts]` volume spec. */
function volumeHost(spec: string): string {
  const windows = /^([A-Za-z]:[\\/][^:]*)(?::.*)?$/.exec(spec);
  if (windows) return windows[1]!;
  return spec.split(":")[0] ?? "";
}

/** Host source of a `--mount` spec: `type=bind,source=/x,target=/y`. */
function mountSource(spec: string): string | undefined {
  return /(?:^|,)(?:source|src)=([^,]+)/.exec(spec)?.[1];
}

function broadPaths(server: McpServer): string[] {
  if (server.kind !== "stdio") return [];
  const found: string[] = [];
  const args = server.args;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    const eq = arg.indexOf("=");
    const flag = eq > 0 ? arg.slice(0, eq) : arg;
    const inlineValue = eq > 0 ? arg.slice(eq + 1) : undefined;

    if (WRITE_FLAGS.has(flag)) {
      const value = inlineValue ?? args[i + 1];
      if (value !== undefined && isBroadPath(value)) found.push(value);
      if (inlineValue === undefined && value !== undefined && !value.startsWith("-")) i += 1;
      continue;
    }

    if (flag === "-v" || flag === "--volume" || flag === "--mount") {
      const spec = inlineValue ?? args[i + 1];
      if (spec === undefined) continue;
      const host = flag === "--mount" ? mountSource(spec) : volumeHost(spec);
      if (host && isBroadPath(host)) found.push(host);
      if (inlineValue === undefined) i += 1;
    }
  }

  return [...new Set(found)];
}

export const MCP005 = serverRule(
  {
    id: "MCP005",
    severity: "high",
    title: "Dangerously broad filesystem access",
    description:
      "A filesystem-capable server is granted write access to /, a drive root, or a user's home directory, so one compromised tool call reaches every writable file.",
    remediation:
      "Scope write access to a project directory (e.g. ./data), and keep the server read-only where possible.",
  },
  (server) =>
    broadPaths(server).map((path) =>
      draft(
        server,
        `grants write access to ${path} - that is the filesystem root or your home directory`,
        "scope the write path to a project directory (e.g. ./data), and keep the server read-only where possible",
      ),
    ),
);
