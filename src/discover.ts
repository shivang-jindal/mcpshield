import { readdirSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

/**
 * File names mcpshield treats as MCP configs. The directory does not matter:
 * `.cursor/mcp.json`, `.vscode/mcp.json` and `.windsurf/mcp.json` all match via
 * `mcp.json`.
 */
export const CONFIG_NAMES: ReadonlySet<string> = new Set([
  "claude_desktop_config.json",
  ".claude.json",
  ".mcp.json",
  "opencode.json",
  "opencode.jsonc",
  "mcp.json",
  "mcp_config.json",
  "mcp_settings.json",
  "cline_mcp_settings.json",
]);

/**
 * Paths relative to the discovery root, for config files whose name is too
 * generic to match anywhere (`settings.json` is everywhere).
 */
export const CONFIG_PATHS: ReadonlySet<string> = new Set([
  ".zed/settings.json",
  ".continue/config.json",
  ".gemini/settings.json",
  ".qwen/settings.json",
]);

/** Directories that never contain a config worth auditing and can be huge. */
const SKIP_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  "dist",
  "build",
  "out",
  "coverage",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  ".venv",
  "venv",
  "__pycache__",
  "vendor",
  "target",
]);

export interface DiscoverOptions {
  /** How deep to descend below the root. Defaults to 8. */
  maxDepth?: number;
}

/**
 * Recursively find MCP config files below `root`.
 *
 * Skips dependency/build/VCS directories, does not follow symlinks (so a
 * symlink loop cannot hang the CLI), and returns absolute paths sorted for
 * deterministic output.
 */
export function discoverConfigs(root: string, options: DiscoverOptions = {}): string[] {
  const base = resolve(root);
  const maxDepth = options.maxDepth ?? 8;
  const found: string[] = [];

  const walk = (dir: string, depth: number): void => {
    if (depth > maxDepth) return;

    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return; // unreadable directory: not fatal for discovery
    }

    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(join(dir, entry.name), depth + 1);
      } else if (entry.isFile()) {
        const file = join(dir, entry.name);
        const rel = relative(base, file).split(sep).join("/");
        if (CONFIG_NAMES.has(entry.name) || CONFIG_PATHS.has(rel)) found.push(file);
      }
    }
  };

  walk(base, 0);
  return [...new Set(found)].sort();
}
