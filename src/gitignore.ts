/**
 * Tiny .gitignore evaluator.
 *
 * MCP007 needs one question answered: "would this config with a secret in it be
 * committed?" Shelling out to `git check-ignore` would work but makes the audit
 * depend on git being installed and on the directory being a valid worktree.
 * This module answers the question from the files themselves, and handles the
 * common cases: comments, negation, anchoring, `**`, directory-only patterns and
 * nested .gitignore files.
 */

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";

interface IgnoreRule {
  /** Directory the .gitignore lives in, relative to the repo root (posix, no leading slash). */
  base: string;
  negate: boolean;
  dirOnly: boolean;
  regex: RegExp;
}

export interface GitStatus {
  /** Repo root, or undefined when the file is not inside a git repo. */
  repo: string | undefined;
  /** Whether .gitignore rules exclude the file. */
  ignored: boolean;
}

/** Walk up from `file` looking for a `.git` entry (directory or worktree file). */
export function findRepoRoot(file: string): string | undefined {
  let dir = dirname(resolve(file));
  for (;;) {
    if (existsSync(join(dir, ".git"))) return dir;
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

function toPosix(path: string): string {
  return path.split(sep).join("/");
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Translate one gitignore glob (already stripped of `!` and trailing `/`). */
function globToRegex(pattern: string): RegExp {
  const anchored = pattern.startsWith("/") || pattern.includes("/");
  let glob = pattern.startsWith("/") ? pattern.slice(1) : pattern;

  let source = "";
  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i]!;
    if (ch === "\\" && i + 1 < glob.length) {
      source += escapeRegExp(glob[i + 1]!);
      i += 1;
    } else if (ch === "*") {
      if (glob[i + 1] === "*") {
        i += 1;
        if (glob[i + 1] === "/") {
          i += 1;
          source += "(?:.*/)?";
        } else {
          source += ".*";
        }
      } else {
        source += "[^/]*";
      }
    } else if (ch === "?") {
      source += "[^/]";
    } else if (ch === "[") {
      const close = glob.indexOf("]", i + 1);
      if (close === -1) {
        source += "\\[";
      } else {
        let body = glob.slice(i + 1, close);
        if (body.startsWith("!")) body = `^${body.slice(1)}`;
        source += `[${body}]`;
        i = close;
      }
    } else {
      source += escapeRegExp(ch);
    }
  }

  if (anchored) return new RegExp(`^${source}$`);
  // No slash (besides an optional leading one): match a basename at any depth.
  return new RegExp(`(?:^|/)${source}$`);
}

/** Drop trailing spaces unless they are escaped with a backslash. */
function trimTrailingSpaces(line: string): string {
  let end = line.length;
  while (end > 0 && line[end - 1] === " " && line[end - 2] !== "\\") end -= 1;
  return line.slice(0, end);
}

function parseGitignore(text: string, base: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    let line = trimTrailingSpaces(rawLine);
    if (!line || line.startsWith("#")) continue;

    let negate = false;
    if (line.startsWith("!")) {
      negate = true;
      line = line.slice(1);
    } else if (line.startsWith("\\!") || line.startsWith("\\#")) {
      line = line.slice(1);
    }
    if (!line) continue;

    let dirOnly = false;
    if (line.endsWith("/")) {
      dirOnly = true;
      line = line.slice(0, -1);
    }
    if (!line) continue;

    rules.push({ base, negate, dirOnly, regex: globToRegex(line) });
  }
  return rules;
}

/** Collect .gitignore rules from the repo root down to the file's directory. */
function collectRules(repo: string, file: string): IgnoreRule[] {
  const fileDir = dirname(resolve(file));
  const relDir = toPosix(relative(repo, fileDir));
  const segments = relDir === "" ? [] : relDir.split("/");

  const dirs: string[] = [repo];
  let current = repo;
  for (const segment of segments) {
    current = join(current, segment);
    dirs.push(current);
  }

  const rules: IgnoreRule[] = [];
  for (const dir of dirs) {
    const ignoreFile = join(dir, ".gitignore");
    if (!existsSync(ignoreFile)) continue;
    let text: string;
    try {
      text = readFileSync(ignoreFile, "utf8");
    } catch {
      continue;
    }
    const base = toPosix(relative(repo, dir));
    rules.push(...parseGitignore(text, base));
  }
  return rules;
}

function ruleMatches(rule: IgnoreRule, target: string, isDir: boolean): boolean {
  if (rule.dirOnly && !isDir) return false;
  const scoped = rule.base === "" ? target : target.startsWith(`${rule.base}/`) ? target.slice(rule.base.length + 1) : undefined;
  if (scoped === undefined || scoped === "") return false;
  return rule.regex.test(scoped);
}

/** Is `file` excluded by .gitignore rules in `repo`? */
export function isIgnored(repo: string, file: string): boolean {
  const rules = collectRules(repo, file);
  if (rules.length === 0) return false;

  const rel = toPosix(relative(repo, resolve(file)));
  if (rel.startsWith("../")) return false;

  const parts = rel.split("/");
  const targets: Array<{ path: string; isDir: boolean }> = [];
  for (let i = 1; i < parts.length; i += 1) {
    targets.push({ path: parts.slice(0, i).join("/"), isDir: true });
  }
  targets.push({ path: rel, isDir: false });

  let ignored = false;
  let parentIgnored = false;
  for (const target of targets) {
    // git never descends into an excluded directory, so nothing inside it can
    // be re-included by a later negation.
    let state = parentIgnored;
    if (!parentIgnored) {
      for (const rule of rules) {
        if (ruleMatches(rule, target.path, target.isDir)) state = !rule.negate;
      }
    }
    ignored = state;
    if (target.isDir) parentIgnored = state;
  }
  return ignored;
}

/** Repo membership plus ignore status for one file. */
export function gitStatus(file: string): GitStatus {
  const repo = findRepoRoot(file);
  if (!repo) return { repo: undefined, ignored: false };
  return { repo, ignored: isIgnored(repo, file) };
}
