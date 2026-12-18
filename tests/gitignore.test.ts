import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { findRepoRoot, gitStatus, isIgnored } from "../src/gitignore.ts";
import { tempDir, write } from "./helpers.ts";

function repo(): string {
  const root = tempDir("mcpshield-gitignore-");
  mkdirSync(join(root, ".git"));
  return root;
}

test("findRepoRoot returns undefined outside a repo", () => {
  const dir = tempDir("mcpshield-norepo-");
  assert.equal(findRepoRoot(join(dir, "sub", "mcp.json")), undefined);
});

test("findRepoRoot finds the .git directory from a nested file", () => {
  const root = repo();
  assert.equal(findRepoRoot(join(root, "a", "b", "mcp.json")), root);
});

test("a plain filename pattern matches at any depth", () => {
  const root = repo();
  write(join(root, ".gitignore"), "mcp.json\n");
  assert.equal(isIgnored(root, join(root, "mcp.json")), true);
  assert.equal(isIgnored(root, join(root, "deep", "mcp.json")), true);
  assert.equal(isIgnored(root, join(root, "opencode.json")), false);
});

test("a directory pattern ignores its contents", () => {
  const root = repo();
  write(join(root, ".gitignore"), "secrets/\n");
  assert.equal(isIgnored(root, join(root, "secrets", "mcp.json")), true);
  assert.equal(isIgnored(root, join(root, "other", "mcp.json")), false);
});

test("negation re-includes a file", () => {
  const root = repo();
  write(join(root, ".gitignore"), "*.json\n!keep.json\n");
  assert.equal(isIgnored(root, join(root, "drop.json")), true);
  assert.equal(isIgnored(root, join(root, "sub", "keep.json")), false);
});

test("a file inside an ignored directory cannot be re-included", () => {
  const root = repo();
  write(join(root, ".gitignore"), "secrets/\n!secrets/keep.json\n");
  assert.equal(isIgnored(root, join(root, "secrets", "mcp.json")), true);
  assert.equal(isIgnored(root, join(root, "secrets", "keep.json")), true);
});

test("nested .gitignore files are applied relative to their directory", () => {
  const root = repo();
  write(join(root, ".gitignore"), "");
  write(join(root, "sub", ".gitignore"), "mcp.json\n");
  assert.equal(isIgnored(root, join(root, "sub", "mcp.json")), true);
  assert.equal(isIgnored(root, join(root, "mcp.json")), false);
});

test("a leading slash anchors the pattern to the repo root", () => {
  const root = repo();
  write(join(root, ".gitignore"), "/mcp.json\n");
  assert.equal(isIgnored(root, join(root, "mcp.json")), true);
  assert.equal(isIgnored(root, join(root, "sub", "mcp.json")), false);
});

test("** matches across directories", () => {
  const root = repo();
  write(join(root, ".gitignore"), "**/mcp.json\n");
  assert.equal(isIgnored(root, join(root, "a", "b", "mcp.json")), true);
});

test("gitStatus reports repo membership and ignore state", () => {
  const root = repo();
  write(join(root, ".gitignore"), "ignored.json\n");
  assert.deepEqual(gitStatus(join(root, "ignored.json")), { repo: root, ignored: true });
  assert.deepEqual(gitStatus(join(root, "tracked.json")), { repo: root, ignored: false });
});
