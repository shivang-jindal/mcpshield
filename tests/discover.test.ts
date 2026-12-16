import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { discoverConfigs } from "../src/discover.ts";
import { tempDir, write, writeJson } from "./helpers.ts";

function tree(): string {
  const root = tempDir("mcpshield-discover-");
  writeJson(join(root, ".mcp.json"), { mcpServers: {} });
  write(join(root, "opencode.jsonc"), "{}");
  writeJson(join(root, ".cursor", "mcp.json"), {});
  writeJson(join(root, ".vscode", "mcp.json"), {});
  writeJson(join(root, "sub", "deep", "mcp.json"), {});
  writeJson(join(root, "notes.json"), {});
  writeJson(join(root, "node_modules", "dep", "mcp.json"), {});
  writeJson(join(root, ".git", "mcp.json"), {});
  return root;
}

test("finds known config names recursively", () => {
  const root = tree();
  const found = discoverConfigs(root);
  assert.equal(found.length, 5);
  assert.ok(found.every((file) => file.startsWith(root)));
});

test("ignores unrelated JSON files", () => {
  const root = tree();
  const found = discoverConfigs(root);
  assert.ok(!found.some((file) => file.endsWith("notes.json")));
});

test("skips node_modules and .git", () => {
  const root = tree();
  const found = discoverConfigs(root);
  assert.ok(!found.some((file) => file.includes("node_modules")));
  assert.ok(!found.some((file) => file.includes(".git")));
});

test("respects maxDepth", () => {
  const root = tempDir("mcpshield-depth-");
  writeJson(join(root, "mcp.json"), {});
  writeJson(join(root, "a", "b", "mcp.json"), {});
  const found = discoverConfigs(root, { maxDepth: 1 });
  assert.deepEqual(found, [join(root, "mcp.json")]);
});

test("returns sorted, unique absolute paths", () => {
  const root = tree();
  const found = discoverConfigs(root);
  assert.deepEqual(found, [...found].sort());
  assert.equal(new Set(found).size, found.length);
});

test("returns an empty list for an empty directory", () => {
  assert.deepEqual(discoverConfigs(tempDir("mcpshield-empty-")), []);
});
