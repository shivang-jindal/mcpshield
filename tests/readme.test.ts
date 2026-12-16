import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ALL_RULES } from "../src/rules/index.ts";

const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");

test("README rules table matches the registry", () => {
  const rows = [...readme.matchAll(/^\| `(MCP\d{3})` \| ([a-z]+) \|/gm)].map((match) => ({
    id: match[1]!,
    severity: match[2]!,
  }));
  assert.deepEqual(
    rows.map((row) => row.id),
    ALL_RULES.map((rule) => rule.id),
  );
  for (const row of rows) {
    assert.equal(row.severity, ALL_RULES.find((rule) => rule.id === row.id)!.severity, row.id);
  }
});

test("README keeps the safety statement", () => {
  assert.match(readme, /Static audit only/i);
  assert.match(readme, /never runs a server/i);
});
