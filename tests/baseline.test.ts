import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import {
  applyBaseline,
  parseBaseline,
  readBaseline,
  renderBaseline,
  writeBaseline,
} from "../src/baseline.ts";
import type { Finding } from "../src/types.ts";
import { tempDir } from "./helpers.ts";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    rule: "MCP001",
    severity: "medium",
    server: "fs",
    file: "/repo/.mcp.json",
    message: "npx runs pkg without an exact version",
    fix: "pin it",
    ...overrides,
  };
}

const BASELINE = join(tempDir("mcpshield-baseline-"), "mcpshield-baseline.json");

test("a rendered baseline parses back to the same entries", () => {
  const findings = [
    finding(),
    finding({ rule: "MCP003", server: "api" }),
  ];
  const baseline = parseBaseline(renderBaseline(findings, BASELINE), BASELINE);
  assert.equal(baseline.version, 1);
  assert.equal(baseline.findings.length, 2);
  assert.deepEqual(
    baseline.findings.map((entry) => entry.rule).sort(),
    ["MCP001", "MCP003"],
  );
});

test("paths are stored relative to the baseline file", () => {
  const file = join(BASELINE, "..", "..", "repo", ".mcp.json");
  const text = renderBaseline([finding({ file })], BASELINE);
  const entry = parseBaseline(text, BASELINE).findings[0]!;
  assert.ok(entry.file.endsWith("repo/.mcp.json"), entry.file);
  assert.ok(entry.file.startsWith(".."), entry.file);
  assert.ok(!entry.file.includes("\\"), entry.file);
});

test("rejects a wrong version", () => {
  assert.throws(() => parseBaseline(`{"version":2,"findings":[]}`, BASELINE), /version 2/);
});

test("rejects a missing findings array", () => {
  assert.throws(() => parseBaseline(`{"version":1}`, BASELINE), /findings must be an array/);
});

test("rejects an entry with a missing field", () => {
  assert.throws(
    () => parseBaseline(`{"version":1,"findings":[{"rule":"MCP001"}]}`, BASELINE),
    /findings\[0\]\.file must be a string/,
  );
});

test("rejects invalid JSON", () => {
  assert.throws(() => parseBaseline("{ nope", BASELINE), /invalid JSON/);
});

test("applyBaseline suppresses matching findings and keeps the rest", () => {
  const accepted = finding();
  const fresh = finding({ rule: "MCP002", server: "shell", severity: "high" });
  const baseline = parseBaseline(renderBaseline([accepted], BASELINE), BASELINE);
  const outcome = applyBaseline([accepted, fresh], baseline, BASELINE);
  assert.deepEqual(outcome.findings, [fresh]);
  assert.equal(outcome.suppressed, 1);
  assert.equal(outcome.stale, 0);
});

test("a baseline entry matches regardless of severity", () => {
  const baseline = parseBaseline(renderBaseline([finding()], BASELINE), BASELINE);
  const reranked = finding({ severity: "critical" });
  assert.equal(applyBaseline([reranked], baseline, BASELINE).suppressed, 1);
});

test("stale entries are counted", () => {
  const baseline = parseBaseline(
    renderBaseline([finding(), finding({ rule: "MCP009" })], BASELINE),
    BASELINE,
  );
  const outcome = applyBaseline([finding()], baseline, BASELINE);
  assert.equal(outcome.suppressed, 1);
  assert.equal(outcome.stale, 1);
});

test("duplicate findings need duplicate baseline entries", () => {
  const baseline = parseBaseline(renderBaseline([finding()], BASELINE), BASELINE);
  const outcome = applyBaseline([finding(), finding()], baseline, BASELINE);
  assert.equal(outcome.suppressed, 1);
  assert.equal(outcome.findings.length, 1);
});

test("writeBaseline and readBaseline round-trip through disk", () => {
  const dir = tempDir("mcpshield-baseline-");
  const file = join(dir, "baseline.json");
  writeBaseline(file, [finding()]);
  assert.equal(readBaseline(file).findings.length, 1);
});
