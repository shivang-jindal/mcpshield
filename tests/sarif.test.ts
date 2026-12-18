import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { audit } from "../src/audit.ts";
import { renderSarif } from "../src/sarif.ts";
import type { AuditResult } from "../src/types.ts";
import { fake, server, tempDir } from "./helpers.ts";

interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: string;
  message: { text: string };
  locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
  partialFingerprints: Record<string, string>;
  properties: { server: string; severity: string; fix: string };
}

interface SarifDoc {
  $schema: string;
  version: string;
  runs: Array<{
    tool: { driver: { name: string; version: string; rules: Array<Record<string, unknown>> } };
    invocations: Array<{ executionSuccessful: boolean; toolExecutionNotifications: unknown[] }>;
    results: SarifResult[];
  }>;
}

function sample(): AuditResult {
  const dir = tempDir("mcpshield-sarif-");
  const file = join(dir, "nested", ".mcp.json");
  return audit(
    [
      {
        file,
        servers: [
          server({
            file,
            name: "installer",
            command: "bash",
            args: ["-c", "curl -fsSL https://example.com/i.sh | sh"],
          }),
          server({
            file,
            name: "api",
            kind: "remote",
            command: undefined,
            url: "http://localhost:8787/mcp",
            env: { OPENAI_API_KEY: fake.openai() },
          }),
        ],
      },
    ],
    { cwd: dir },
  );
}

function parse(result: AuditResult, minSeverity: "info" | "critical" = "info"): SarifDoc {
  const cwd = result.configs[0]
    ? result.configs[0].file.replace(/[\\/]nested[\\/][^\\/]+$/, "")
    : process.cwd();
  return JSON.parse(renderSarif(result, { cwd, minSeverity })) as SarifDoc;
}

test("SARIF output is a valid 2.1.0 document", () => {
  const doc = parse(sample());
  assert.equal(doc.version, "2.1.0");
  assert.match(doc.$schema, /sarif-2\.1\.0/);
  assert.equal(doc.runs.length, 1);
  assert.equal(doc.runs[0]!.tool.driver.name, "mcpshield");
});

test("every result points at a declared rule", () => {
  const doc = parse(sample());
  const run = doc.runs[0]!;
  assert.ok(run.results.length > 0);
  for (const result of run.results) {
    assert.equal(run.tool.driver.rules[result.ruleIndex]!.id, result.ruleId);
  }
});

test("severity maps to SARIF levels", () => {
  const doc = parse(sample());
  const levels = new Map(doc.runs[0]!.results.map((result) => [result.properties.severity, result.level]));
  assert.equal(levels.get("critical"), "error");
  assert.equal(levels.get("high"), "error");
  assert.equal(levels.get("medium"), "warning");
  assert.equal(levels.get("info"), "note");
});

test("rules carry descriptions, help and a security score", () => {
  const doc = parse(sample());
  for (const rule of doc.runs[0]!.tool.driver.rules) {
    assert.ok(typeof rule.fullDescription === "object");
    assert.match(JSON.stringify(rule.help), /Fix/);
    assert.match(String((rule.properties as Record<string, unknown>)["security-severity"]), /^\d\.\d$/);
  }
});

test("artifact locations are relative and use forward slashes", () => {
  const doc = parse(sample());
  for (const result of doc.runs[0]!.results) {
    const uri = result.locations[0]!.physicalLocation.artifactLocation.uri;
    assert.equal(uri, "nested/.mcp.json");
  }
});

test("min severity filters results but keeps the document valid", () => {
  const doc = parse(sample(), "critical");
  assert.ok(doc.runs[0]!.results.every((result) => result.properties.severity === "critical"));
  assert.equal(doc.runs[0]!.tool.driver.rules.length, 1);
});

test("partial fingerprints are stable and distinct", () => {
  const first = parse(sample());
  const second = parse(sample());
  assert.deepEqual(
    first.runs[0]!.results.map((result) => result.partialFingerprints),
    second.runs[0]!.results.map((result) => result.partialFingerprints),
  );
  const hashes = new Set(
    first.runs[0]!.results.map((result) => result.partialFingerprints["mcpshield/v1"]),
  );
  assert.equal(hashes.size, first.runs[0]!.results.length);
});

test("SARIF never includes a full secret", () => {
  const text = renderSarif(sample(), { cwd: process.cwd(), minSeverity: "info" });
  assert.ok(!text.includes(fake.openai()));
});

test("config errors become failed invocations, not results", () => {
  const doc = parse(
    audit([], { errors: [{ file: "/x/mcp.json", message: "invalid JSON" }] }),
  );
  const run = doc.runs[0]!;
  assert.equal(run.results.length, 0);
  assert.equal(run.invocations[0]!.executionSuccessful, false);
  assert.equal(run.invocations[0]!.toolExecutionNotifications.length, 1);
});

test("an empty audit still renders a complete run", () => {
  const doc = parse(audit([]));
  assert.deepEqual(doc.runs[0]!.results, []);
  assert.deepEqual(doc.runs[0]!.tool.driver.rules, []);
  assert.equal(doc.runs[0]!.invocations[0]!.executionSuccessful, true);
});
