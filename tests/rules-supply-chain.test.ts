import test from "node:test";
import assert from "node:assert/strict";
import { findingsFor, server } from "./helpers.ts";

test("MCP001 flags npx without an exact version", () => {
  const findings = findingsFor("MCP001", [server({ command: "npx", args: ["-y", "pkg"] })]);
  assert.equal(findings.length, 1);
  assert.match(findings[0]!.message, /"pkg" without an exact version/);
});

test("MCP001 accepts an exact npm version", () => {
  assert.equal(
    findingsFor("MCP001", [server({ command: "npx", args: ["-y", "pkg@1.2.3"] })]).length,
    0,
  );
});

test("MCP001 flags ranges and @latest", () => {
  for (const spec of ["pkg@latest", "pkg@^1.2.3", "pkg@1.x", "pkg@~1.2.3"]) {
    assert.equal(
      findingsFor("MCP001", [server({ command: "npx", args: ["-y", spec] })]).length,
      1,
      spec,
    );
  }
});

test("MCP001 flags scoped packages without a version", () => {
  assert.equal(
    findingsFor("MCP001", [server({ command: "npx", args: ["-y", "@scope/pkg"] })]).length,
    1,
  );
  assert.equal(
    findingsFor("MCP001", [server({ command: "npx", args: ["-y", "@scope/pkg@1.2.3"] })]).length,
    0,
  );
});

test("MCP001 handles uvx with == pins", () => {
  assert.equal(findingsFor("MCP001", [server({ command: "uvx", args: ["pkg"] })]).length, 1);
  assert.equal(findingsFor("MCP001", [server({ command: "uvx", args: ["pkg==1.2.3"] })]).length, 0);
});

test("MCP001 handles bunx", () => {
  assert.equal(findingsFor("MCP001", [server({ command: "bunx", args: ["pkg"] })]).length, 1);
  assert.equal(findingsFor("MCP001", [server({ command: "bunx", args: ["pkg@2.0.0"] })]).length, 0);
});

test("MCP001 reads the package from npx -p", () => {
  assert.equal(
    findingsFor("MCP001", [server({ command: "npx", args: ["-y", "-p", "pkg", "pkg-cli"] })])
      .length,
    1,
  );
});

test("MCP001 ignores non-runner commands", () => {
  assert.equal(findingsFor("MCP001", [server({ command: "node", args: ["server.js"] })]).length, 0);
});
