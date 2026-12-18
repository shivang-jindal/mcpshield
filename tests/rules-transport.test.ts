import test from "node:test";
import assert from "node:assert/strict";
import { findingsFor, server } from "./helpers.ts";

function remote(url: string, overrides = {}) {
  return server({ kind: "remote", command: undefined, url, ...overrides });
}

test("MCP003 flags http://", () => {
  assert.equal(findingsFor("MCP003", [remote("http://example.com/mcp")]).length, 1);
});

test("MCP003 flags ws://", () => {
  assert.equal(findingsFor("MCP003", [remote("ws://example.com/socket")]).length, 1);
});

test("MCP003 accepts https:// and wss://", () => {
  assert.equal(findingsFor("MCP003", [remote("https://example.com/mcp")]).length, 0);
  assert.equal(findingsFor("MCP003", [remote("wss://example.com/socket")]).length, 0);
});

test("MCP008 flags localhost and loopback", () => {
  assert.equal(findingsFor("MCP008", [remote("http://localhost:3000")]).length, 1);
  assert.equal(findingsFor("MCP008", [remote("http://127.0.0.1:3000")]).length, 1);
  assert.equal(findingsFor("MCP008", [remote("http://[::1]:3000")]).length, 1);
});

test("MCP008 flags private IPv4 ranges", () => {
  for (const url of [
    "http://192.168.1.5:8080",
    "http://10.1.2.3",
    "http://172.16.0.1",
    "http://172.31.255.255",
    "http://169.254.1.1",
  ]) {
    assert.equal(findingsFor("MCP008", [remote(url)]).length, 1, url);
  }
});

test("MCP008 does not flag public hosts", () => {
  for (const url of [
    "https://mcp.example.com",
    "https://8.8.8.8",
    "https://172.32.0.1",
    "https://fdic.gov",
  ]) {
    assert.equal(findingsFor("MCP008", [remote(url)]).length, 0, url);
  }
});

test("MCP008 flags .local and docker hostnames", () => {
  assert.equal(findingsFor("MCP008", [remote("http://printer.local")]).length, 1);
  assert.equal(findingsFor("MCP008", [remote("http://host.docker.internal:3000")]).length, 1);
});

test("MCP008 flags CGNAT, benchmarking and IPv4-mapped addresses", () => {
  for (const url of [
    "http://100.64.0.1",
    "http://100.127.255.255",
    "http://198.18.0.1",
    "http://[::ffff:127.0.0.1]:3000",
    "http://localhost.:3000",
  ]) {
    assert.equal(findingsFor("MCP008", [remote(url)]).length, 1, url);
  }
});

test("MCP008 does not flag the public neighbours of private ranges", () => {
  for (const url of ["https://100.128.0.1", "https://198.20.0.1"]) {
    assert.equal(findingsFor("MCP008", [remote(url)]).length, 0, url);
  }
});

test("MCP010 flags NODE_TLS_REJECT_UNAUTHORIZED=0", () => {
  const findings = findingsFor("MCP010", [
    server({ command: "node", env: { NODE_TLS_REJECT_UNAUTHORIZED: "0" } }),
  ]);
  assert.equal(findings.length, 1);
  assert.match(findings[0]!.message, /TLS certificate verification/);
});

test("MCP010 flags NODE_TLS_REJECT_UNAUTHORIZED=false", () => {
  assert.equal(
    findingsFor("MCP010", [
      server({ command: "node", env: { NODE_TLS_REJECT_UNAUTHORIZED: "false" } }),
    ]).length,
    1,
  );
});

test("MCP010 accepts NODE_TLS_REJECT_UNAUTHORIZED=1", () => {
  assert.equal(
    findingsFor("MCP010", [
      server({ command: "node", env: { NODE_TLS_REJECT_UNAUTHORIZED: "1" } }),
    ]).length,
    0,
  );
});

test("MCP010 flags native library injection", () => {
  assert.equal(
    findingsFor("MCP010", [server({ command: "node", env: { LD_PRELOAD: "/tmp/x.so" } })])
      .length,
    1,
  );
  assert.equal(
    findingsFor("MCP010", [
      server({ command: "node", env: { DYLD_INSERT_LIBRARIES: "/tmp/x.dylib" } }),
    ]).length,
    1,
  );
});

test("MCP010 flags code loading through NODE_OPTIONS", () => {
  assert.equal(
    findingsFor("MCP010", [
      server({ command: "node", env: { NODE_OPTIONS: "--require ./hook.js" } }),
    ]).length,
    1,
  );
  assert.equal(
    findingsFor("MCP010", [
      server({ command: "node", env: { NODE_OPTIONS: "--max-old-space-size=4096" } }),
    ]).length,
    0,
  );
});

test("MCP010 flags curl -k", () => {
  assert.equal(
    findingsFor("MCP010", [server({ command: "curl", args: ["-k", "https://x"] })]).length,
    1,
  );
});

test("MCP010 flags curl -k inside a short-flag cluster", () => {
  assert.equal(
    findingsFor("MCP010", [server({ command: "curl", args: ["-fsSLk", "https://x"] })]).length,
    1,
  );
  assert.equal(
    findingsFor("MCP010", [server({ command: "curl", args: ["-fsSL", "https://x"] })]).length,
    0,
  );
});

test("MCP010 flags truthy git and npm TLS opt-outs", () => {
  for (const env of [
    { GIT_SSL_NO_VERIFY: "1" },
    { GIT_SSL_NO_VERIFY: "yes" },
    { NPM_CONFIG_STRICT_SSL: "0" },
  ]) {
    assert.equal(findingsFor("MCP010", [server({ command: "node", env })]).length, 1, JSON.stringify(env));
  }
  assert.equal(
    findingsFor("MCP010", [server({ command: "node", env: { GIT_SSL_NO_VERIFY: "0" } })]).length,
    0,
  );
});

test("MCP010 ignores ordinary env vars", () => {
  assert.equal(
    findingsFor("MCP010", [server({ command: "node", env: { LOG_LEVEL: "debug" } })]).length,
    0,
  );
});
