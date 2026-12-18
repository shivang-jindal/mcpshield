import test from "node:test";
import assert from "node:assert/strict";
import { homedir } from "node:os";
import { findingsFor, server } from "./helpers.ts";

test("MCP005 flags --allow-write /", () => {
  const findings = findingsFor("MCP005", [
    server({ command: "npx", args: ["-y", "fs-server", "--allow-write", "/"] }),
  ]);
  assert.equal(findings.length, 1);
  assert.match(findings[0]!.message, /write access/);
});

test("MCP005 flags --allow-write ~", () => {
  assert.equal(
    findingsFor("MCP005", [server({ command: "fs", args: ["--allow-write", "~"] })]).length,
    1,
  );
});

test("MCP005 flags --allow-write=<home>", () => {
  assert.equal(
    findingsFor("MCP005", [server({ command: "fs", args: [`--allow-write=${homedir()}`] })]).length,
    1,
  );
});

test("MCP005 flags a docker volume mounted from /", () => {
  assert.equal(
    findingsFor("MCP005", [server({ command: "docker", args: ["run", "-v", "/:/host", "img"] })])
      .length,
    1,
  );
});

test("MCP005 flags --mount source=/", () => {
  assert.equal(
    findingsFor("MCP005", [
      server({ command: "docker", args: ["run", "--mount", "type=bind,source=/,target=/host", "img"] }),
    ]).length,
    1,
  );
});

test("MCP005 flags inline --mount= and --volume=", () => {
  for (const args of [
    ["run", "--mount=type=bind,source=/,target=/host", "img"],
    ["run", "--volume=/:/host", "img"],
    ["run", "-v=/:/host", "img"],
  ]) {
    assert.equal(findingsFor("MCP005", [server({ command: "docker", args })]).length, 1, args.join(" "));
  }
});

test("MCP005 flags any user's home root, not just this machine's", () => {
  for (const path of ["/home/someone", "/Users/someone", "/root", "C:\\Users\\someone"]) {
    assert.equal(
      findingsFor("MCP005", [server({ command: "fs", args: ["--allow-write", path] })]).length,
      1,
      path,
    );
  }
});

test("MCP005 accepts a project directory inside a home directory", () => {
  assert.equal(
    findingsFor("MCP005", [server({ command: "fs", args: ["--allow-write", "/home/someone/project"] })])
      .length,
    0,
  );
});

test("MCP005 flags a Windows drive root", () => {
  assert.equal(
    findingsFor("MCP005", [server({ command: "fs", args: ["--allow-write", "C:\\"] })]).length,
    1,
  );
});

test("MCP005 accepts a project-scoped path", () => {
  assert.equal(
    findingsFor("MCP005", [server({ command: "fs", args: ["--allow-write", "./data"] })]).length,
    0,
  );
});

test("MCP005 accepts a non-home temp path", () => {
  assert.equal(
    findingsFor("MCP005", [server({ command: "fs", args: ["--allow-write", "/tmp/mcp-data"] })])
      .length,
    0,
  );
});
