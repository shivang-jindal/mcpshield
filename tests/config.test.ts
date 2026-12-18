import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { extractServerEntries, parseConfigText } from "../src/config.ts";

const FILE = "/project/.mcp.json";

function fixture(path: string): string {
  return readFileSync(new URL(`./fixtures/${path}`, import.meta.url), "utf8");
}

test("parses mcpServers into stdio and remote servers", () => {
  const config = parseConfigText(
    JSON.stringify({
      mcpServers: {
        fs: { command: "npx", args: ["-y", "pkg"] },
        api: { url: "https://example.com/mcp", headers: { Authorization: "x" } },
      },
    }),
    FILE,
  );
  assert.equal(config.file, FILE);
  assert.equal(config.servers.length, 2);

  const fs = config.servers.find((server) => server.name === "fs")!;
  assert.equal(fs.kind, "stdio");
  assert.equal(fs.command, "npx");
  assert.deepEqual(fs.args, ["-y", "pkg"]);
  assert.equal(fs.source, "mcpServers");

  const api = config.servers.find((server) => server.name === "api")!;
  assert.equal(api.kind, "remote");
  assert.equal(api.url, "https://example.com/mcp");
  assert.deepEqual(api.headers, { Authorization: "x" });
});

test("parses mcp.servers (opencode)", () => {
  const config = parseConfigText(
    JSON.stringify({ mcp: { servers: { local: { command: "node", args: ["x.js"] } } } }),
    FILE,
  );
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0]!.source, "mcp.servers");
  assert.equal(config.servers[0]!.command, "node");
});

test("parses Claude Code's user config including project-scoped servers", () => {
  const config = parseConfigText(
    JSON.stringify({
      mcpServers: { user: { command: "npx", args: ["user-pkg"] } },
      projects: {
        "/repo/app": { mcpServers: { project: { command: "node", args: ["x.js"] } } },
        "/repo/empty": { history: [] },
      },
    }),
    FILE,
  );
  assert.deepEqual(
    config.servers.map((server) => [server.name, server.source]),
    [
      ["user", "mcpServers"],
      ["project", 'projects["/repo/app"].mcpServers'],
    ],
  );
});

test("parses VS Code top-level servers", () => {
  const config = parseConfigText(
    JSON.stringify({ servers: { demo: { type: "stdio", command: "npx" } } }),
    FILE,
  );
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0]!.source, "servers");
});

test("parses Zed context_servers", () => {
  const config = parseConfigText(
    JSON.stringify({
      context_servers: {
        demo: { source: "custom", command: "npx", args: ["-y", "pkg"], env: { A: "1" } },
      },
    }),
    FILE,
  );
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0]!.source, "context_servers");
  assert.equal(config.servers[0]!.command, "npx");
  assert.deepEqual(config.servers[0]!.args, ["-y", "pkg"]);
});

test("skips extension-provided context servers without a command", () => {
  const config = parseConfigText(
    JSON.stringify({
      context_servers: {
        ext: { source: "extension", extension_id: "some-extension" },
        custom: { source: "custom", command: "node", args: ["x.js"] },
      },
    }),
    FILE,
  );
  assert.deepEqual(
    config.servers.map((server) => server.name),
    ["custom"],
  );
});

test("parses the older Zed command object", () => {
  const config = parseConfigText(
    JSON.stringify({
      context_servers: {
        demo: {
          command: { path: "uvx", args: ["pkg"], env: { FROM_COMMAND: "1" } },
          env: { FROM_ENTRY: "2" },
        },
      },
    }),
    FILE,
  );
  const demo = config.servers[0]!;
  assert.equal(demo.command, "uvx");
  assert.deepEqual(demo.args, ["pkg"]);
  assert.deepEqual(demo.env, { FROM_COMMAND: "1", FROM_ENTRY: "2" });
});

test("parses opencode's flat mcp server map", () => {
  const config = parseConfigText(
    JSON.stringify({ mcp: { tools: { type: "local", command: ["npx", "pkg"] } } }),
    FILE,
  );
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0]!.source, "mcp");
  assert.equal(config.servers[0]!.command, "npx");
  assert.deepEqual(config.servers[0]!.args, ["pkg"]);
});

test("command arrays become command + args", () => {
  const config = parseConfigText(
    JSON.stringify({ mcpServers: { s: { command: ["uvx", "pkg", "--flag"] } } }),
    FILE,
  );
  assert.equal(config.servers[0]!.command, "uvx");
  assert.deepEqual(config.servers[0]!.args, ["pkg", "--flag"]);
});

test("environment is an alias for env", () => {
  const config = parseConfigText(
    JSON.stringify({ mcpServers: { s: { command: "x", environment: { A: "1" } } } }),
    FILE,
  );
  assert.deepEqual(config.servers[0]!.env, { A: "1" });
});

test("a string args value becomes a one-element list", () => {
  const config = parseConfigText(
    JSON.stringify({ mcpServers: { s: { command: "x", args: "--verbose" } } }),
    FILE,
  );
  assert.deepEqual(config.servers[0]!.args, ["--verbose"]);
});

test("non-object server entries are skipped", () => {
  const config = parseConfigText(
    JSON.stringify({ mcpServers: { good: { command: "x" }, bad: "npx x", num: 5 } }),
    FILE,
  );
  assert.deepEqual(
    config.servers.map((server) => server.name),
    ["good"],
  );
});

test("scalar env values are stringified and nulls dropped", () => {
  const config = parseConfigText(
    JSON.stringify({
      mcpServers: { s: { command: "x", env: { A: 1, B: true, C: "x", D: null } } },
    }),
    FILE,
  );
  assert.deepEqual(config.servers[0]!.env, { A: "1", B: "true", C: "x" });
});

test("parses JSONC with comments and trailing commas", () => {
  const config = parseConfigText(
    `{\n  // comment\n  "mcpServers": { "s": { "command": "x", }, },\n}`,
    FILE,
  );
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0]!.command, "x");
});

test("extractServerEntries returns nothing for a non-object document", () => {
  assert.deepEqual(extractServerEntries([1, 2, 3]), []);
  assert.deepEqual(extractServerEntries(null), []);
});

test("throws on invalid JSON", () => {
  assert.throws(() => parseConfigText("{ nope", FILE), /invalid JSON/);
});

test("parses the committed JSONC opencode fixture", () => {
  const config = parseConfigText(fixture("jsonc/opencode.jsonc"), "opencode.jsonc");
  assert.equal(config.servers.length, 1);
  const local = config.servers[0]!;
  assert.equal(local.source, "mcp.servers");
  assert.equal(local.command, "npx");
  assert.deepEqual(local.args, ["-y", "some-mcp@1.0.0", "--root", "./workspace"]);
  assert.deepEqual(local.env, { LOG_LEVEL: "debug" });
});

test("parses the committed VS Code fixture", () => {
  const config = parseConfigText(fixture("vscode/.vscode/mcp.json"), ".vscode/mcp.json");
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0]!.source, "servers");
  assert.equal(config.servers[0]!.env.API_KEY, "${input:api-key}");
});
