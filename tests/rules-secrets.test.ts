import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { fake, findingsFor, server, tempDir, write, writeJson } from "./helpers.ts";

test("MCP004 flags an API key in env", () => {
  const findings = findingsFor("MCP004", [server({ env: { OPENAI_API_KEY: fake.openai() } })]);
  assert.equal(findings.length, 1);
  assert.match(findings[0]!.message, /env\.OPENAI_API_KEY/);
});

test("MCP004 flags a GitHub token", () => {
  assert.equal(
    findingsFor("MCP004", [server({ env: { GITHUB_TOKEN: fake.github() } })]).length,
    1,
  );
});

test("MCP004 flags an AWS access key id", () => {
  assert.equal(findingsFor("MCP004", [server({ env: { AWS_KEY: fake.aws() } })]).length, 1);
});

test("MCP004 flags a Bearer header", () => {
  const findings = findingsFor("MCP004", [
    server({ kind: "remote", command: undefined, url: "https://x", headers: { Authorization: fake.bearer() } }),
  ]);
  assert.equal(findings.length, 1);
  assert.match(findings[0]!.message, /headers\.Authorization/);
});

test("MCP004 flags a long value under a secret-sounding name", () => {
  assert.equal(findingsFor("MCP004", [server({ env: { MY_TOKEN: fake.generic() } })]).length, 1);
});

test("MCP004 ignores placeholders and env references", () => {
  const findings = findingsFor("MCP004", [
    server({
      env: {
        API_KEY: "${API_KEY}",
        VSCODE: "${input:api-key}",
        BEARER: "Bearer ${TOKEN}",
        PLACEHOLDER: "Bearer YOUR_TOKEN_HERE",
        FROM_ENV: "$MY_TOKEN",
        EMPTY: "",
        EXAMPLE: "your-api-key-here",
      },
    }),
  ]);
  assert.deepEqual(findings, []);
});

test("MCP004 flags a token passed in args", () => {
  assert.equal(
    findingsFor("MCP004", [server({ command: "node", args: ["--token", fake.openai()] })]).length,
    1,
  );
});

test("MCP004 ignores long values under a secret-sounding name that are references", () => {
  const findings = findingsFor("MCP004", [
    server({
      env: {
        AUTH_TOKEN: "https://example.com/token",
        PASSWORD: "required",
        API_KEY: "/run/secrets/api-key",
        TOKEN_URL: "https://example.com/token",
        API_KEY_FILE: "/home/me/.config/key",
        MONKEY: "bananas123",
        RETRIES: "3",
      },
    }),
  ]);
  assert.deepEqual(findings, []);
});

test("MCP004 flags a credential passed as a flag value", () => {
  const value = "abcdefgh12345678";
  assert.equal(
    findingsFor("MCP004", [
      server({ command: "node", args: ["server.js", "--api-key", value] }),
    ]).length,
    1,
  );
  assert.equal(
    findingsFor("MCP004", [
      server({ command: "node", args: ["server.js", `--api-key=${value}`] }),
    ]).length,
    1,
  );
});

test("MCP004 ignores ordinary flag values", () => {
  assert.equal(
    findingsFor("MCP004", [
      server({ command: "node", args: ["server.js", "--log-level", "debug", "two words"] }),
    ]).length,
    0,
  );
});

test("MCP004 never prints the full secret", () => {
  const secret = fake.openai();
  const findings = findingsFor("MCP004", [server({ env: { API_KEY: secret } })]);
  assert.equal(findings.length, 1);
  assert.ok(!findings[0]!.message.includes(secret));
  assert.match(findings[0]!.message, /sk-a…/);
});

function repoWith(config: unknown, gitignore?: string): { dir: string; file: string } {
  const dir = tempDir("mcpshield-mcp007-");
  mkdirSync(join(dir, ".git"));
  if (gitignore !== undefined) write(join(dir, ".gitignore"), gitignore);
  const file = join(dir, ".mcp.json");
  writeJson(file, config);
  return { dir, file };
}

const secretConfig = () => ({
  mcpServers: { demo: { command: "node", env: { API_KEY: fake.openai() } } },
});

test("MCP007 flags a secret in a repo that does not ignore the config", () => {
  const { dir, file } = repoWith(secretConfig());
  const entry = server({ file, command: "node", env: { API_KEY: fake.openai() } });
  assert.equal(findingsFor("MCP007", [entry], dir).length, 1);
});

test("MCP007 is quiet when the config is gitignored", () => {
  const { dir, file } = repoWith(secretConfig(), ".mcp.json\n");
  const entry = server({ file, command: "node", env: { API_KEY: fake.openai() } });
  assert.equal(findingsFor("MCP007", [entry], dir).length, 0);
});

test("MCP007 is quiet outside a git repo", () => {
  const dir = tempDir("mcpshield-norepo-");
  const file = join(dir, ".mcp.json");
  writeJson(file, secretConfig());
  const entry = server({ file, command: "node", env: { API_KEY: fake.openai() } });
  assert.equal(findingsFor("MCP007", [entry], dir).length, 0);
});

test("MCP007 is quiet when the file has no secret", () => {
  const { dir, file } = repoWith({ mcpServers: { demo: { command: "node" } } });
  const entry = server({ file, command: "node", env: { LOG_LEVEL: "info" } });
  assert.equal(findingsFor("MCP007", [entry], dir).length, 0);
});
