import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import type { McpServer } from "../src/types.ts";
import { fake, findingsFor, server, tempDir } from "./helpers.ts";

function pair(a: Partial<McpServer>, b: Partial<McpServer>, dir: string) {
  return [
    server({ file: join(dir, "a", ".mcp.json"), ...a }),
    server({ file: join(dir, "b", ".mcp.json"), ...b }),
  ];
}

test("MCP009 flags the same server name with different commands", () => {
  const dir = tempDir("mcpshield-mcp009-");
  const findings = findingsFor(
    "MCP009",
    pair(
      { name: "github", command: "npx", args: ["-y", "github-mcp@1.0.0"] },
      { name: "github", command: "npx", args: ["-y", "github-mcp@2.0.0"] },
      dir,
    ),
    dir,
  );
  assert.equal(findings.length, 1);
  assert.match(findings[0]!.message, /a\/\.mcp\.json/);
});

test("MCP009 is quiet for identical commands", () => {
  const dir = tempDir("mcpshield-mcp009-");
  assert.equal(
    findingsFor(
      "MCP009",
      pair(
        { name: "github", command: "npx", args: ["-y", "github-mcp@1.0.0"] },
        { name: "github", command: "npx", args: ["-y", "github-mcp@1.0.0"] },
        dir,
      ),
      dir,
    ).length,
    0,
  );
});

test("MCP009 ignores conflicting entries inside one file", () => {
  const dir = tempDir("mcpshield-mcp009-");
  const file = join(dir, ".mcp.json");
  const findings = findingsFor(
    "MCP009",
    [
      server({ name: "same", file, command: "a" }),
      server({ name: "same", file, command: "b" }),
    ],
    dir,
  );
  assert.equal(findings.length, 0);
});

test("MCP009 compares remote URLs", () => {
  const dir = tempDir("mcpshield-mcp009-");
  const findings = findingsFor(
    "MCP009",
    pair(
      { name: "api", kind: "remote", command: undefined, url: "https://a.example/mcp" },
      { name: "api", kind: "remote", command: undefined, url: "https://b.example/mcp" },
      dir,
    ),
    dir,
  );
  assert.equal(findings.length, 1);
});

test("MCP009 reports each additional conflicting file", () => {
  const dir = tempDir("mcpshield-mcp009-");
  const servers = ["a", "b", "c"].map((letter) =>
    server({ name: "github", file: join(dir, letter, ".mcp.json"), command: letter }),
  );
  assert.equal(findingsFor("MCP009", servers, dir).length, 2);
});

test("MCP009 redacts secrets in the command it prints", () => {
  const dir = tempDir("mcpshield-mcp009-");
  const secret = fake.openai();
  const findings = findingsFor(
    "MCP009",
    pair(
      { name: "api", command: "node", args: ["--token", secret] },
      { name: "api", command: "node", args: ["--token", `${secret}x`] },
      dir,
    ),
    dir,
  );
  assert.equal(findings.length, 1);
  assert.ok(!findings[0]!.message.includes(secret));
});

test("MCP009 ignores different server names", () => {
  const dir = tempDir("mcpshield-mcp009-");
  assert.equal(
    findingsFor(
      "MCP009",
      pair({ name: "a", command: "x" }, { name: "b", command: "y" }, dir),
      dir,
    ).length,
    0,
  );
});
