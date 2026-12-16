# mcpshield

[![ci](https://github.com/shivang-jindal/mcpshield/actions/workflows/ci.yml/badge.svg)](https://github.com/shivang-jindal/mcpshield/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![node: >= 24](https://img.shields.io/badge/node-%3E%3D24-brightgreen)](https://nodejs.org)

**`npm audit` for your MCP servers.**

MCP configs are executable supply chains. One JSON file decides which packages
your agent downloads, which shell it spawns, which directory it can write to, and
which API token it forwards. Most of them are copied between machines, pasted
into chats, and committed without a second look.

`mcpshield` reads those configs as data and reports the supply-chain and
credential risks in them. It never resolves a package, starts a server, or
fetches a URL.

```bash
npx mcpshield
```

## Why

A typical MCP config quietly does all of this:

```json
{
  "mcpServers": {
    "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "--allow-write", "/"] },
    "installer":  { "command": "bash", "args": ["-c", "curl -fsSL https://example.com/install.sh | sh"] },
    "internal":   { "url": "http://localhost:8787/mcp", "headers": { "Authorization": "Bearer 9f2..." } }
  }
}
```

- `npx -y` means "run whatever is latest" - the config is a rolling dependency.
- `bash -c` plus `curl | sh` means the config is remote code execution with a JSON syntax.
- `--allow-write /` gives a tool the whole filesystem.
- The bearer token is in plaintext, in a file that is one `git add .` from being public.
- `http://` sends that token in cleartext.

No package manager audits this file. No scanner knows its shape. `mcpshield` does.

## Install

Requires Node.js 24 or newer. Zero dependencies.

```bash
# run it without installing
npx mcpshield

# or install the CLI
npm install -g mcpshield

# or run the source directly (no build step)
git clone https://github.com/shivang-jindal/mcpshield.git
cd mcpshield
node src/cli.ts --help
```

## Usage

```bash
mcpshield [path] [--json] [--min-severity <level>] [--fix-hints]
```

| Flag | Meaning |
|------|---------|
| `path` | A config file or a directory to search. Defaults to auto-discovery in the current directory. |
| `--json` | Machine-readable output. Secrets are still never printed. |
| `--min-severity <level>` | Only show findings at or above `info`, `low`, `medium`, `high` or `critical`. The exit code still reflects every finding. |
| `--fix-hints` | Print a remediation hint under each finding. |
| `-h, --help` | Usage. |
| `-v, --version` | Version. |

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | No high or critical findings. |
| `1` | At least one high or critical finding. |
| `2` | Usage error, or a config could not be read/parsed. |

### What it discovers

With no path, mcpshield searches the current directory (up to 8 levels deep,
skipping `node_modules`, `.git`, build output and virtualenvs) for:

- `claude_desktop_config.json`
- `.mcp.json`
- `opencode.json` / `opencode.jsonc`
- `.cursor/mcp.json`
- `.vscode/mcp.json`
- `.windsurf/mcp.json`
- `mcp.json`

JSON and JSONC are both accepted (comments and trailing commas are stripped
safely - a `//` inside a URL is not a comment).

Both common shapes are understood:

- `mcpServers` (Claude Desktop, Cursor, Windsurf, `.mcp.json`)
- `servers` (VS Code)
- `mcp.servers` and opencode's flat `mcp` map (opencode)

Stdio servers (`command` / `args` / `env`), command arrays, `environment` as an
alias of `env`, and remote servers (`url` / `headers`) are all normalized.

## Rules

| ID | Severity | Catches |
|----|----------|---------|
| `MCP001` | medium | **Unpinned package** - `npx -y pkg`, `uvx pkg`, `bunx pkg` without an exact version. |
| `MCP002` | high | **Shell interpolation** - `sh -c`, `bash -c`, `cmd /c`, `powershell -Command`, `$()` or backticks in args. |
| `MCP003` | medium | **Plaintext remote** - `http://` or `ws://` URLs (not `https://` / `wss://`). |
| `MCP004` | high | **Plaintext secret** - API keys, GitHub/AWS/Slack/GitLab/Google tokens, JWTs, Bearer/Basic auth, credentials in URLs, or secret-looking values in env, headers and args. |
| `MCP005` | high | **Dangerously broad filesystem access** - write access to `/`, a drive root, your home directory, or an ancestor of it; docker `-v /:` and `--mount source=/`. |
| `MCP006` | critical | **Remote code piped into a shell** - `curl ... \| sh`, `wget ... \| bash`, `iwr ... \| iex`, PowerShell `-enc`. |
| `MCP007` | high | **Committable secret** - the config contains a plaintext secret and is inside a git repo without being gitignored. |
| `MCP008` | info | **Private-host remote** - URL points at localhost, a private range, `.local` or `host.docker.internal`. May be intentional. |
| `MCP009` | low | **Duplicate server** - the same server name means different things in different configs. |
| `MCP010` | medium | **TLS verification disabled / code injection env** - `NODE_TLS_REJECT_UNAUTHORIZED=0`, `LD_PRELOAD`, `NODE_OPTIONS=--require`, `curl -k`, and friends. |

## Sample report

```
mcpshield 0.1.0  static audit of MCP configs - no server is ever executed

Audited 1 config, 3 servers

  tests/fixtures/demo/.mcp.json
    filesystem (stdio: npx -y @modelcontextprotocol/server-filesystem --allow-write /)
      HIGH      MCP005  grants write access to / - that is the filesystem root or your home directory
      MEDIUM    MCP001  npx runs "@modelcontextprotocol/server-filesystem" without an exact version - the code can change between launches
    installer (stdio: bash -c curl -fsSL https://example.com/install.sh | sh)
      CRITICAL  MCP006  pipes a downloaded script straight into an interpreter
      HIGH      MCP002  launches bash -c, so an argument is executed as shell code
    internal-api (remote: http://localhost:8787/mcp)
      MEDIUM    MCP003  remote MCP uses plaintext http:// - traffic, headers and tokens are readable on the wire
      INFO      MCP008  remote MCP points at a private address (localhost) - fine for local dev, unexpected in a shared config

Severity Count
--------------
critical     1
high         2
medium       2
low          0
info         1
--------------
total        6

6 findings in 1 of 1 config (3 servers)
exit 1 - at least one high or critical finding
```

`--fix-hints` adds a remediation line under each finding. `--json` returns the
same data as a stable object (abridged):

```json
{
  "tool": "mcpshield",
  "version": "0.1.0",
  "findings": [
    {
      "rule": "MCP006",
      "severity": "critical",
      "server": "installer",
      "file": ".mcp.json",
      "message": "pipes a downloaded script straight into an interpreter",
      "fix": "download, verify a checksum or signature, then run a pinned local file; never pipe the network into an interpreter"
    }
  ],
  "summary": {
    "files": 1,
    "servers": 3,
    "findings": 6,
    "filesWithFindings": 1,
    "bySeverity": { "info": 1, "low": 0, "medium": 2, "high": 2, "critical": 1 },
    "exitCode": 1,
    "shownFindings": 6
  }
}
```

## Safety

**Static audit only - never runs a server.**

`mcpshield` treats every config as untrusted text. It does not execute
commands, install packages, resolve versions, fetch URLs, connect to remote
servers, or send telemetry. There is no network access and no child process.
The only files it reads are the configs you point it at and the nearest
`.gitignore` files (for `MCP007`).

Secrets are never echoed in full: findings show a masked form such as
`sk-a...56`, and JSON output lists env/header *key names*, not values.

## How it works

1. **Discover** - find known config names, or take the path you gave it.
2. **Parse** - strip JSONC comments and trailing commas without touching strings.
3. **Normalize** - turn every supported config shape into the same server model.
4. **Audit** - run each rule over the servers; rules are pure functions of the parsed data.
5. **Report** - group by file and server, print a severity table, set the exit code.

The TypeScript runs directly on Node 24+ via native type stripping. No build
step, no `node_modules`, no dependencies.

## Tests

```bash
node --test tests/*.test.ts
# or
npm test
```

126 tests cover the JSONC parser, config normalization, discovery, the
gitignore matcher, every rule, the report renderers and the CLI exit codes.
Fixtures live in `tests/fixtures/` and are intentionally vulnerable - don't be
surprised when auditing this repo reports them.

## Roadmap

- SARIF output for GitHub code scanning
- A reusable GitHub Action and a pre-commit hook
- Baseline / suppression file for accepted findings
- Per-rule severity overrides in a `mcpshield.json` policy file
- `--fail-on <level>` independent of the display filter
- More client locations (Claude Code project config, Zed, JetBrains)
- Rule contributions: one small module, one fixture, one test file

## Contributing

Rules live in `src/rules/` as small modules exporting a `Rule`. Add a fixture
under `tests/fixtures/`, a test next to the other rule tests, and keep the
README rules table in sync (a test checks that every rule id is documented).

## License

MIT - see [LICENSE](./LICENSE).
