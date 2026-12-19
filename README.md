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
npx @nexhigh/mcpshield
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
npx @nexhigh/mcpshield

# or install the CLI
npm install -g @nexhigh/mcpshield

# or run the source directly (no build step)
git clone https://github.com/shivang-jindal/mcpshield.git
cd mcpshield
node src/cli.ts --help
```

## Usage

```bash
mcpshield [path] [--json | --sarif | --github] [--min-severity <level>] [--fail-on <level>]
          [--fix-hints] [--policy <file>] [--baseline <file> [--write-baseline]]
          [--explain <rule>]
```

| Flag | Meaning |
|------|---------|
| `path` | A config file or a directory to search. Defaults to auto-discovery in the current directory. |
| `--json` | Machine-readable output. Secrets are still never printed. |
| `--sarif` | SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers. Cannot be combined with `--json`. |
| `--github` | GitHub Actions workflow-command annotations (file-level). Cannot be combined with `--json` or `--sarif`. |
| `--min-severity <level>` | Only show findings at or above `info`, `low`, `medium`, `high` or `critical`. The exit code still reflects every finding. |
| `--fail-on <level>` | Exit 1 at or above this severity (default `high`). Independent of `--min-severity`. |
| `--fix-hints` | Print a remediation hint under each finding. |
| `--policy <file>` | Apply a policy file with per-rule severity overrides, disabled rules and `failOn`. |
| `--baseline <file>` | Suppress findings recorded in a baseline file. |
| `--write-baseline` | Replace the `--baseline` file with the current findings, then apply it. |
| `--explain <rule>` | Describe what a rule catches and how to fix it (works with `--json`). |
| `-h, --help` | Usage. |
| `-v, --version` | Version. |

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | No findings at or above the failure threshold (default: high). |
| `1` | At least one finding at or above the failure threshold. |
| `2` | Usage error, or a config could not be read/parsed. |

### What it discovers

With no path, mcpshield searches the current directory (up to 8 levels deep,
skipping `node_modules`, `.git`, build output and virtualenvs) for:

- `claude_desktop_config.json`
- `.claude.json` (Claude Code user config, including `projects.<path>.mcpServers`)
- `.mcp.json` (Claude Code and others)
- `opencode.json` / `opencode.jsonc`
- `.cursor/mcp.json`
- `.vscode/mcp.json`
- `.windsurf/mcp.json`
- `mcp.json`
- `mcp_config.json` (Windsurf's user config)
- `mcp_settings.json`, `cline_mcp_settings.json` (Cline, Roo Code)
- `.continue/config.json` (Continue)
- `.gemini/settings.json` (Gemini CLI)
- `.qwen/settings.json` (Qwen Code)
- `.zed/settings.json` (Zed - a plain `settings.json` elsewhere is ignored)

JSON and JSONC are both accepted (comments and trailing commas are stripped
safely - a `//` inside a URL is not a comment).

Both common shapes are understood:

- `mcpServers` (Claude Desktop, Cursor, Windsurf, `.mcp.json`)
- `servers` (VS Code)
- `mcp.servers` and opencode's flat `mcp` map (opencode)
- `context_servers` (Zed; extension-provided entries without a command are skipped)
- `projects.<path>.mcpServers` (Claude Code's user config)

Stdio servers (`command` / `args` / `env`), command arrays and objects
(`command: ["npx", "pkg"]`, older Zed's `command: { path, args, env }`),
`environment` as an alias of `env`, and remote servers (`url` / `headers`) are
all normalized.

## Rules

| ID | Severity | Catches |
|----|----------|---------|
| `MCP001` | medium | **Unpinned package** - `npx -y pkg`, `uvx pkg`, `bunx pkg` without an exact version. |
| `MCP002` | high | **Shell interpolation** - `sh -c`, `bash -c`, `cmd /c`, `powershell -Command` wrappers that execute a string as code. |
| `MCP003` | medium | **Plaintext remote** - `http://` or `ws://` URLs (not `https://` / `wss://`). |
| `MCP004` | high | **Plaintext secret** - API keys, GitHub/AWS/Slack/GitLab/Google tokens, JWTs, Bearer/Basic auth, credentials in URLs, or secret-looking values in env, headers and args. |
| `MCP005` | high | **Dangerously broad filesystem access** - write access to `/`, a drive root, your home directory, or an ancestor of it; docker `-v /:` and `--mount source=/`. |
| `MCP006` | critical | **Remote code piped into a shell** - `curl ... \| sh`, `wget ... \| bash`, `iwr ... \| iex`, PowerShell `-enc`. |
| `MCP007` | high | **Committable secret** - the config contains a plaintext secret and is inside a git repo without being gitignored. |
| `MCP008` | info | **Private-host remote** - URL points at localhost, a private range, `.local` or `host.docker.internal`. May be intentional. |
| `MCP009` | low | **Duplicate server** - the same server name means different things in different configs. |
| `MCP010` | medium | **TLS verification disabled / code injection env** - `NODE_TLS_REJECT_UNAUTHORIZED=0`, `LD_PRELOAD`, `NODE_OPTIONS=--require`, `curl -k`, and friends. |

Every rule explains itself: `mcpshield --explain MCP004` prints what it catches
and how to fix it (add `--json` for a structured object).

## Sample report

```
mcpshield 0.2.0  static audit of MCP configs - no server is ever executed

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
exit 1 - at least one finding at or above high
```

`--fix-hints` adds a remediation line under each finding. `--json` returns the
same data as a stable object (abridged):

```json
{
  "tool": "mcpshield",
  "version": "0.2.0",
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
    "failOn": "high",
    "exitCode": 1,
    "shownFindings": 6
  }
}
```

## Policy file

`--policy <file>` applies project settings from a JSONC file (comments and
trailing commas are allowed):

```json
{
  "failOn": "critical",
  "rules": {
    "MCP008": "off",
    "MCP001": "low"
  },
  "allow": [
    { "server": "github", "rules": ["MCP001"], "reason": "the wrapper pins the package before launch" },
    { "server": "internal-fs", "reason": "runs inside a read-only sandbox" }
  ]
}
```

- `rules.<id>`: a severity (`info` ... `critical`) replaces that rule's
  severity for every finding; `"off"` drops its findings entirely.
- `allow`: a safe-server allowlist. Each entry names a server exactly as written
  in the config, an optional list of rule ids (`"all"` when omitted) and a
  required `reason`. Matching findings are dropped and counted as
  `allowed` - separately from `suppressed` by `"off"` - in the text and JSON
  reports. The reason is kept in the policy object so the trust decision stays
  reviewable.
- `failOn`: the exit threshold, same as `--fail-on`. The flag wins when both
  are set.
- Unknown rule ids, unknown top-level keys, unknown allowlist keys and invalid
  severities are errors (exit 2), so a typo cannot silently disable a rule.
- A policy is only read when you pass `--policy` - auditing a directory never
  changes because of a file elsewhere.

## Baselines

A baseline accepts the findings you already know about, so CI fails only on
new ones:

```bash
# record everything the current tree reports
mcpshield --baseline mcpshield-baseline.json --write-baseline

# later: only findings that are not in the baseline fail the run
mcpshield --baseline mcpshield-baseline.json
```

Entries match on rule, file, server and message - not line numbers or
severity - so moving a server around the file keeps the entry valid. Paths are
stored relative to the baseline file, so the same baseline works from any
working directory. The report shows how many findings were suppressed and how
many baseline entries are stale (match nothing any more). The exit code is
computed after suppression.

## SARIF and GitHub Actions

`--sarif` emits SARIF 2.1.0 with rule metadata, severity levels and partial
fingerprints:

```bash
npx @nexhigh/mcpshield --sarif > mcpshield.sarif
```

The repository is also a composite GitHub Action. Upload the SARIF to code
scanning so findings appear in the Security tab and on pull requests:

```yaml
jobs:
  mcpshield:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: shivang-jindal/mcpshield@main
        with:
          sarif-file: mcpshield.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcpshield.sarif
```

Inputs: `path`, `fail-on`, `min-severity`, `policy`, `baseline`, `sarif-file`.

### GitHub annotations

`--github` prints GitHub Actions workflow commands instead of a report:

```text
::error file=.mcp.json,title=MCP006 installer (critical)::pipes a downloaded script straight into an interpreter Fix: ...
```

`critical` and `high` map to `::error`, `medium` to `::warning`, `low` and
`info` to `::notice`. Annotations are file-level: a config is JSON and
mcpshield does not track line numbers. `--fix-hints` appends the remediation to
the message. `--github` cannot be combined with `--json` or `--sarif`.

## Pre-commit

The repo ships a [pre-commit](https://pre-commit.com) hook definition:

```yaml
repos:
  - repo: https://github.com/shivang-jindal/mcpshield
    rev: v0.2.0
    hooks:
      - id: mcpshield
```

It needs Node.js 24+ on `PATH` and audits the repository root (auto-discovery)
whenever a known MCP config changes.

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
5. **Refine** - apply a policy and a baseline if asked, then re-rank and recount.
6. **Report** - group by file and server, print a severity table, set the exit code.

The TypeScript runs directly on Node 24+ via native type stripping. No build
step, no `node_modules`, no dependencies.

## Tests

```bash
node --test tests/*.test.ts
# or
npm test
```

212 tests cover the JSONC parser, config normalization, discovery, the
gitignore matcher, every rule, policy and baseline handling, the report
renderers, SARIF, GitHub annotations and the CLI exit codes. Fixtures live in `tests/fixtures/` and
are intentionally vulnerable - don't be surprised when auditing this repo
reports them.

## Roadmap

- More client locations (JetBrains) and TOML-based configs (Codex)
- Rule contributions: one small module, one fixture, one test file

## Contributing

Rules live in `src/rules/` as small modules exporting a `Rule`. Add a fixture
under `tests/fixtures/`, a test next to the other rule tests, and keep the
README rules table in sync (a test checks that every rule id is documented).

## License

MIT - see [LICENSE](./LICENSE).
