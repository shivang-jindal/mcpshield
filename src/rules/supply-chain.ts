import type { FindingDraft, McpServer } from "../types.ts";
import { commandName, draft, serverRule } from "./helpers.ts";

/**
 * MCP001 - a package runner is asked to fetch a package without an exact
 * version. `npx -y pkg` resolves to whatever is newest at launch time, so the
 * same config can execute different code tomorrow (the classic supply-chain
 * footgun).
 */

/** npx/bunx flags that consume the following token. */
const NPM_FLAGS_WITH_VALUE = new Set([
  "--registry",
  "--cache",
  "--userconfig",
  "--prefix",
  "--package",
  "-p",
  "--call",
  "-c",
]);

/** uvx flags that consume the following token. */
const UV_FLAGS_WITH_VALUE = new Set([
  "--python",
  "-p",
  "--index",
  "--default-index",
  "--index-url",
  "--extra-index-url",
  "--index-strategy",
  "--with",
  "--with-editable",
  "--refresh-package",
  "--constraints",
  "-c",
  "--cache-dir",
]);

/** Package specs a runner would install, in the order they appear. */
export function runnerPackages(command: string, args: string[]): string[] {
  const name = commandName(command);
  if (name !== "npx" && name !== "bunx" && name !== "uvx") return [];

  const packages: string[] = [];
  let positional: string | undefined;
  let i = 0;
  while (i < args.length) {
    const arg = args[i]!;

    if (arg === "--") {
      positional = args[i + 1];
      break;
    }

    if (name === "uvx") {
      if (arg === "--from") {
        const next = args[i + 1];
        if (next) packages.push(next);
        i += 2;
        continue;
      }
      if (arg.startsWith("--from=")) {
        packages.push(arg.slice("--from=".length));
        i += 1;
        continue;
      }
    } else {
      if (arg === "-p" || arg === "--package") {
        const next = args[i + 1];
        if (next) packages.push(next);
        i += 2;
        continue;
      }
      if (arg.startsWith("--package=")) {
        packages.push(arg.slice("--package=".length));
        i += 1;
        continue;
      }
    }

    if (arg.startsWith("-")) {
      const flags = name === "uvx" ? UV_FLAGS_WITH_VALUE : NPM_FLAGS_WITH_VALUE;
      i += flags.has(arg) ? 2 : 1;
      continue;
    }

    positional = arg;
    break;
  }

  // `npx -p pkg cmd` installs pkg; `cmd` is the binary from it, not a package.
  if (packages.length > 0) return packages;
  return positional ? [positional] : [];
}

/** True when a package spec names an exact version (or a pinned local source). */
export function isPinned(spec: string): boolean {
  if (!spec) return false;

  // Local paths and file/link specs are pinned by definition.
  if (/^(file:|link:|\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(spec)) return true;

  // Git/URL specs are only pinned when they point at a commit.
  if (spec.includes("://") || spec.startsWith("git+")) {
    return /#[0-9a-f]{7,40}$/i.test(spec);
  }

  // uv/pip style: pkg==1.2.3
  const eq = spec.indexOf("==");
  if (eq > 0) return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(spec.slice(eq + 2));

  // npm style: pkg@1.2.3, @scope/pkg@1.2.3
  const at = spec.lastIndexOf("@");
  if (at <= 0) return false;
  const version = spec.slice(at + 1);
  if (!version || version === "latest") return false;
  if (/[~^*x]/i.test(version)) return false;
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(version);
}

function check(server: McpServer): FindingDraft[] {
  if (server.kind !== "stdio" || !server.command) return [];

  const out: FindingDraft[] = [];
  const seen = new Set<string>();
  for (const spec of runnerPackages(server.command, server.args)) {
    if (isPinned(spec) || seen.has(spec)) continue;
    seen.add(spec);
    out.push(
      draft(
        server,
        `${commandName(server.command)} runs "${spec}" without an exact version - the code can change between launches`,
        `pin it (e.g. ${spec}@1.2.3 or ${spec}==1.2.3), or install it locally and run the binary`,
      ),
    );
  }
  return out;
}

export const MCP001 = serverRule(
  {
    id: "MCP001",
    severity: "medium",
    title: "Unpinned package",
    description:
      "A package runner (npx, bunx or uvx) is asked to fetch a package without an exact version, so the same config can execute different code tomorrow.",
    remediation:
      "Pin an exact version (pkg@1.2.3 or pkg==1.2.3), or install the package locally and run its binary.",
  },
  check,
);
