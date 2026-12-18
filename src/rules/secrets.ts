import type { McpServer } from "../types.ts";
import { draft, serverRule } from "./helpers.ts";

/**
 * MCP004 - a credential is written in plaintext into a config file. Configs
 * get copied into dotfiles repos, pasted into issues, and synced to laptops;
 * a secret in one is a secret in all of them.
 */

export interface SecretHit {
  /** Where it was found, e.g. `env.OPENAI_API_KEY` or `headers.Authorization`. */
  location: string;
  label: string;
  masked: string;
}

interface ValuePattern {
  label: string;
  re: RegExp;
}

const VALUE_PATTERNS: ValuePattern[] = [
  { label: "private key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  {
    label: "GitHub token",
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  },
  { label: "AWS access key id", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "GitLab token", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/ },
  { label: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: "API key", re: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  {
    label: "JWT",
    re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  },
  { label: "bearer token", re: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/i },
  { label: "basic auth credential", re: /\bBasic\s+[A-Za-z0-9+/=]{16,}/i },
  { label: "credential in URL", re: /[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/i },
];

const SECRET_WORDS = new Set([
  "key",
  "apikey",
  "secret",
  "token",
  "password",
  "passwd",
  "pass",
  "credential",
  "credentials",
  "authorization",
  "auth",
]);

/**
 * Is this a name that would hold a secret? Only the last word counts, so
 * `OPENAI_API_KEY` and `X-Api-Key` match while `TOKEN_URL`, `API_KEY_FILE` and
 * `MONKEY` do not.
 */
export function secretNamedKey(key: string): boolean {
  const words = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((word) => word.toLowerCase());
  const last = words[words.length - 1];
  return last !== undefined && SECRET_WORDS.has(last);
}

/**
 * Values that are clearly a reference or setting rather than a credential, so
 * a secret-sounding name alone is not enough to flag them.
 */
function looksLikeNonSecret(value: string): boolean {
  const v = value.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return true; // URL
  if (/^(?:[A-Za-z]:[\\/]|\.{0,2}[\\/]|~[\\/])/.test(v)) return true; // path
  if (/^\d+(?:\.\d+)*$/.test(v)) return true; // number or version
  if (/^(?:true|false|null|none|enabled|disabled|required|optional|default|auto)$/i.test(v)) {
    return true;
  }
  if (v.split(/\s+/).length >= 3) return true; // prose, not a value
  return false;
}

function maskToken(value: string): string {
  const token = value.trim();
  if (token.length <= 8) return "…";
  return `${token.slice(0, 4)}…${token.slice(-2)}`;
}

/** Mask a secret, keeping recognizable prefixes like `Bearer`. */
export function mask(value: string): string {
  const trimmed = value.trim();
  const auth = /^(Bearer|Basic)\s+(.+)$/i.exec(trimmed);
  if (auth) return `${auth[1]} ${maskToken(auth[2]!)}`;
  return maskToken(trimmed);
}

/** Replace anything that looks like a credential in free text. */
export function redactText(text: string): string {
  let out = text;
  for (const { re } of VALUE_PATTERNS) {
    const global = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
    out = out.replace(global, (match) => mask(match));
  }
  return out;
}

function isPlaceholder(value: string): boolean {
  const v = value.trim();
  if (!v) return true;
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v)) return true;
  if (/^\$\{[^}]+\}$/.test(v)) return true;
  if (/^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v)) return true;
  if (/^(?:Bearer|Basic)\s+\$\{[^}]+\}$/i.test(v)) return true;
  if (/^(?:Bearer|Basic)\s+\$[A-Za-z_][A-Za-z0-9_]*$/i.test(v)) return true;
  if (/^<[^>]*>$/.test(v)) return true;
  if (/^(?:env|op|vault|file):/i.test(v)) return true;
  if (
    /^(?:changeme|change[-_ ]?me|placeholder|example|sample|dummy|todo|redacted|secret|password|token|none|null|true|false|0|1)$/i.test(
      v,
    )
  ) {
    return true;
  }
  if (/^(?:your|my)[-_ ]/i.test(v)) return true;
  if (/^(?:x{4,}|\*{4,}|\.{3,})$/i.test(v)) return true;
  return false;
}

function patternHit(value: string): ValuePattern | undefined {
  for (const pattern of VALUE_PATTERNS) {
    const match = pattern.re.exec(value);
    if (!match) continue;
    // `Bearer ${TOKEN}` is a reference; `Bearer YOUR_TOKEN_HERE` is a placeholder.
    if (pattern.label === "bearer token" || pattern.label === "basic auth credential") {
      const token = match[0].replace(/^(?:Bearer|Basic)\s+/i, "");
      if (isPlaceholder(token)) continue;
    }
    return pattern;
  }
  return undefined;
}

function scanValues(
  values: Record<string, string>,
  prefix: string,
  checkName: boolean,
): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const [key, value] of Object.entries(values)) {
    const location = `${prefix}.${key}`;
    const pattern = patternHit(value);
    if (pattern) {
      hits.push({ location, label: pattern.label, masked: mask(value) });
    } else if (
      checkName &&
      secretNamedKey(key) &&
      value.trim().length >= 8 &&
      !isPlaceholder(value) &&
      !looksLikeNonSecret(value)
    ) {
      hits.push({ location, label: `value for ${key}`, masked: mask(value) });
    }
  }
  return hits;
}

/** A credential passed as `--api-key <value>` or `--api-key=<value>`. */
function secretArg(arg: string, previous: string | undefined): boolean {
  const inline = /^--?[A-Za-z0-9-]+=(.+)$/.exec(arg);
  if (inline) {
    const flag = arg.slice(0, arg.indexOf("="));
    return (
      secretNamedKey(flag.replace(/^--?/, "")) &&
      inline[1]!.length >= 8 &&
      !isPlaceholder(inline[1]!) &&
      !looksLikeNonSecret(inline[1]!)
    );
  }
  if (!previous || !/^--?[A-Za-z0-9-]+$/.test(previous)) return false;
  if (!secretNamedKey(previous.replace(/^--?/, ""))) return false;
  return arg.length >= 8 && !arg.startsWith("-") && !isPlaceholder(arg) && !looksLikeNonSecret(arg);
}

/** Every plaintext-looking credential in a server's env, headers and args. */
export function detectSecrets(server: McpServer): SecretHit[] {
  const hits = [
    ...scanValues(server.env, "env", true),
    ...scanValues(server.headers, "headers", true),
  ];

  server.args.forEach((arg, index) => {
    const pattern = patternHit(arg);
    if (pattern) {
      hits.push({ location: `args[${index}]`, label: pattern.label, masked: mask(arg) });
    } else if (secretArg(arg, server.args[index - 1])) {
      hits.push({
        location: `args[${index}]`,
        label: `credential passed on the command line`,
        masked: mask(arg),
      });
    }
  });

  // One finding per location, even if a value matches several patterns.
  const seen = new Set<string>();
  return hits.filter((hit) => {
    if (seen.has(hit.location)) return false;
    seen.add(hit.location);
    return true;
  });
}

export const MCP004 = serverRule(
  {
    id: "MCP004",
    severity: "high",
    title: "Plaintext secret in config",
    description:
      "A credential (API key, cloud token, bearer header, password...) is written in plaintext into a config file that gets copied, synced and committed.",
    remediation:
      "Reference an environment variable or a secret manager instead; rotate the credential if this file was ever shared or committed.",
  },
  (server) =>
    detectSecrets(server).map((hit) =>
      draft(
        server,
        `plaintext ${hit.label} in ${hit.location} (${hit.masked})`,
        "reference an environment variable or a secret manager instead; rotate the credential if this file was ever shared or committed",
      ),
    ),
);
