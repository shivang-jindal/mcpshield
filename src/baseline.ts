import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type { Finding } from "./types.ts";
import { relativePath } from "./paths.ts";

/**
 * Baseline / suppression file.
 *
 * A baseline records the findings you have accepted so far, so a new audit
 * only fails on findings you have not seen yet. Entries match on rule, file,
 * server and message - not on position or severity - so moving a server
 * between lines or re-ranking a rule keeps the entry valid. File paths are
 * stored relative to the baseline file itself, so the same baseline works from
 * any working directory.
 */

export interface BaselineEntry {
  rule: string;
  file: string;
  server: string;
  message: string;
}

export interface Baseline {
  version: 1;
  findings: BaselineEntry[];
}

export interface BaselineOutcome {
  findings: Finding[];
  suppressed: number;
  stale: number;
}

const ENTRY_FIELDS = ["rule", "file", "server", "message"] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Path of a finding as stored in a baseline that lives in `baselineDir`. */
function storedPath(baselineDir: string, file: string): string {
  return relativePath(baselineDir, file);
}

function keyOf(rule: string, file: string, server: string, message: string): string {
  return [rule, file, server, message].join("\0");
}

function entryKey(entry: BaselineEntry): string {
  return keyOf(entry.rule, entry.file, entry.server, entry.message);
}

function findingKey(finding: Finding, baselineDir: string): string {
  return keyOf(
    finding.rule,
    storedPath(baselineDir, finding.file),
    finding.server,
    finding.message,
  );
}

/** Parse and validate a baseline document. Throws with a path-prefixed message. */
export function parseBaseline(text: string, file: string): Baseline {
  const fail = (message: string): never => {
    throw new Error(`${file}: ${message}`);
  };

  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (error) {
    return fail(`invalid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!isRecord(doc)) fail("baseline must be a JSON object");
  const record = doc as Record<string, unknown>;
  if (record.version !== 1) fail(`unsupported baseline version ${String(record.version)} (expected 1)`);
  if (!Array.isArray(record.findings)) fail("findings must be an array");

  const findings: BaselineEntry[] = [];
  for (const [index, raw] of (record.findings as unknown[]).entries()) {
    if (!isRecord(raw)) fail(`findings[${index}] must be an object`);
    const entry = raw as Record<string, unknown>;
    for (const field of ENTRY_FIELDS) {
      if (typeof entry[field] !== "string") {
        fail(`findings[${index}].${field} must be a string`);
      }
    }
    findings.push({
      rule: entry.rule as string,
      file: entry.file as string,
      server: entry.server as string,
      message: entry.message as string,
    });
  }

  return { version: 1, findings };
}

/** Serialize findings as a baseline, sorted for a stable diff. */
export function renderBaseline(findings: Finding[], baselineFile: string): string {
  const baselineDir = dirname(resolve(baselineFile));
  const entries = findings
    .map((finding) => ({
      rule: finding.rule,
      file: storedPath(baselineDir, finding.file),
      server: finding.server,
      message: finding.message,
    }))
    .sort((a, b) => entryKey(a).localeCompare(entryKey(b)));

  const baseline: Baseline = { version: 1, findings: entries };
  return `${JSON.stringify(baseline, null, 2)}\n`;
}

/**
 * Split findings into kept and suppressed. Entries are matched one-to-one, so
 * a duplicated finding needs a duplicated entry in the baseline.
 */
export function applyBaseline(
  findings: Finding[],
  baseline: Baseline,
  baselineFile: string,
): BaselineOutcome {
  const baselineDir = dirname(resolve(baselineFile));

  const remaining = new Map<string, number>();
  for (const entry of baseline.findings) {
    const key = entryKey(entry);
    remaining.set(key, (remaining.get(key) ?? 0) + 1);
  }

  const kept: Finding[] = [];
  let suppressed = 0;
  for (const finding of findings) {
    const key = findingKey(finding, baselineDir);
    const count = remaining.get(key) ?? 0;
    if (count > 0) {
      remaining.set(key, count - 1);
      suppressed += 1;
    } else {
      kept.push(finding);
    }
  }

  let stale = 0;
  for (const count of remaining.values()) stale += count;

  return { findings: kept, suppressed, stale };
}

/** Read a baseline from disk. */
export function readBaseline(file: string): Baseline {
  return parseBaseline(readFileSync(file, "utf8"), file);
}

/** Write findings to a baseline file. */
export function writeBaseline(file: string, findings: Finding[]): void {
  writeFileSync(file, renderBaseline(findings, file));
}
