import { createHash } from "node:crypto";

/**
 * Stable identity of a finding for baselines and SARIF deduplication: the rule,
 * the file (already normalized by the caller), the server and the message. No
 * line numbers, no severity, so edits elsewhere in the file or a re-ranking do
 * not change it.
 */
export function fingerprintKey(
  rule: string,
  file: string,
  server: string,
  message: string,
): string {
  return [rule, file, server, message].join("\0");
}

/** Short, stable hash of a fingerprint key. */
export function fingerprintHash(key: string): string {
  return createHash("sha256").update(key).digest("hex").slice(0, 32);
}
