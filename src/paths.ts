import { isAbsolute, relative, sep } from "node:path";

/**
 * Shorten an absolute path for humans: relative to the working directory when
 * it lives below it, otherwise the original path. Always uses forward slashes
 * so reports look the same on Windows and Unix.
 */
export function displayPath(cwd: string, file: string): string {
  const rel = relative(cwd, file);
  if (rel && !rel.startsWith("..") && !isAbsolute(rel)) {
    return rel.split(sep).join("/");
  }
  return file.split(sep).join("/");
}

/**
 * Always-relative path for stable storage (baselines): forward slashes, `..`
 * when the file is above `fromDir`, and the absolute path only when the two
 * live on different Windows drives.
 */
export function relativePath(fromDir: string, file: string): string {
  const rel = relative(fromDir, file);
  if (!rel || isAbsolute(rel)) return file.split(sep).join("/");
  return rel.split(sep).join("/");
}
