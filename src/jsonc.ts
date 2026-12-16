/**
 * Minimal, dependency-free JSONC support.
 *
 * MCP configs are frequently JSONC: VS Code, Cursor and opencode all allow
 * comments, and hand-edited configs often carry trailing commas. This module
 * removes both without touching string contents, so a URL like
 * `"https://example.com"` survives intact.
 */

/** Remove a UTF-8 BOM if present. */
export function stripBom(text: string): string {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** Strip `//` and block comments, preserving strings and line count. */
export function stripJsonComments(text: string): string {
  let out = "";
  let i = 0;
  let inString = false;

  while (i < text.length) {
    const ch = text[i]!;

    if (inString) {
      out += ch;
      if (ch === "\\") {
        // Keep escaped characters (including escaped quotes) verbatim.
        const next = text[i + 1];
        if (next !== undefined) {
          out += next;
          i += 2;
          continue;
        }
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
      continue;
    }

    if (ch === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        // Keep newlines so JSON error positions still point at the right line.
        if (text[i] === "\n") out += "\n";
        i += 1;
      }
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/** Remove commas that directly precede a closing brace or bracket. */
export function stripTrailingCommas(text: string): string {
  let out = "";
  let i = 0;
  let inString = false;

  while (i < text.length) {
    const ch = text[i]!;

    if (inString) {
      out += ch;
      if (ch === "\\") {
        const next = text[i + 1];
        if (next !== undefined) {
          out += next;
          i += 2;
          continue;
        }
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j]!)) j += 1;
      if (text[j] === "}" || text[j] === "]") {
        i += 1; // drop the comma
        continue;
      }
    }

    out += ch;
    i += 1;
  }

  return out;
}

/** Normalize JSONC into JSON text. */
export function toJsonText(text: string): string {
  return stripTrailingCommas(stripJsonComments(stripBom(text)));
}

/** Parse JSON or JSONC, throwing a plain Error on malformed input. */
export function parseJsonc<T = unknown>(text: string): T {
  const json = toJsonText(text);
  try {
    return JSON.parse(json) as T;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`invalid JSON: ${message}`);
  }
}
