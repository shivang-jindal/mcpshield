/**
 * ESM loader hook that lets Node run TypeScript source from inside
 * `node_modules`.
 *
 * Node's built-in type stripping deliberately skips `node_modules`, so the
 * published package registers this hook to strip types itself. Only `.ts`
 * files are touched; everything else falls through to the default loader.
 *
 * The source uses erasable syntax only (no enums, no namespaces, no
 * constructor parameter properties) and imports types with `import type`, so a
 * plain strip is sufficient. `tsconfig.json` enforces both.
 */

import { stripTypeScriptTypes } from "node:module";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

// This hook runs on its own thread with its own `process`, so the experimental
// warning has to be filtered here too.
const emitWarning = process.emitWarning.bind(process);
process.emitWarning = (warning, ...rest) => {
  const type = typeof rest[0] === "string" ? rest[0] : rest[0]?.type;
  const name = typeof rest[1] === "string" ? rest[1] : rest[1]?.name;
  const text = typeof warning === "string" ? warning : String(warning?.message ?? warning);
  if (type === "ExperimentalWarning" || name === "ExperimentalWarning") {
    if (text.includes("stripTypeScriptTypes")) return;
  }
  return emitWarning(warning, ...rest);
};

export async function load(url, context, nextLoad) {
  if (url.startsWith("file:") && url.endsWith(".ts")) {
    const source = await readFile(fileURLToPath(url), "utf8");
    return {
      format: "module",
      source: stripTypeScriptTypes(source, { mode: "strip" }),
      shortCircuit: true,
    };
  }
  return nextLoad(url, context);
}
