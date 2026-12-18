import test from "node:test";
import assert from "node:assert/strict";
import {
  parseJsonc,
  stripJsonComments,
  stripTrailingCommas,
} from "../src/jsonc.ts";

test("stripJsonComments removes line and block comments", () => {
  const input = `{
    // a line comment
    "a": 1, /* a block comment */
    "b": 2
  }`;
  const out = stripJsonComments(input);
  assert.ok(!out.includes("a line comment"));
  assert.ok(!out.includes("a block comment"));
  assert.deepEqual(JSON.parse(out), { a: 1, b: 2 });
});

test("stripJsonComments keeps // inside strings", () => {
  const input = `{ "url": "https://example.com/a//b" }`;
  assert.equal(stripJsonComments(input), input);
});

test("stripJsonComments keeps escaped quotes and backslashes", () => {
  const input = String.raw`{ "a": "say \"hi\" // not a comment", "b": "C:\\path" }`;
  assert.equal(stripJsonComments(input), input);
});

test("stripJsonComments keeps newlines from block comments", () => {
  const out = stripJsonComments("{\n/* one\ntwo */\n}");
  assert.equal(out.split("\n").length, 4);
});

test("stripTrailingCommas drops commas before } and ]", () => {
  const input = `{ "a": [1, 2,], "b": { "c": 3, }, }`;
  assert.deepEqual(JSON.parse(stripTrailingCommas(input)), { a: [1, 2], b: { c: 3 } });
});

test("stripTrailingCommas keeps commas inside strings", () => {
  const input = `{ "a": "x,]", "b": "y,}" }`;
  assert.equal(stripTrailingCommas(input), input);
});

test("parseJsonc handles BOM, comments and trailing commas together", () => {
  const input = "\uFEFF{\n  // hi\n  \"a\": [1, 2,],\n}\n";
  assert.deepEqual(parseJsonc(input), { a: [1, 2] });
});

test("parseJsonc preserves URLs and comment-like strings", () => {
  const parsed = parseJsonc<{ url: string; note: string }>(
    `{ "url": "http://localhost:3000", "note": "not // a comment" }`,
  );
  assert.equal(parsed.url, "http://localhost:3000");
  assert.equal(parsed.note, "not // a comment");
});

test("parseJsonc throws on malformed JSON", () => {
  assert.throws(() => parseJsonc("{ nope"), /invalid JSON/);
});

test("parseJsonc handles CRLF and comments around trailing commas", () => {
  const input = '{\r\n  "a": [1, 2, /* two */],\r\n  // done\r\n}\r\n';
  assert.deepEqual(parseJsonc(input), { a: [1, 2] });
});

test("stripJsonComments handles a comment at end of file", () => {
  assert.equal(stripJsonComments('{"a":1} // done'), '{"a":1} ');
});

test("parseJsonc throws on a comment-only document", () => {
  assert.throws(() => parseJsonc("// nothing here\n"), /invalid JSON/);
});
