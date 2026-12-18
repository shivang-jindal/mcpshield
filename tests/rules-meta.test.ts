import test from "node:test";
import assert from "node:assert/strict";
import { ALL_RULES } from "../src/rules/index.ts";

test("rule ids are unique and sequential", () => {
  const ids = ALL_RULES.map((rule) => rule.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.deepEqual(ids, [...ids].sort());
});

test("every rule documents itself", () => {
  for (const rule of ALL_RULES) {
    assert.match(rule.id, /^MCP\d{3}$/, rule.id);
    assert.ok(rule.title.length > 3, rule.id);
    assert.ok(rule.description.length > 20, rule.id);
    assert.ok(rule.remediation.length > 20, rule.id);
  }
});
