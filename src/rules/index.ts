import type { Rule } from "./helpers.ts";
import { MCP001 } from "./supply-chain.ts";
import { MCP002, MCP006 } from "./shell.ts";
import { MCP003, MCP008, MCP010 } from "./transport.ts";
import { MCP004 } from "./secrets.ts";
import { MCP005 } from "./filesystem.ts";
import { MCP007, MCP009 } from "./cross-config.ts";

/** Every rule, ordered by id so output is deterministic. */
export const ALL_RULES: Rule[] = [
  MCP001,
  MCP002,
  MCP003,
  MCP004,
  MCP005,
  MCP006,
  MCP007,
  MCP008,
  MCP009,
  MCP010,
];

export type { Rule, RuleContext } from "./helpers.ts";
