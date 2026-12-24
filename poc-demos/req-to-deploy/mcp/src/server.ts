// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { extensionSettings, INFLUENCE, type InfluenceClass } from "@paztport/core";
import {
  handleToolCall,
  McpServerSession,
  SESSION_METHOD,
  type ServerPolicy,
  type SessionRules,
  type ToolCallMode,
  type ToolRun,
} from "@paztport/mcp";
import { createMcpHandler, type CallToolResult } from "../../../agents-mcp/mock-github-mcp/src/mcp.ts";

export type Args = Record<string, unknown>;

/**
 * What a tool returns: its text, the class of that text, and whose data it is when the server's own records say.
 * The response's label carries both.
 */
export type ToolResult = { text: string; cls: InfluenceClass; owner?: string; isError?: boolean };

/** What the server states about a call before it runs. Whether the call writes comes from the tool's kind. */
export type CallFacts = { publicDestination: boolean; trustedRecord: boolean };

/** A call that reaches no public destination and writes no trusted record: every read, and an ordinary write. */
export const ORDINARY: CallFacts = { publicDestination: false, trustedRecord: false };

/**
 * One reading of a call's arguments: the facts the decision needs, and the run that acts on that same reading. The
 * two cannot disagree about what the arguments mean, since the arguments are read once.
 */
export type Plan = { facts: CallFacts; run(): ToolResult };

export type Tool = {
  name: string;
  description: string;
  kind: "read" | "write";
  inputSchema: object;
  plan(args: Args): Plan;
};

/** Thrown by a tool for a call it cannot carry out as asked; the caller gets its message as a tool error. */
export class ToolError extends Error {}

/** The non-empty string argument `key`. */
export function requireText(args: Args, key: string): string {
  const v = args[key];
  if (typeof v !== "string" || v === "") throw new ToolError(`${key} must be a non-empty string`);
  return v;
}

/** The plan of a tool that only reads. */
export function reads(run: (args: Args) => ToolResult): (args: Args) => Plan {
  return (args) => ({ facts: ORDINARY, run: () => run(args) });
}

function isObject(v: unknown): v is Args {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** `fn`'s value, or a tool's refusal as `failed` makes of it. Any other error is a fault and is thrown on. */
function orFailed<T>(fn: () => T, failed: (result: ToolResult) => T): T {
  try {
    return fn();
  } catch (e) {
    if (!(e instanceof ToolError)) throw e;
    // The message is this server's own words about an internal system.
    return failed({ text: e.message, cls: "private", isError: true });
  }
}

export type ServerOptions = {
  id: string;
  tools: Tool[];
  paztport: ServerPolicy;
  mode: ToolCallMode;
  /** Defaults to disabling every write tool in an unsafe session. */
  rules?: SessionRules;
  now?: () => number;
};

/** An attested MCP server over a tool table. It acts on `influence`: every result is labelled, every write decided. */
export function createServer(opts: ServerOptions): { handle(message: unknown): Promise<object | undefined> } {
  const rules = opts.rules ?? { disabledWhenUnsafe: opts.tools.filter((t) => t.kind === "write").map((t) => t.name) };
  const session = new McpServerSession(opts.paztport, rules, extensionSettings([INFLUENCE]), opts.now ?? Date.now);
  const tools = new Map(opts.tools.map((t) => [t.name, t]));

  async function callTool(name: string, params: Args): Promise<CallToolResult> {
    const tool = tools.get(name)!;
    const args = isObject(params.arguments) ? params.arguments : {};
    // A call the tool cannot plan writes nothing, so it is decided as an ordinary call and answered with the error.
    const plan = orFailed<Plan>(() => tool.plan(args), (failed) => ({ facts: ORDINARY, run: () => failed }));
    const facts = { isWrite: tool.kind === "write", ...plan.facts };
    const run = (): ToolRun<CallToolResult> => {
      const r = orFailed(plan.run, (failed) => failed);
      const result = { content: [{ type: "text" as const, text: r.text }], isError: r.isError ?? false };
      return { result, cls: r.cls, ...(r.owner !== undefined ? { owner: r.owner } : {}) };
    };
    return (await handleToolCall(session, rules, params, facts, opts.mode, run)).result;
  }

  return createMcpHandler({
    serverInfo: { name: `mock-${opts.id}-mcp`, version: "0.1.0" },
    tools: opts.tools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
      annotations: { readOnlyHint: t.kind === "read" },
    })),
    callTool,
    methods: { [SESSION_METHOD]: async (params) => session.openSession(params) },
  });
}
