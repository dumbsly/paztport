// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { join } from "node:path";
import { parseArgs } from "node:util";
import type { ServerPolicy } from "@paztport/mcp";
import { serveStdio } from "../../../agents-mcp/mock-github-mcp/src/stdio.ts";
import { loadConfig, SERVER_IDS, type ServerId } from "./config.ts";
import { confluenceTools } from "./confluence.ts";
import { jiraTools } from "./jira.ts";
import { Repo, repoTools } from "./repo.ts";
import { createServer, type Tool } from "./server.ts";

const DEMO = join(import.meta.dirname, "../..");
const USAGE =
  `Usage: node main.ts --server <${SERVER_IDS.join("|")}> [--mode <enforce|audit>] [--config <dir>]\n` +
  "  --config defaults to poc-demos/req-to-deploy/.demo/<server> (run `npm run setup-demo` in poc-demos/req-to-deploy/ to create it)";

const TOOLS: Record<ServerId, () => Tool[]> = {
  jira: () => jiraTools(),
  confluence: () => confluenceTools(),
  repo: () => repoTools(new Repo()),
};

function usage(message: string): never {
  console.error(message);
  console.error(USAGE);
  process.exit(2);
}

function main(): void {
  let values: { server?: string; mode?: string; config?: string };
  try {
    values = parseArgs({
      options: { server: { type: "string" }, mode: { type: "string" }, config: { type: "string" } },
      strict: true,
    }).values;
  } catch (e) {
    return usage((e as Error).message);
  }
  const id = SERVER_IDS.find((s) => s === values.server);
  if (id === undefined) return usage(`--server must be one of ${SERVER_IDS.join(", ")}`);
  const mode = values.mode ?? "enforce";
  if (mode !== "enforce" && mode !== "audit") return usage(`invalid --mode: ${mode}`);
  const dir = values.config ?? join(DEMO, ".demo", id);
  let paztport: ServerPolicy;
  try {
    paztport = loadConfig(id, dir);
  } catch (e) {
    return usage(`cannot load Paztport config from ${dir}: ${(e as Error).message}`);
  }
  const server = createServer({ id, tools: TOOLS[id](), paztport, mode });
  console.error(`mock-${id}-mcp: mode=${mode} serving stdio`);
  void serveStdio(server, process.stdin, process.stdout);
}

main();
