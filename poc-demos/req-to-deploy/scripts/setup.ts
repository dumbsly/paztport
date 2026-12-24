// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Generates demo keys and signed policies: <out>/client (session, pi) with the agent's routes, and one folder for
// each MCP server, <out>/jira, <out>/confluence and <out>/repo (mcp-entry and the server's tools service), each with
// a reply certificate for mcp-entry's key. Every keyring, root and certificate lasts 30 days. Each server pins the
// client policy public key (<out>/<server>/client-policy.pub), and the client pins each server's
// (<out>/client/<server>-policy.pub). No policy private key is kept: each is deleted once it has signed its side.
// Refuses an existing <out> unless --force (which regenerates the keys in place).
// Prints only paths, never key material.

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { readKeyringFile } from "@paztport/core";
import { SERVER_IDS, toolsService } from "../mcp/src/config.ts";

const DEMO = join(import.meta.dirname, "..");
const KEYGEN = join(DEMO, "node_modules/@paztport/policy-tool/src/keygen.ts");
const POLICY = join(DEMO, "node_modules/@paztport/policy-tool/src/policy.ts");
const ENTRY = "mcp-entry";
const DAYS = "30";

function run(script: string, args: string[]): void {
  const r = spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
  if (r.status !== 0) {
    console.error(r.stderr || r.stdout);
    process.exit(r.status ?? 1);
  }
}

/**
 * Keys, keyring, root and proofs into `dir` for the routes in policies/agent/<paths>, then the policy private key is
 * deleted. Returns the policy public key; `extra` is passed to the policy tool.
 */
function setup(dir: string, services: string[], paths: string, extra: string[] = []): string {
  run(KEYGEN, ["--out", dir, "--services", services.join(","), "--policy-days", DAYS]);
  const key = join(dir, "policy.key");
  run(POLICY, [
    "--paths", join(DEMO, "policies/agent", paths),
    "--policy-key", key,
    "--keyring", join(dir, "keyring.json"),
    "--out", dir,
    "--policy-days", DAYS,
    ...extra,
  ]);
  rmSync(key);
  console.log(dir);
  return readKeyringFile(readFileSync(join(dir, "keyring.json"))).policy;
}

function pin(path: string, policyPublicKey: string): void {
  writeFileSync(path, policyPublicKey + "\n");
  console.log(path);
}

const USAGE = "Usage: node setup.ts [--out poc-demos/req-to-deploy/.demo] [--force]";

let out: string;
let force: boolean;
try {
  const { values } = parseArgs({ options: { out: { type: "string" }, force: { type: "boolean" } }, strict: true });
  out = resolve(values.out ?? join(DEMO, ".demo"));
  force = values.force ?? false;
} catch (e) {
  console.error((e as Error).message);
  console.error(USAGE);
  process.exit(2);
}
if (existsSync(out) && !force) {
  console.error(`${out} already exists; pass --force to regenerate its keys`);
  console.error(USAGE);
  process.exit(2);
}
const client = setup(join(out, "client"), ["session", "pi"], "client.paths.yaml");
for (const id of SERVER_IDS) {
  // a server's session replies are signed by mcp-entry's key under this certificate
  const server = setup(join(out, id), [ENTRY, toolsService(id)], `${id}.paths.yaml`, [
    "--reply-cert-svc", ENTRY,
    "--reply-cert-days", DAYS,
  ]);
  // a server opens attested sessions only for the client policy key it pins, and the client trusts only the pinned server
  pin(join(out, id, "client-policy.pub"), client);
  pin(join(out, "client", `${id}-policy.pub`), server);
}
