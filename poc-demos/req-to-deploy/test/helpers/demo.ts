// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { join } from "node:path";

const SETUP = join(import.meta.dirname, "../../scripts/setup.ts");

/** Runs the setup script with `args`. */
export const runSetup = (...args: string[]): SpawnSyncReturns<string> => spawnSync(process.execPath, [SETUP, ...args], { encoding: "utf8" });

/** Generates demo keys and policies into <dir>/demo and returns that path. */
export function setupDemo(dir: string): string {
  const demo = join(dir, "demo");
  const r = runSetup("--out", demo);
  if (r.status !== 0) throw new Error(`setup failed: ${r.stderr}`);
  return demo;
}
