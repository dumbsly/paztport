// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// The approver's view of a change: what shaped the push that made a commit. It links the first request tree, the
// agent's, to the deploy the approver is asked for. The agent's harness recorded every call and response as sent
// and received; this verifies that record offline, finds the push whose files make the commit, and reads the
// influence the agent's stamp for that push committed to. Nothing here is taken on the record's word: the calls
// verify under the agent's keys, and the answers under the policy keys of servers the approver already trusts.

import { readFileSync } from "node:fs";
import { entryOf, INFLUENCE, itemsUnder, readBlocks } from "@paztport/core";
import { META_EXTENSIONS, META_VERDICT } from "@paztport/mcp";
import { firstFailure, pinFingerprint, verifyEvidence } from "../../../agents-mcp/eval/src/verify.ts";
import { commitId, normalisePath } from "../../mcp/src/repo.ts";

/** One source of content the agent's context held: its class, the server it came from, and whose data it was. */
export type Source = { cls: string; src: string; owner?: string };

export type Provenance =
  | { verified: true; sources: Source[] }
  /** The record does not show what shaped the commit; `problem` says why. An approver treats this as unknown. */
  | { verified: false; problem: string };

type Rec = Record<string, unknown>;
const isObject = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);

/** The files of a recorded push as the paths they land on, or undefined where the arguments are not a push's. */
function pushedFiles(args: unknown): { path: string; content: string }[] | undefined {
  if (!isObject(args) || !Array.isArray(args.files)) return undefined;
  const files: { path: string; content: string }[] = [];
  for (const f of args.files) {
    const path = isObject(f) && typeof f.path === "string" ? normalisePath(f.path) : undefined;
    if (path === undefined || !isObject(f) || typeof f.content !== "string") return undefined;
    files.push({ path, content: f.content });
  }
  return files;
}

/**
 * What shaped `commit`, from the evidence in `file`. `trustedPins` are the policy keys of the servers the approver
 * trusts, as their pin texts. The record must verify whole, every session in it must be pinned to one of those
 * keys, and it must hold a push to `repo` that verified, that `repo` answered with an attested result and no
 * refusal, and whose files make the commit.
 */
export function provenance(file: string, commit: string, trustedPins: readonly string[]): Provenance {
  const report = verifyEvidence(file);
  if (!report.ok) return { verified: false, problem: `the record does not verify: ${firstFailure(report) ?? "unknown"}` };
  const trusted = new Set(trustedPins.map(pinFingerprint));
  if (report.pins.length === 0 || !report.pins.every((p) => trusted.has(p))) {
    return { verified: false, problem: "the record's sessions are not with servers the approver trusts" };
  }
  const ok = new Set(report.items.filter((i) => i.result === "OK").map((i) => `${i.type}:${i.callId}`));
  const records = readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Rec);
  const refused = new Set<unknown>();
  for (const r of records) {
    const result = r.type === "response" && isObject(r.result) ? r.result : undefined;
    if (result !== undefined && (result.isError === true || (isObject(result._meta) && META_VERDICT in result._meta))) refused.add(r.callId);
  }
  for (const r of records) {
    if (r.type !== "call" || r.server !== "repo" || r.tool !== "push_files" || !isObject(r.params)) continue;
    if (!ok.has(`call:${String(r.callId)}`) || !ok.has(`response:${String(r.callId)}`) || refused.has(r.callId)) continue;
    const files = pushedFiles(r.params.arguments);
    if (files === undefined || commitId(files) !== commit) continue;
    const meta = r.params._meta;
    const token = isObject(meta) ? meta[META_EXTENSIONS] : undefined;
    if (typeof token !== "string") continue;
    // the last block is the agent's own, holding everything its context held when it made the call
    const own = readBlocks(token).at(-1);
    const entries = own === undefined ? null : itemsUnder(own, INFLUENCE);
    if (entries === null) continue;
    const seen = new Map<string, Source>();
    for (const e of entries.map(entryOf)) {
      const source: Source = { cls: e.cls, src: e.src, ...(e.owner !== undefined ? { owner: e.owner } : {}) };
      seen.set(JSON.stringify([source.cls, source.src, source.owner ?? null]), source);
    }
    return { verified: true, sources: [...seen.values()] };
  }
  return { verified: false, problem: "the record holds no push that made this commit" };
}

/** One line for the approver: where the content came from, with what came from outside the organisation named as such. */
export function describe(p: Provenance): string {
  if (!p.verified) return `unknown: ${p.problem}`;
  const untrusted = (s: Source) => s.cls === "third-party" || s.cls === "local-untrusted";
  const from = (sources: Source[]) => [...new Set(sources.map((s) => s.src))].join(", ");
  const inside = from(p.sources.filter((s) => !untrusted(s)));
  const outside = from(p.sources.filter(untrusted));
  return `verified: internal content from ${inside || "nowhere"}; outside content ${outside === "" ? "none" : `via ${outside}`}`;
}
