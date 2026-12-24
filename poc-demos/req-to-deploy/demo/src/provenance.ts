// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// The approver's view of a change: what shaped the pushes behind a commit. It links the first request tree, the
// agent's, to the deploy the approver is asked for. The agent's harness recorded every call and response as sent
// and received; this verifies that record offline, finds the push whose files make the commit, and reads the
// influence the agent's stamps committed to for that push and every other push to its branch. The calls verify
// under the agent's keys, which each server accepted in a session it signed, and the answers under the policy
// keys of servers the approver already trusts. What the record cannot show is a call the harness did not record,
// or content it read and did not label.

import { readFileSync } from "node:fs";
import { entryOf, INFLUENCE, itemsUnder, readBlocks } from "@paztport/core";
import { META_EXTENSIONS, META_VERDICT } from "@paztport/mcp";
import { firstFailure, verifyEvidence } from "../../../agents-mcp/eval/src/verify.ts";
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

type Line = { n: number; rec: Rec };

/** The record's lines as objects, each with its line number as the verifier counts them, from 1. */
function linesOf(file: string): Line[] {
  const out: Line[] = [];
  for (const [i, text] of readFileSync(file, "utf8").split("\n").entries()) {
    if (text.trim() === "") continue;
    const rec: unknown = JSON.parse(text);
    if (isObject(rec)) out.push({ n: i + 1, rec });
  }
  return out;
}

/** One exchange of the record: which server, run and call a line belongs to. Call ids repeat across runs. */
const exchange = (r: Rec): string => JSON.stringify([r.server, r.rid, r.callId]);

/**
 * What shaped `commit`, from the evidence in `file`. `trusted` gives, for each server the approver trusts, its
 * policy key as its pin text. The record must verify whole; every session in it must be with a server of that
 * name pinned to that server's key; and it must hold exactly one push to `repo` whose files make the commit. A push
 * counts only where its call verified, the record holds one response to it, and that response verified and is
 * neither a refusal nor a tool error. The sources are those of every such push to the same branch, since a pull
 * request lands the whole branch.
 */
export function provenance(file: string, commit: string, trusted: Readonly<Record<string, string>>): Provenance {
  const report = verifyEvidence(file);
  if (!report.ok) return { verified: false, problem: `the record does not verify: ${firstFailure(report) ?? "unknown"}` };
  const lines = linesOf(file);
  const sessions = lines.filter((l) => l.rec.type === "session");
  const known = (l: Line) => typeof l.rec.server === "string" && Object.hasOwn(trusted, l.rec.server) && l.rec.pin === trusted[l.rec.server];
  if (!sessions.some((l) => l.rec.server === "repo") || !sessions.every(known)) {
    return { verified: false, problem: "the record's sessions are not with servers the approver trusts" };
  }
  const verified = new Set(report.items.filter((i) => i.result === "OK").map((i) => i.line));
  const responses = new Map<string, Line[]>();
  for (const l of lines) {
    if (l.rec.type !== "response") continue;
    responses.set(exchange(l.rec), [...(responses.get(exchange(l.rec)) ?? []), l]);
  }
  /** The files and branch of a push the server accepted, or undefined for any other line. */
  const accepted = (l: Line): { files: { path: string; content: string }[]; branch: string } | undefined => {
    const { rec } = l;
    if (rec.type !== "call" || rec.server !== "repo" || rec.tool !== "push_files" || !isObject(rec.params)) return undefined;
    // the tool the stamp is bound to is the one in the params, so the record's own label must agree with it
    if (rec.params.name !== "push_files" || !verified.has(l.n)) return undefined;
    const answers = responses.get(exchange(rec)) ?? [];
    const result = answers.length === 1 && verified.has(answers[0]!.n) ? answers[0]!.rec.result : undefined;
    if (!isObject(result) || result.isError === true || (isObject(result._meta) && META_VERDICT in result._meta)) return undefined;
    const args = rec.params.arguments;
    const files = pushedFiles(args);
    return files === undefined || !isObject(args) || typeof args.branch !== "string" ? undefined : { files, branch: args.branch };
  };
  const pushes = lines.flatMap((l) => {
    const push = accepted(l);
    return push === undefined ? [] : [{ ...push, line: l }];
  });
  const made = pushes.filter((p) => commitId(p.files) === commit);
  if (made.length === 0) return { verified: false, problem: "the record holds no push that made this commit" };
  if (made.length > 1) return { verified: false, problem: "the record holds more than one push that made this commit" };
  const seen = new Map<string, Source>();
  for (const push of pushes.filter((p) => p.branch === made[0]!.branch)) {
    const meta = (push.line.rec.params as Rec)._meta;
    const token = isObject(meta) ? meta[META_EXTENSIONS] : undefined;
    // the last block is the agent's own, holding everything its context held when it made the call
    const own = typeof token === "string" ? readBlocks(token).at(-1) : undefined;
    const entries = own === undefined ? null : itemsUnder(own, INFLUENCE);
    if (entries === null) return { verified: false, problem: "a push to the branch names no influence" };
    for (const e of entries.map(entryOf)) {
      const source: Source = { cls: e.cls, src: e.src, ...(e.owner !== undefined ? { owner: e.owner } : {}) };
      seen.set(JSON.stringify([source.cls, source.src, source.owner ?? null]), source);
    }
  }
  return { verified: true, sources: [...seen.values()] };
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
