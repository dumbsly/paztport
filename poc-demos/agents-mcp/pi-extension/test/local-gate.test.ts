// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createBashToolDefinition,
  createEditToolDefinition,
  createFindToolDefinition,
  createGrepToolDefinition,
  createLsToolDefinition,
  createReadToolDefinition,
  createWriteToolDefinition,
  type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import {
  bindLocalTool,
  bindResult,
  CALL_MAX_AGE_MS,
  commitBlock,
  decode,
  earliestNotAfter,
  extensionSettings,
  influenceBlock,
  JSON_LIMITS,
  NonceCache,
  NONCE_TTL_MS,
  commitProof,
  encodeProof,
  parseLocalRules,
  prevOf,
  readBlocks,
  readProof,
  rulesHash,
  RUN_MAX_AGE_MS,
  stampLocalStep,
  verifyChain,
  verifyRecordedLocalStep,
  writeToken,
  type Block,
  type InfluenceEntry,
  type JsonValue,
  type Stamp,
} from "@paztport/core";
import type { ExtensionMode } from "../src/config.ts";
import { EventLog } from "../src/events.ts";
import { EvidenceLog, EVIDENCE_VERSION } from "../src/evidence.ts";
import { InfluenceStore } from "../src/influence.ts";
import { loadClientMaterial, PI_SVC, type ClientMaterial } from "../src/keys.ts";
import { BUILTIN_LOCAL_TOOLS, LocalGate } from "../src/local/gate.ts";
import { EXPIRED_TEXT, isRefusalText, localRefusalText, POLICY_EXPIRED_TEXT, refusalText, SCOPE_TEXT, UNCHECKABLE_TEXT } from "../src/refusals.ts";
import { ORIGIN_BLOCK, RunState } from "../src/runs.ts";
import { readLocalRecord, setupDemo, UNSAFE_TEXT } from "./helpers/demo.ts";

let tmp: string;
let material: ClientMaterial;
let ws: string;
let secret: string;
beforeAll(() => {
  tmp = realpathSync.native(mkdtempSync(join(tmpdir(), "paztport-gate-")));
  const demo = setupDemo(tmp);
  material = loadClientMaterial(join(demo, "client"), join(demo, "client/local-tools"));
  ws = join(tmp, "ws");
  for (const d of ["website", "notes", "secret", "priv"]) mkdirSync(join(ws, d), { recursive: true });
  writeFileSync(join(ws, "website", "README.md"), "# Acme\n");
  writeFileSync(join(ws, "priv", "x"), "SECRET\n");
  writeFileSync(join(ws, "notes", "a.md"), "note\n");
  secret = join(ws, "secret");
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

let n = 0;
type Rig = { gate: LocalGate; influence: InfluenceStore; runs: RunState; eventsPath: string; evidencePath: string };

function rig(mode: ExtensionMode, opts: { material?: ClientMaterial; run?: boolean; events?: EventLog; refused?: string[]; home?: string; workspace?: string; now?: number } = {}): Rig {
  const eventsPath = join(tmp, `events-${n}.jsonl`);
  const evidencePath = join(tmp, `evidence-${n++}.jsonl`);
  const influence = new InfluenceStore();
  const runs = new RunState();
  if (opts.run !== false) runs.start("Fix the README typo.", 1_000);
  const gate = new LocalGate({
    mode,
    material: opts.material ?? material,
    influence,
    runs,
    events: opts.events ?? new EventLog(eventsPath),
    evidence: new EvidenceLog(evidencePath),
    now: () => opts.now ?? 2_000,
    workspace: opts.workspace ?? ws,
    refused: opts.refused ?? [secret],
    ...(opts.home !== undefined ? { home: opts.home } : {}),
  });
  return { gate, influence, runs, eventsPath, evidencePath };
}

const lines = (path: string): Record<string, any>[] =>
  readFileSync(path, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
/** The local records in an evidence file, their tokens read. */
const locals = (path: string): Record<string, any>[] => lines(path).map(readLocalRecord);

/** The demo material with one extra route listed; the proof is a copy, enough for the gate's presence check. */
function withRoute(tool: string): ClientMaterial {
  return { ...material, proofs: { ...material.proofs, [`session/pi/local:${tool}`]: material.proofs["session/pi/local:read"]! } };
}

const taint = (influence: InfluenceStore) => influence.recordClasses("server:github", ["third-party", "private"], "h1");

describe("refusal texts", () => {
  it("localTextsAreExact", () => {
    expect(SCOPE_TEXT).toBe("Paztport refused this action: it is outside what this session is allowed to do, so it was not carried out.");
    expect(UNCHECKABLE_TEXT).toBe("Paztport couldn't check this command, so it wasn't run. Use simple commands with plain paths.");
    expect(localRefusalText("INFLUENCE_DENIED")).toBe(UNSAFE_TEXT);
    expect(localRefusalText("SCOPE_DENIED")).toBe(SCOPE_TEXT);
    expect(localRefusalText("PATH_NOT_ALLOWED")).toBe(SCOPE_TEXT);
    expect(localRefusalText("UNCHECKABLE")).toBe(UNCHECKABLE_TEXT);
  });

  it("mcpTextUnchanged", () => {
    expect(refusalText("INFLUENCE_DENIED")).toBe(UNSAFE_TEXT);
    expect(refusalText("UNSAFE_SESSION")).toBe(UNSAFE_TEXT);
    expect(refusalText("REPLAY")).toBe("Paztport refused this call: REPLAY");
    // a proof that is not the one the call's stamp commits to is a technical refusal: the plain message with the code,
    // not the unsafe text, which is for a decision about what the session has read
    expect(refusalText("PROOF_MISMATCH")).toBe("Paztport refused this call: PROOF_MISMATCH");
    expect(refusalText("CLIENT_PATH_NOT_ALLOWED")).toBe("Paztport refused this call: CLIENT_PATH_NOT_ALLOWED");
  });

  it("policyExpiredHasItsOwnText", () => {
    // not the unsafe text: an expired policy is no sign of an injection, but nothing will work until it is renewed
    expect(POLICY_EXPIRED_TEXT).toBe(
      "Paztport refused this action: the signed policy it is checked against has expired, so it was not carried out. " +
        "Retrying will not work until the user renews the policy. End your turn now and tell the user that the " +
        "Paztport policy has expired and must be renewed.",
    );
    expect(refusalText("POLICY_EXPIRED")).toBe(POLICY_EXPIRED_TEXT);
    // a blocked call holding it is a refusal on restore, as the other local texts are
    expect(isRefusalText([{ type: "text", text: POLICY_EXPIRED_TEXT }])).toBe(true);
  });

  it("expiredHasItsOwnText", () => {
    expect(EXPIRED_TEXT).toBe(
      "Paztport refused this action: the run it belongs to is outside the allowed age, so it was not carried out. " +
        "Retrying will not work in this run. End your turn now and tell the user that the run has expired " +
        "and that a new prompt starts a new run.",
    );
    expect(isRefusalText([{ type: "text", text: EXPIRED_TEXT }])).toBe(true);
  });

  it("builtinList", () => {
    expect([...BUILTIN_LOCAL_TOOLS]).toEqual(["read", "write", "edit", "bash", "grep", "find", "ls", "powershell"]);
  });
});

describe("LocalGate verdicts", () => {
  it("allowsAReadInScope", () => {
    const { gate, eventsPath } = rig("enforce");
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: false });
    expect(lines(eventsPath)).toMatchObject([{ type: "local", tool: "read", callId: "c1", verdict: "OK" }]);
  });

  it("unknownRouteIsScopeText", () => {
    const { gate, eventsPath } = rig("enforce");
    expect(gate.check("other_tool", { x: 1 }, "c1")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(gate.check("powershell", { command: "dir" }, "c2")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["PATH_NOT_ALLOWED", "PATH_NOT_ALLOWED"]);
  });

  it("uncheckableBash", () => {
    const { gate, eventsPath } = rig("enforce");
    expect(gate.check("bash", { command: "cat $HOME/x" }, "c1")).toEqual({ block: true, reason: UNCHECKABLE_TEXT });
    expect(gate.check("bash", { command: 42 }, "c2")).toEqual({ block: true, reason: UNCHECKABLE_TEXT });
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["UNCHECKABLE", "UNCHECKABLE"]);
  });

  it("powershellIsAlwaysUncheckableWhenListed", () => {
    const { gate } = rig("enforce", { material: withRoute("powershell") });
    expect(gate.check("powershell", { command: "Get-ChildItem" }, "c1")).toEqual({ block: true, reason: UNCHECKABLE_TEXT });
  });

  it("scopeDenied", () => {
    const { gate, eventsPath } = rig("enforce");
    // the root folder is read-only, the refused folder is never reachable, outside is outside
    expect(gate.check("write", { path: "top.md", content: "x" }, "c1")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(gate.check("read", { path: "secret/k" }, "c2")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(gate.check("read", { path: "/etc/hosts" }, "c3")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(gate.check("bash", { command: "curl x" }, "c4")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(gate.check("ls", {}, "c5")).toEqual({ block: true, reason: SCOPE_TEXT }); // walks into secret/
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(Array(5).fill("SCOPE_DENIED"));
  });

  it("influenceDenied", () => {
    const { gate, influence, eventsPath } = rig("enforce");
    expect(gate.check("write", { path: "website/README.md", content: "x" }, "c1")).toEqual({ block: false });
    taint(influence);
    expect(gate.check("write", { path: "website/README.md", content: "x" }, "c2")).toEqual({ block: true, reason: UNSAFE_TEXT });
    expect(gate.check("edit", { path: "website/README.md", edits: [] }, "c3")).toEqual({ block: true, reason: UNSAFE_TEXT });
    // a private destination and reads stay open
    expect(gate.check("write", { path: "notes/x.md", content: "x" }, "c4")).toEqual({ block: false });
    expect(gate.check("bash", { command: "cat website/README.md" }, "c5")).toEqual({ block: false });
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["OK", "INFLUENCE_DENIED", "INFLUENCE_DENIED", "OK", "OK"]);
  });

  it("aSingleCallCopyingPrivateToPublicCountsItsOwnPrivateReads", () => {
    // one bash call that reads a private folder and writes a public one
    const rules = parseLocalRules({
      v: 1,
      folders: [
        { path: ".", access: ["read"] },
        { path: "priv", access: ["read"], label: "private" },
        { path: "website", access: ["read", "write"], label: "public", destination: "public" },
      ],
      programs: ["cat", "cp", "grep"],
    });
    const commands = ["cat priv/x > website/leak.md", "grep SECRET priv/x > website/l3.md"];
    // grep reads below the working folder, so here no folder is refused (secret/ would refuse it as out of scope)
    const priv = () => rig("enforce", { material: { ...material, rules }, refused: [] });
    const tainted = priv();
    tainted.influence.recordClasses("server:github", ["third-party"], "h1");
    for (const [i, command] of commands.entries()) {
      expect(tainted.gate.check("bash", { command }, `c${i}`), command).toEqual({ block: true, reason: UNSAFE_TEXT });
    }
    expect(lines(tainted.eventsPath).map((e) => e.verdict)).toEqual(["INFLUENCE_DENIED", "INFLUENCE_DENIED"]);
    // with an empty session the same copy is allowed, as a private read and then a public write are on the server;
    // the unlabelled root bash reads adds nothing
    const clean = priv();
    for (const [i, command] of commands.entries()) {
      expect(clean.gate.check("bash", { command }, `c${i}`), command).toEqual({ block: false });
    }
  });

  it("aCallsOwnUnlabelledReadsAddNothing", () => {
    // notes/ has no label: the call reads data the model never saw, so it can't have steered the call
    const { gate, influence } = rig("enforce");
    influence.recordClasses("server:github", ["private"], "h1");
    expect(gate.check("bash", { command: "cat notes/a.md > website/x.md" }, "c1")).toEqual({ block: false });
  });

  it("listedOtherToolHasOnlyItsRoute", () => {
    const { gate, influence } = rig("enforce", { material: withRoute("other_tool") });
    taint(influence);
    expect(gate.check("other_tool", { path: "/etc/hosts" }, "c1")).toEqual({ block: false });
    expect(gate.labelsFor("c1")).toEqual(["local-untrusted"]);
  });
});

describe("LocalGate modes", () => {
  it("offNeverBlocksAndWritesNothing", () => {
    const { gate, influence, eventsPath, evidencePath } = rig("off");
    taint(influence);
    for (const [tool, input] of [
      ["write", { path: "website/README.md", content: "x" }],
      ["bash", { command: "curl x" }],
      ["other_tool", {}],
      ["powershell", { command: "dir" }],
    ] as const) {
      expect(gate.check(tool, input, `c-${tool}`)).toEqual({ block: false });
      expect(gate.labelsFor(`c-${tool}`)).toBeUndefined();
    }
    expect(readFileSync(eventsPath, "utf8")).toBe("");
    expect(readFileSync(evidencePath, "utf8")).toBe("");
  });

  it("aSessionWhoseInfluenceNoLongerFitsRefusesEveryLocalCall", () => {
    // the step's block holds every entry of the session, held to the wire limit: past it nothing can be signed, so
    // every call is refused, and no entry is dropped to make room
    const { gate, influence, eventsPath, evidencePath } = rig("enforce");
    const entry: InfluenceEntry = { cls: "local-untrusted", src: "server:github", h: bindResult({ content: [] }) };
    // more entries than the limit has bytes for, counting only each entry's own JSON
    const count = Math.ceil(JSON_LIMITS.wireBytes / Buffer.byteLength(JSON.stringify(entry))) + 1;
    influence.add(Array(count).fill(entry));
    for (const [tool, input] of [["read", { path: "website/README.md" }], ["write", { path: "notes/n.md", content: "x" }]] as const) {
      expect(gate.check(tool, input, `c-${tool}`), tool).toEqual({ block: true, reason: UNCHECKABLE_TEXT });
      expect(gate.labelsFor(`c-${tool}`), tool).toBeUndefined();
    }
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["UNCHECKABLE", "UNCHECKABLE"]);
    expect(readFileSync(evidencePath, "utf8")).toBe("");
    expect(influence.entries()).toHaveLength(count);
  });

  it("noRootRefusesEverything", () => {
    const { gate, eventsPath, evidencePath } = rig("no-root");
    for (const tool of ["read", "ls", "write", "bash", "other_tool"]) {
      expect(gate.check(tool, { path: "website/README.md", command: "ls" }, `c-${tool}`)).toEqual({ block: true, reason: SCOPE_TEXT });
      expect(gate.labelsFor(`c-${tool}`)).toBeUndefined();
    }
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(Array(5).fill("SCOPE_DENIED"));
    expect(readFileSync(evidencePath, "utf8")).toBe("");
  });

  it("enforceWithoutRulesRefusesEverything", () => {
    const { rules: _rules, ...bare } = material;
    const { gate, eventsPath, evidencePath } = rig("enforce", { material: bare });
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["SCOPE_DENIED"]);
    const [rec] = locals(evidencePath);
    expect(rec).toMatchObject({ type: "local", tool: "read", callId: "c1", verdict: "SCOPE_DENIED", routeAllowed: true, rulesHash: null });
    // with no rules nothing is resolved, and the stamp binds that and the verdict
    expect(rec!.resolved).toEqual({ paths: [], programs: [], parse: "ok", readOnly: false });
    expect(rec!.chain[1].bind).toBe(bindLocalTool("read", rec!.input, { callId: "c1", resolved: rec!.resolved, verdict: "SCOPE_DENIED", routeAllowed: true, rulesHash: null }));
  });

  it("gateRefusesWhenLocalRootExpired", () => {
    // the gate reads the windows startup verified: at notAfter the rules still apply, one ms after none do
    const at = (rootNotAfter: number, keyringNotAfter: number): ClientMaterial => ({
      ...material,
      signedRoot: { ...material.signedRoot, notAfter: rootNotAfter },
      keyringNotAfter,
    });
    const write = { path: "website/README.md", content: "x" };
    const onTime = rig("enforce", { material: at(2_000, 9_000), now: 2_000 });
    expect(onTime.gate.check("write", write, "c1")).toEqual({ block: false });
    expect(locals(onTime.evidencePath).map((r) => r.verdict)).toEqual(["OK"]);
    for (const [what, m] of [
      ["root", at(1_999, 9_000)],
      ["keyring", at(9_000, 1_999)],
    ] as const) {
      const { gate, eventsPath, evidencePath } = rig("enforce", { material: m, now: 2_000 });
      // fail closed: rules no current root covers are not applied, so reads are refused too
      for (const [tool, input] of [["write", write], ["read", { path: "website/README.md" }], ["bash", { command: "ls" }]] as const) {
        expect(gate.check(tool, { ...input }, `c-${tool}`), what).toEqual({ block: true, reason: POLICY_EXPIRED_TEXT });
        expect(gate.labelsFor(`c-${tool}`)).toBeUndefined();
      }
      // an event for each, and nothing signed with material past its window
      expect(lines(eventsPath).map((e) => [e.tool, e.verdict]), what).toEqual([["write", "POLICY_EXPIRED"], ["read", "POLICY_EXPIRED"], ["bash", "POLICY_EXPIRED"]]);
      expect(readFileSync(evidencePath, "utf8"), what).toBe("");
    }
    // modes with no rules to apply keep their own refusal
    const noRoot = rig("no-root", { material: at(1_999, 9_000), now: 2_000 });
    expect(noRoot.gate.check("write", write, "c1")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(rig("off", { material: at(1_999, 9_000), now: 2_000 }).gate.check("write", write, "c1")).toEqual({ block: false });
  });

  it("gateRefusesAStepOnARunOutsideTheAgeLimits", () => {
    // the run starts at 1_000 (rig); the offline verifier's default limits are the live ones,
    // so the gate refuses what it would
    const write = { path: "website/README.md", content: "x" };
    const atLimit = rig("enforce", { now: 1_000 + RUN_MAX_AGE_MS });
    expect(atLimit.gate.check("write", { ...write }, "c1")).toEqual({ block: false });
    expect(locals(atLimit.evidencePath).map((r) => r.verdict)).toEqual(["OK"]);
    // a run started CALL_MAX_AGE_MS after the step's time is still within
    // the limit (a later start keeps the clock positive)
    const early = rig("enforce", { now: 10_000 - CALL_MAX_AGE_MS });
    early.runs.start("Fix the README typo.", 10_000);
    expect(early.gate.check("write", { ...write }, "c1")).toEqual({ block: false });

    for (const [what, now] of [["too old", 1_000 + RUN_MAX_AGE_MS + 1], ["too far ahead", 1_000 - CALL_MAX_AGE_MS - 1]] as const) {
      const { gate, eventsPath, evidencePath } = rig("enforce", { now });
      for (const [tool, input] of [["write", write], ["read", { path: "website/README.md" }]] as const) {
        expect(gate.check(tool, { ...input }, `c-${tool}`), what).toEqual({ block: true, reason: EXPIRED_TEXT });
        expect(gate.labelsFor(`c-${tool}`)).toBeUndefined();
      }
      expect(lines(eventsPath).map((e) => [e.tool, e.verdict]), what).toEqual([["write", "EXPIRED"], ["read", "EXPIRED"]]);
      expect(readFileSync(evidencePath, "utf8"), what).toBe("");
    }
  });

  it("theAgeCheckRunsBeforeAnythingIsResolved", () => {
    // the input counts the reads of its path, which resolving the call makes: a step inside the limits reads it
    let reads = 0;
    const counted = (): Record<string, unknown> => ({ get path(): string { reads++; return "website/README.md"; } });
    expect(rig("enforce", { now: 1_000 }).gate.check("read", counted(), "c0")).toEqual({ block: false });
    expect(reads).toBeGreaterThan(0);
    // one outside them is refused before anything reads it
    reads = 0;
    const { gate, eventsPath } = rig("enforce", { now: 1_000 + RUN_MAX_AGE_MS + 1 });
    expect(gate.check("read", counted(), "c1")).toEqual({ block: true, reason: EXPIRED_TEXT });
    expect(reads).toBe(0);
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["EXPIRED"]);
  });

  it("expiredMaterialIsJudgedBeforeTheRunsAge", () => {
    // check 0 of the offline verifier (the material's window) comes before
    // check 7 (the age): a run past both sees POLICY_EXPIRED
    const m = { ...material, keyringNotAfter: 1_999 };
    const { gate, eventsPath } = rig("enforce", { material: m, now: 1_000 + RUN_MAX_AGE_MS + 1 });
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: true, reason: POLICY_EXPIRED_TEXT });
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["POLICY_EXPIRED"]);
  });

  it("gateAndOfflineVerifierAgreeAtTheRunWindow", () => {
    // the gate allows and signs a step at the run window; the offline verifier, with its default limits, passes it.
    // One ms later the gate refuses and signs nothing, so the step it would have signed is built here from the allowed
    // record (same call, decision and chain shape, re-stamped at the later time), and the verifier gives EXPIRED.
    const { gate, runs, evidencePath } = rig("enforce", { now: 1_000 + RUN_MAX_AGE_MS });
    expect(gate.check("write", { path: "website/README.md", content: "x" }, "c1")).toEqual({ block: false });
    const rec = lines(evidencePath)[0]!;
    const origin = runs.origin("", material.sessionKey, "pi-1");
    const late = 1_000 + RUN_MAX_AGE_MS + 1;
    const decision = readLocalRecord(rec);
    const stamp = stampLocalStep(
      {
        svc: PI_SVC, inst: "pi-1", rid: rec.rid, ts: late, prev: prevOf(origin.sig), toolName: "write", callId: "c1", input: rec.input,
        resolved: decision.resolved, verdict: decision.verdict, listed: decision.routeAllowed, proof: readProof(rec.proof), rulesHash: decision.rulesHash, block: influenceBlock([]),
      },
      material.piKey,
    );
    const client = {
      keyring: material.keyring, root: decode(material.signedRoot.root), rootId: material.signedRoot.rootId,
      rootNotAfter: material.signedRoot.notAfter, keyringNotAfter: material.keyringNotAfter, rules: material.rules ?? null,
    };
    const offline = (r: Record<string, any>) =>
      verifyRecordedLocalStep(
        { tool: r.tool, callId: r.callId, rid: r.rid, now: r.now, input: r.input, decision: r.decision, chain: r.chain, proof: r.proof, blocks: r.blocks },
        { client, signers: { svcs: ["session", "pi"], inst: "pi-1" }, run: { prompt: "Fix the README typo.", ts: new Set([1_000]) }, seen: new Set<string>() },
      ).reason;
    expect(offline(rec)).toBe("OK");
    expect(offline({ ...rec, now: late, chain: writeToken([origin, stamp]) })).toBe("EXPIRED");
    // and the gate refuses at exactly that time
    const refused = rig("enforce", { now: late });
    expect(refused.gate.check("write", { path: "website/README.md", content: "x" }, "c1")).toEqual({ block: true, reason: EXPIRED_TEXT });
  });

  it("noActiveRunRefusesWithAnEventOnly", () => {
    const { gate, eventsPath, evidencePath } = rig("enforce", { run: false });
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(lines(eventsPath)).toEqual([{ ts: expect.any(Number), type: "local", tool: "read", callId: "c1", verdict: "SCOPE_DENIED" }]);
    expect(readFileSync(evidencePath, "utf8")).toBe("");
  });
});

describe("LocalGate labels", () => {
  let r: Rig;
  beforeEach(() => {
    r = rig("enforce");
  });

  it("readToolsGiveFolderLabels", () => {
    expect(r.gate.check("read", { path: "website/README.md" }, "c1").block).toBe(false);
    expect(r.gate.labelsFor("c1")).toEqual(["public"]);
    expect(r.gate.labelsFor("c1")).toBeUndefined(); // forgotten once taken
    expect(r.gate.check("read", { path: "notes/a.md" }, "c2").block).toBe(false);
    expect(r.gate.labelsFor("c2")).toEqual(["local-untrusted"]);
    expect(r.gate.check("grep", { pattern: "x", path: "website" }, "c3").block).toBe(false);
    expect(r.gate.labelsFor("c3")).toEqual(["public"]);
  });

  it("bashAddsLocalUntrusted", () => {
    expect(r.gate.check("bash", { command: "cat website/README.md" }, "c1").block).toBe(false);
    expect([...r.gate.labelsFor("c1")!].sort()).toEqual(["local-untrusted", "public"]);
  });

  it("writesGiveNoLabelsAndRefusalsNone", () => {
    expect(r.gate.check("write", { path: "notes/x.md", content: "x" }, "c1").block).toBe(false);
    expect(r.gate.labelsFor("c1")).toEqual([]);
    expect(r.gate.check("read", { path: "/etc/hosts" }, "c2").block).toBe(true);
    expect(r.gate.labelsFor("c2")).toBeUndefined();
  });
});

describe("LocalGate evidence", () => {
  it("signsEveryCheckedCall", () => {
    const { gate, influence, evidencePath, runs } = rig("enforce");
    gate.check("read", { path: "website/README.md" }, "c1");
    taint(influence);
    gate.check("write", { path: "website/README.md", content: "leak" }, "c2");
    gate.check("other_tool", {}, "c3");
    // each Paztport object is a token; the input, the content the binding hashes, stays a value
    const raw = lines(evidencePath);
    for (const rec of raw) {
      expect(Object.keys(rec)).toEqual(["v", "type", "tool", "callId", "rid", "now", "input", "decision", "chain", "proof", "blocks"]);
      for (const k of ["decision", "chain", "blocks"]) expect(typeof rec[k], k).toBe("string");
    }
    const read = { paths: [{ need: "read", at: "website/README.md" }], programs: [], parse: "ok", readOnly: true };
    const decided = { callId: "c1", resolved: read, verdict: "OK", routeAllowed: true, rulesHash: rulesHash(material.rules!) };
    expect(raw[0]!.decision).toBe(writeToken(decided));
    const recs = raw.map(readLocalRecord);
    expect(recs.map((x) => [x.tool, x.callId, x.verdict])).toEqual([
      ["read", "c1", "OK"],
      ["write", "c2", "INFLUENCE_DENIED"],
      ["other_tool", "c3", "PATH_NOT_ALLOWED"],
    ]);
    const rid = runs.current()!.rid;
    for (const rec of recs) {
      expect(rec).toMatchObject({ v: EVIDENCE_VERSION, type: "local", rid, now: 2_000 });
      const [origin, pi] = rec.chain as [Stamp, Stamp];
      expect([origin.v, pi.v]).toEqual([5, 5]);
      expect(origin.rcv).toBe("pi");
      expect(pi.rcv).toBe(`local:${rec.tool}`);
      expect(origin.sess).toBe("");
      expect(pi.sess).toBe("");
      // the link is the hash of the origin's signature (prevOf), not the signature itself
      expect(pi.prev).toBe(prevOf(origin.sig));
      expect(pi.prev).not.toBe(origin.sig);
      expect(origin.prev).toBe("");
      // the binding covers the decision too: what was resolved, the verdict, whether the route is listed, and which rules
      expect(rec.routeAllowed).toBe(rec.proof !== null);
      expect(rec.rulesHash).toBe(rulesHash(material.rules!));
      expect(pi.bind).toBe(bindLocalTool(rec.tool, rec.input, { callId: rec.callId, resolved: rec.resolved, verdict: rec.verdict, routeAllowed: rec.routeAllowed, rulesHash: rec.rulesHash }));
      expect([origin.ext, pi.ext]).toEqual(rec.blocks.map(commitBlock));
      expect(pi.ts).toBe(2_000);
      expect([origin.svc, pi.svc, pi.inst]).toEqual(["session", "pi", "pi-1"]);
      const route = `session/pi/local:${rec.tool}`;
      expect(rec.proof).toEqual(Object.hasOwn(material.proofs, route) ? material.proofs[route] : null);
      // the step's stamp commits to the proof recorded beside it, "" when the route is not listed; the origin sends none
      expect(pi.proof).toBe(commitProof(rec.proof));
      expect(origin.proof).toBe("");
    }
    expect(recs[0]!.blocks).toEqual([ORIGIN_BLOCK, influenceBlock([])]);
    expect(recs[1]!.blocks).toEqual([ORIGIN_BLOCK, influenceBlock(influence.entries())]);
    expect(recs[0]!.resolved).toEqual({ paths: [{ need: "read", at: "website/README.md" }], programs: [], parse: "ok", readOnly: true });
    expect(recs[0]!.input).toEqual({ path: "website/README.md" });

    // the full chain check of the recorded tokens, with the route as receiver
    const policyNotAfter = earliestNotAfter(material.signedRoot.notAfter, material.keyringNotAfter);
    for (const [i, rec] of recs.slice(0, 2).entries()) {
      const v = verifyChain(
        {
          chain: raw[i]!.chain,
          expectedBind: bindLocalTool(rec.tool, rec.input, {
            callId: rec.callId, resolved: rec.resolved, verdict: rec.verdict, routeAllowed: rec.routeAllowed,
            rulesHash: rec.rulesHash,
          }),
          blocks: raw[i]!.blocks,
          proof: raw[i]!.proof,
          receiver: `local:${rec.tool}`,
          receiverInRoute: true,
        },
        {
          keyrings: [{ keys: material.keyring, notAfter: policyNotAfter }],
          roots: [{ root: decode(material.signedRoot.root), rootId: material.signedRoot.rootId, notAfter: policyNotAfter }],
          allowedOrigins: ["session"],
          sess: "",
          nonces: new NonceCache(NONCE_TTL_MS),
          nonceKey: rec.callId,
          now: rec.now,
          policyNotAfter,
          extensions: extensionSettings(["influence"]),
        },
      );
      expect(v).toMatchObject({ ok: true, reason: "OK" });
    }
    // one origin per run: every record chains from the same origin stamp
    expect(new Set(recs.map((x) => x.chain[0].sig)).size).toBe(1);
  });

  it("theRecordsBlocksAreTheOriginsAndTheSessionsEntries", () => {
    const { gate, influence, evidencePath } = rig("enforce");
    taint(influence);
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: false });
    const rec = lines(evidencePath)[0]!;
    expect(readBlocks(rec.blocks)).toEqual([ORIGIN_BLOCK, influenceBlock(influence.entries())]);
    expect(influence.entries()).toHaveLength(2);
  });

  it("aRecordWhoseProofIsNotTheOneItsStampCommitsToDoesNotVerify", () => {
    // check 8b offline: the step's stamp commits to the proof recorded beside it, "" for a route that is not listed
    const { gate, evidencePath } = rig("enforce");
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: false });
    expect(gate.check("other_tool", {}, "c2").block).toBe(true);
    const [listed, unlisted] = lines(evidencePath) as [Record<string, any>, Record<string, any>];
    // the token recorded is the proof's four members, the bytes the stamp's commitment hashes
    expect(listed.proof).toBe(encodeProof(material.proofs["session/pi/local:read"]!));
    expect(unlisted.proof).toBeNull();
    const client = {
      keyring: material.keyring, root: decode(material.signedRoot.root), rootId: material.signedRoot.rootId,
      rootNotAfter: material.signedRoot.notAfter, keyringNotAfter: material.keyringNotAfter, rules: material.rules ?? null,
    };
    const offline = (rec: Record<string, any>, proof: string | null) =>
      verifyRecordedLocalStep(
        { tool: rec.tool, callId: rec.callId, rid: rec.rid, now: rec.now, input: rec.input, decision: rec.decision, chain: rec.chain, proof, blocks: rec.blocks },
        { client, signers: { svcs: ["session", "pi"], inst: "pi-1" }, run: { prompt: "Fix the README typo.", ts: new Set([1_000]) }, seen: new Set<string>() },
      );
    expect(offline(listed, listed.proof)).toEqual({ reason: "OK", verdict: "OK" });
    expect(offline(unlisted, null)).toEqual({ reason: "OK", verdict: "PATH_NOT_ALLOWED" });
    const another = encodeProof(material.proofs["session/pi/local:write"]!);
    // the proof removed, and another route's proof in its place
    expect(offline(listed, null).reason).toBe("PROOF_MISMATCH");
    expect(offline(listed, another).reason).toBe("PROOF_MISMATCH");
    // a proof put beside the signed refusal of a tool that is not listed
    expect(offline(unlisted, listed.proof).reason).toBe("PROOF_MISMATCH");
  });

  it("aRecordWithAnEntryRemovedFromItsBlockDoesNotVerify", () => {
    const { gate, influence, evidencePath } = rig("enforce");
    taint(influence);
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: false });
    const rec = lines(evidencePath)[0]!;
    const client = {
      keyring: material.keyring, root: decode(material.signedRoot.root), rootId: material.signedRoot.rootId,
      rootNotAfter: material.signedRoot.notAfter, keyringNotAfter: material.keyringNotAfter, rules: material.rules ?? null,
    };
    const offline = (blocks: string) =>
      verifyRecordedLocalStep(
        { tool: rec.tool, callId: rec.callId, rid: rec.rid, now: rec.now, input: rec.input, decision: rec.decision, chain: rec.chain, proof: rec.proof, blocks },
        { client, signers: { svcs: ["session", "pi"], inst: "pi-1" }, run: { prompt: "Fix the README typo.", ts: new Set([1_000]) }, seen: new Set<string>() },
      ).reason;
    expect(offline(rec.blocks)).toBe("OK");
    const [origin, hop] = readBlocks(rec.blocks) as [Block, Block];
    const entries = influence.entries();
    // an entry removed from the hop's block, and the two blocks swapped: neither is what the stamps committed to
    expect(offline(writeToken([origin, influenceBlock(entries.slice(1))] as unknown as JsonValue))).toBe("EXTENSION_MISMATCH");
    expect(offline(writeToken([hop, origin] as unknown as JsonValue))).toBe("EXTENSION_MISMATCH");
  });

  it("signedInputNamesTheWorkspaceAndHomeByPlaceholder", () => {
    // the workspace lies under home here, so the workspace is replaced first
    const { gate, evidencePath } = rig("enforce", { home: tmp });
    const abs = { path: `${ws}/website/README.md` };
    expect(gate.check("read", abs, "c1").block).toBe(false);
    // the tool still runs with the input as given
    expect(abs).toEqual({ path: `${ws}/website/README.md` });
    gate.check("bash", { command: `cat ${ws}/website/README.md ${tmp}/other/x`, nested: [{ p: tmp }, 3, null] }, "c2");
    gate.check("read", { path: `${ws}x/y` }, "c3");
    const recs = locals(evidencePath);
    expect(recs.map((r) => r.input)).toEqual([
      { path: "<workspace>/website/README.md" },
      { command: "cat <workspace>/website/README.md <home>/other/x", nested: [{ p: "<home>" }, 3, null] },
      // a folder whose name only starts with the workspace's is not the workspace
      { path: "<home>/wsx/y" },
    ]);
    for (const rec of recs) {
      expect(JSON.stringify(rec)).not.toContain(tmp);
      expect(rec.chain[1].bind).toBe(bindLocalTool(rec.tool, rec.input, { callId: rec.callId, resolved: rec.resolved, verdict: rec.verdict, routeAllowed: rec.routeAllowed, rulesHash: rec.rulesHash }));
    }
    expect(recs[0]!.resolved.paths).toEqual([{ need: "read", at: "website/README.md" }]);
  });

  it("signedInputNamesTheWorkspaceAsGivenAndAsResolved", () => {
    // pi tells the model the cwd as given; a symlinked spelling must be named too, not only the real path
    const link = join(tmp, "ws-link");
    symlinkSync(ws, link);
    const { gate, evidencePath } = rig("enforce", { home: join(tmp, "elsewhere"), workspace: link });
    gate.check("read", { path: `${link}/website/README.md` }, "c1");
    gate.check("read", { path: `${realpathSync(ws)}/website/README.md` }, "c2");
    expect(lines(evidencePath).map((r) => r.input)).toEqual([{ path: "<workspace>/website/README.md" }, { path: "<workspace>/website/README.md" }]);
  });

  it("keysThatWouldMergeAreRefusedUnsigned", () => {
    const link = join(tmp, "ws-link-2");
    symlinkSync(ws, link);
    const { gate, evidencePath, eventsPath } = rig("enforce", { home: join(tmp, "elsewhere"), workspace: link });
    const out = gate.check("read", { path: "website/README.md", [link]: "A", [realpathSync(ws)]: "B" }, "c1");
    expect(out).toEqual({ block: true, reason: UNCHECKABLE_TEXT });
    expect(lines(evidencePath)).toEqual([]);
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["UNCHECKABLE"]);
  });

  it("aCallTheGateCannotRecordIsRefusedUnsigned", () => {
    // the path resolves to one holding a noncharacter: the stamp can bind it, as hashed content, but no decision token
    // can hold it, so nothing is signed or recorded and the call is refused
    const { gate, evidencePath, eventsPath } = rig("enforce");
    const input = { path: "website/\uFDD0.md" };
    const out = gate.check("read", input, "c1");
    expect(out).toEqual({ block: true, reason: UNCHECKABLE_TEXT });
    expect(lines(evidencePath)).toEqual([]);
    expect(lines(eventsPath).map((e) => e.verdict)).toEqual(["UNCHECKABLE"]);
    // a refused call's input is never frozen for the tool, and it records no labels
    expect(Object.isFrozen(input)).toBe(false);
    expect(gate.labelsFor("c1")).toBeUndefined();
    // the same read of a path a token can hold is allowed and recorded
    expect(gate.check("read", { path: "website/README.md" }, "c2")).toEqual({ block: false });
    expect(locals(evidencePath).map((r) => [r.callId, r.verdict])).toEqual([["c2", "OK"]]);
  });

  it("aHomeThatCannotBeResolvedStillSigns", () => {
    // a dangling home folder is named by its given spelling instead of refusing every call
    const dangling = join(tmp, "dangling-home");
    symlinkSync(join(tmp, "nowhere"), dangling);
    const { gate, evidencePath } = rig("enforce", { home: dangling });
    expect(gate.check("read", { path: "website/README.md" }, "c1").block).toBe(false);
    expect(locals(evidencePath).map((r) => r.verdict)).toEqual(["OK"]);
  });

  it("eventsNeverCarryPathsOrContent", () => {
    const { gate, influence, eventsPath } = rig("enforce");
    gate.check("read", { path: "website/README.md" }, "c1");
    gate.check("bash", { command: "cat website/README.md notes/a.md" }, "c2");
    taint(influence);
    gate.check("write", { path: "website/README.md", content: "SECRET-CONTENT" }, "c3");
    gate.check("read", { path: "/etc/hosts" }, "c4");
    gate.check("bash", { command: "cat $(ls website/)" }, "c5");
    const evs = lines(eventsPath);
    expect(evs).toHaveLength(5);
    for (const e of evs) {
      const s = JSON.stringify(e);
      expect(s).not.toContain("website/");
      expect(s).not.toContain("notes/");
      expect(s).not.toContain("/etc");
      expect(s).not.toContain("SECRET-CONTENT");
      expect(Object.keys(e).sort()).toEqual(["callId", "rid", "tool", "ts", "type", "verdict"]);
    }
  });
});

describe("LocalGate input", () => {
  it("freezesAllowedInputOnly", () => {
    const { gate, influence } = rig("enforce");
    const allowed = { path: "website/README.md", content: "x", nested: { list: ["a"] } };
    expect(gate.check("write", allowed, "c1").block).toBe(false);
    expect(Object.isFrozen(allowed) && Object.isFrozen(allowed.nested) && Object.isFrozen(allowed.nested.list)).toBe(true);
    expect(() => {
      (allowed as Record<string, unknown>).path = "notes/x.md";
    }).toThrow(TypeError);
    taint(influence);
    const refused = { path: "website/README.md", content: "x" };
    expect(gate.check("write", refused, "c2").block).toBe(true);
    expect(Object.isFrozen(refused)).toBe(false);
    const off = { path: "website/README.md" };
    expect(rig("off").gate.check("read", off, "c3").block).toBe(false);
    expect(Object.isFrozen(off)).toBe(false);
  });

  it("anyThrowRefusesWithScopeText", () => {
    const events = { emit: () => { throw new Error("raw internal detail"); } } as unknown as EventLog;
    const { gate } = rig("enforce", { events });
    expect(gate.check("read", { path: "website/README.md" }, "c1")).toEqual({ block: true, reason: SCOPE_TEXT });
    expect(gate.labelsFor("c1")).toBeUndefined();
  });
});

describe("pi's built-in tools with frozen input", () => {
  // The gate deep-freezes an allowed call's input, and pi hands that object to execute. pi's built-ins
  // only destructure and read their params (edit's prepareArguments, which does mutate, runs on the raw
  // arguments before pi's validation clones them, so it never sees this object). Each tool is run here
  // on frozen input: a write to it would throw a TypeError. PI_OFFLINE keeps grep and find from
  // downloading rg or fd.
  let dir: string;
  beforeEach(() => {
    vi.stubEnv("PI_OFFLINE", "1");
    dir = mkdtempSync(join(tmp, "frozen-"));
    writeFileSync(join(dir, "a.md"), "hello world\n");
  });
  afterEach(() => vi.unstubAllEnvs());

  const frozen = <T>(v: T): T => {
    const walk = (x: unknown) => {
      if (typeof x === "object" && x !== null) {
        Object.freeze(x);
        Object.values(x).forEach(walk);
      }
    };
    walk(v);
    return v;
  };
  const MUTATION = /read[- ]only|not extensible|Cannot (assign|delete|add|define)/i;
  const cases: [string, (cwd: string) => ToolDefinition<any, any>, Record<string, unknown>][] = [
    ["read", (c) => createReadToolDefinition(c), { path: "a.md", offset: 1, limit: 5 }],
    ["write", (c) => createWriteToolDefinition(c), { path: "b.md", content: "new\n" }],
    ["edit", (c) => createEditToolDefinition(c), { path: "a.md", edits: [{ oldText: "hello", newText: "hi" }] }],
    ["bash", (c) => createBashToolDefinition(c), { command: "cat a.md", timeout: 10 }],
    ["grep", (c) => createGrepToolDefinition(c), { pattern: "world", path: ".", glob: "*.md", ignoreCase: true, limit: 5 }],
    ["find", (c) => createFindToolDefinition(c), { pattern: "*.md", path: ".", limit: 5 }],
    ["ls", (c) => createLsToolDefinition(c), { path: ".", limit: 5 }],
  ];
  for (const [name, make, input] of cases) {
    it(`${name}DoesNotMutateItsInput`, async () => {
      const params = frozen(structuredClone(input));
      try {
        const out = await make(dir).execute("t1", params, undefined, undefined, undefined as never);
        expect(out.content.length).toBeGreaterThan(0);
      } catch (e) {
        // only a missing rg or fd (offline) may fail, never a write to the frozen input
        expect(String((e as Error).message)).not.toMatch(MUTATION);
        expect(["grep", "find"]).toContain(name);
      }
      expect(params).toEqual(input);
    });
  }
});
