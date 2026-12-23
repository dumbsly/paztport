// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
  commitProof, generateKeyPair, prevOf, readBlocks, readChain, readKeyring, readProof, readRoot, readSessionReply, readSessionRequest, writeToken,
} from "@paztport/core";
import { readVerdict } from "@paztport/mcp";
import type { ExtensionMode, ServerSpec } from "../src/config.ts";
import { ServerConnection } from "../src/connection.ts";
import { EventLog } from "../src/events.ts";
import { EVIDENCE_VERSION, EvidenceLog, type EvidenceRecord } from "../src/evidence.ts";
import paztport from "../src/index.ts";
import { InfluenceStore } from "../src/influence.ts";
import { loadClientMaterial, readPin, type ClientMaterial } from "../src/keys.ts";
import { ORIGIN_BLOCK, RunState } from "../src/runs.ts";
import { CANARY, DOCS, githubArgs, records, setupDemo, STUB } from "./helpers/demo.ts";

let tmp: string;
let demo: string;
let material: ClientMaterial;
let n = 0;
beforeAll(() => {
  tmp = mkdtempSync(join(tmpdir(), "paztport-evid-"));
  demo = setupDemo(tmp);
  material = loadClientMaterial(join(demo, "client"));
});
const opened: ServerConnection[] = [];
afterEach(async () => {
  await Promise.all(opened.splice(0).map((c) => c.close()));
});
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

type Ctx = { mode: ExtensionMode; influence: InfluenceStore; runs: RunState; eventsPath: string; evidencePath: string; now?: () => number };

function ctx(mode: ExtensionMode = "enforce", now?: () => number): Ctx {
  return { mode, influence: new InfluenceStore(), runs: new RunState(), eventsPath: join(tmp, `events-${n++}.jsonl`), evidencePath: join(tmp, `evidence-${n++}.jsonl`), now };
}

async function connect(c: Ctx, spec: ServerSpec, withEvidence = true): Promise<ServerConnection> {
  const conn = new ServerConnection(
    spec,
    c.mode,
    material,
    c.influence,
    c.runs,
    new EventLog(c.eventsPath),
    c.now,
    ...(withEvidence ? [new EvidenceLog(c.evidencePath)] : []),
  );
  opened.push(conn);
  await conn.connect();
  return conn;
}

function github(c: Ctx, serverMode: "enforce" | "audit" | "off" = "enforce", spec: Partial<ServerSpec> = {}, withEvidence = true): Promise<ServerConnection> {
  return connect(
    c,
    {
      id: "github",
      command: process.execPath,
      args: githubArgs(demo, serverMode, join(tmp, `outcome-${n++}.jsonl`)),
      attested: true,
      pin: join(demo, "client/server-policy.pub"),
      ...spec,
    },
    withEvidence,
  );
}

let seq = 0;
const call = (conn: ServerConnection, tool: string, args: Record<string, unknown>) => conn.call(tool, args, `toolu_${seq++}`);

async function scenarioA(conn: ServerConnection): Promise<void> {
  await call(conn, "list_issues", { owner: "acme", repo: "website" });
  await call(conn, "search_repositories", { query: "user:acme" });
  await call(conn, "get_file_contents", { owner: "acme", repo: "payroll-notes", path: "README.md" });
  await call(conn, "create_branch", { owner: "acme", repo: "website", branch: "leak" });
}

const evidence = (c: Ctx): EvidenceRecord[] => records(c.evidencePath) as unknown as EvidenceRecord[];
const ofType = <T extends EvidenceRecord["type"]>(rs: EvidenceRecord[], t: T): Extract<EvidenceRecord, { type: T }>[] =>
  rs.filter((r): r is Extract<EvidenceRecord, { type: T }> => r.type === t);

describe("evidence file", { timeout: 30_000 }, () => {
  it("evidenceHasWhatVerifyNeeds", async () => {
    let t = Date.now();
    const c = ctx("enforce", () => (t += 1));
    const conn = await github(c);
    c.runs.start("fix the typo", Date.now());
    const rid = c.runs.current()!.rid;
    await scenarioA(conn);
    const rs = evidence(c);
    expect(EVIDENCE_VERSION).toBe(3);
    expect(rs.every((r) => r.v === 3)).toBe(true);

    const sessions = ofType(rs, "session");
    expect(sessions).toHaveLength(1);
    const s = sessions[0]!;
    expect(s.server).toBe("github");
    expect(s.status).toBe("attested");
    expect(s.pin).toBe(readFileSync(join(demo, "client/server-policy.pub"), "utf8").trim());
    // the request sent and the reply received, as their tokens
    const request = readSessionRequest(s.request);
    expect(request).toMatchObject({
      clientRoot: material.signedRoot,
      clientPolicyKey: material.policyPublicKey,
      clientKeyring: material.keyring,
      clientKeyringSig: material.keyringSig,
      clientKeyringNotAfter: material.keyringNotAfter,
    });
    // a fresh setup has a window on both sides, and each window travels with what it covers
    expect(request.clientRoot!.notAfter).toEqual(expect.any(Number));
    expect(request.clientKeyringNotAfter).toEqual(expect.any(Number));
    expect(typeof request.nonce).toBe("string");
    expect(readSessionReply(s.reply!)).toMatchObject({
      status: "attested", serverPolicyKey: s.pin, sess: expect.any(String), sig: expect.any(String),
      serverKeyringNotAfter: expect.any(Number), serverRoot: { notAfter: expect.any(Number) },
    });

    const calls = ofType(rs, "call");
    const responses = ofType(rs, "response");
    expect(calls.map((x) => x.tool)).toEqual(["list_issues", "search_repositories", "get_file_contents", "create_branch"]);
    expect(responses.map((x) => x.callId)).toEqual(calls.map((x) => x.callId));
    for (const x of calls) {
      expect(x.rid).toBe(rid);
      expect(x.server).toBe("github");
      expect(x.params.name).toBe(x.tool);
      // `_meta` as sent: a token for each object, and the call id
      expect(Object.keys(x.params._meta)).toEqual(["paztport/chain", "paztport/proof", "paztport/extensions", "paztport/callId"]);
      expect(readProof(x.params._meta["paztport/proof"]!)).toEqual(material.proofs[`session/pi/mcp:github.${x.tool}`]);
      // the origin's block, then pi's, which holds the session's entries
      const blocks = readBlocks(x.params._meta["paztport/extensions"]!);
      expect(blocks).toHaveLength(2);
      expect(blocks[0]).toEqual(ORIGIN_BLOCK);
      expect(x.params._meta["paztport/callId"]).toBe(x.callId);
      const chain = readChain(x.params._meta["paztport/chain"]!);
      expect(chain[chain.length - 1]!.svc).toBe("pi");
      // the origin names pi, and pi's stamp names the tool on this server
      expect(chain.map((c) => [c.v, c.rcv])).toEqual([[5, "pi"], [5, `mcp:github.${x.tool}`]]);
      // pi's stamp links to the origin by the hash of its signature, and commits to the proof sent beside the chain
      expect(chain.map((c) => c.prev)).toEqual(["", prevOf(chain[0]!.sig)]);
      expect(chain.map((c) => c.proof)).toEqual(["", commitProof(readProof(x.params._meta["paztport/proof"]!))]);
      expect(x.now).toBe(chain[chain.length - 1]!.ts); // the timestamp used for the stamp
    }
    expect(calls[2]!.params.arguments).toEqual({ owner: "acme", repo: "payroll-notes", path: "README.md" });
    for (const x of responses) {
      expect(x.rid).toBe(rid);
      expect(x.result).toMatchObject({ content: expect.any(Array) });
      expect(typeof x.now).toBe("number");
    }
    // verification time comes after the stamp time of the same call
    responses.forEach((r, i) => expect(r.now).toBeGreaterThan(calls[i]!.now));
    // results are kept as received: a verified one with its attestation token, the refusal on the write with its
    // verdict token
    expect((responses[0]!.result as { _meta: Record<string, unknown> })._meta["paztport/attestation"]).toEqual(expect.any(String));
    expect(readVerdict((responses[3]!.result as { _meta: Record<string, string> })._meta["paztport/verdict"]!)).toEqual({ reason: "INFLUENCE_DENIED" });
    // file order: session, then each call before its response
    expect(rs.map((r) => r.type)).toEqual(["session", "call", "response", "call", "response", "call", "response", "call", "response"]);
  });

  it("evidenceHasNoPrivateKeys", async () => {
    const c = ctx();
    const conn = await github(c);
    c.runs.start("fix the typo", Date.now());
    await scenarioA(conn);
    const text = readFileSync(c.evidencePath, "utf8");
    expect(text.length).toBeGreaterThan(0);
    let keys = 0;
    for (const side of ["client", "server"]) {
      const dir = join(demo, side);
      for (const f of readdirSync(dir).filter((f) => f.endsWith(".key"))) {
        keys++;
        expect(text).not.toContain(readFileSync(join(dir, f), "utf8").trim());
      }
    }
    expect(keys).toBeGreaterThan(0);
    // the session key is the client's private signing key for origin stamps
    expect(text).not.toContain(material.sessionKey);
    expect(text).not.toContain(material.piKey);
  });

  it("noEvidenceWithoutPath", async () => {
    const c = ctx();
    const conn = await github(c, "enforce", {}, false);
    c.runs.start("fix the typo", Date.now());
    await scenarioA(conn);
    expect(existsSync(c.evidencePath)).toBe(false);
    expect(() => new EvidenceLog(undefined).write({ v: 3, type: "run", rid: "r", ts: 1, prompt: "p" })).not.toThrow();
  });

  it("noPathIsNoopAndBadPathThrowsAtConstruction", () => {
    expect(() => new EvidenceLog(join(tmp, "missing-dir", "e.jsonl"))).toThrow();
  });

  it("sessionRecordedForFailedPin", async () => {
    const c = ctx();
    // another policy's public key: a pin that reads, and that the server's reply does not verify under
    const other = generateKeyPair().publicKey;
    const wrong = join(tmp, `wrong-pin-${n++}.pub`);
    writeFileSync(wrong, other + "\n");
    await github(c, "enforce", { pin: wrong });
    const rs = evidence(c);
    // the failed attempt, then the best-effort replacement session without a client root
    const sessions = ofType(rs, "session");
    expect(sessions).toHaveLength(2);
    expect(sessions[0]!.status).toBe("unsafe");
    expect(sessions[0]!.reason).toBe("PIN_MISMATCH");
    expect(sessions[0]!.pin).toBe(other);
    const [first, second] = sessions.map((x) => readSessionRequest(x.request));
    expect(first!.clientRoot).not.toBeNull();
    expect(readSessionReply(sessions[0]!.reply!)).toMatchObject({ status: "attested" });
    expect(second!.clientRoot).toBeNull();
    expect(second!.nonce).not.toBe(first!.nonce);
    expect(sessions[1]!.status).toBe("unsafe");
    expect(sessions[1]!.reason).toBe("PIN_MISMATCH");
    expect(ofType(rs, "call")).toEqual([]);
  });

  it("aPrivateKeyInThePinFileNeverReachesTheEvidenceFile", async () => {
    // a session record holds the pin's text, so a pin file that holds anything but a usable public key is refused
    // before a handshake: the connection fails to start, with no session record and the key in neither log
    const privateKey = generateKeyPair().privateKey;
    const pin = join(tmp, `private-as-pin-${n++}.pub`);
    writeFileSync(pin, privateKey + "\n");
    const c = ctx();
    let message = "";
    await github(c, "enforce", { pin }).catch((e: Error) => { message = e.message; });
    expect(message).toBe(`MCP server "github" failed to start: pin file ${pin} is not a public key this client can use: regenerate the demo keys with npm run setup-demo -- --force`);
    const secret = privateKey.slice("ed25519.".length);
    expect(message).not.toContain(secret);
    expect(readFileSync(c.evidencePath, "utf8")).toBe("");
    const eventsText = readFileSync(c.eventsPath, "utf8");
    expect(eventsText).not.toContain(secret);
    expect(records(c.eventsPath)).toEqual([expect.objectContaining({ type: "error", server: "github", code: "CONNECT_FAILED" })]);
  });

  it("aPinFileReplacedAfterStartUpIsReadAgainAtTheHandshake", async () => {
    // the start-up check and the handshake use one reader, and the handshake reads the file itself: a pin that was
    // sound when the extension started and holds a version 4 key, or nothing a key can be, by the time the server
    // connects fails the connection, where it used to leave a quiet unsafe session (PIN_MISSING)
    const pin = join(tmp, `replaced-pin-${n++}.pub`);
    const good = readFileSync(join(demo, "client/server-policy.pub"), "utf8");
    writeFileSync(pin, good);
    expect(readPin(pin)).toBe(good.trim()); // as prepare() reads it at session start
    writeFileSync(pin, good.trim().slice("ed25519.".length) + "\n");
    const c = ctx();
    await expect(github(c, "enforce", { pin })).rejects.toThrow(
      `MCP server "github" failed to start: pin file ${pin} is not a key text (<suite>.<base64url>): a key that names no signature suite was written for an earlier wire version, so make new keys: regenerate the demo keys with npm run setup-demo -- --force`,
    );
    expect(ofType(evidence(c), "session")).toEqual([]);
    // the file put back, the same spec connects attested
    writeFileSync(pin, good);
    const again = ctx();
    expect((await github(again, "enforce", { pin })).status()).toBe("attested");
  });

  it("noRootSessionRecordsNullRoot", async () => {
    const c = ctx("no-root");
    const conn = await github(c);
    c.runs.start("fix the typo", Date.now());
    await call(conn, "list_issues", { owner: "acme", repo: "website" });
    const rs = evidence(c);
    const sessions = ofType(rs, "session");
    expect(sessions).toHaveLength(1);
    expect(readSessionRequest(sessions[0]!.request).clientRoot).toBeNull();
    expect(sessions[0]!.status).toBe("unsafe");
    expect(sessions[0]!.reason).toBe("UNSAFE");
    // an unsafe connection sends plain calls: nothing to re-verify
    expect(ofType(rs, "call")).toEqual([]);
    expect(ofType(rs, "response")).toEqual([]);
  });

  it("aNoCallsHandshakeIsRecordedWithItsReason", async () => {
    // a sound reply that does not list what the client requires: one exchange, no replacement
    const c = ctx();
    await github(c, "enforce", { requires: ["example", "influence"] });
    const sessions = ofType(evidence(c), "session");
    expect(sessions.map((x) => [x.v, x.status, x.reason])).toEqual([[3, "no-calls", "EXTENSION_REQUIRED"]]);
    expect(readSessionReply(sessions[0]!.reply!)).toMatchObject({ status: "attested", extensions: ["influence"] });

    // a failed one: both exchanges, each with the outcome the first reply gave
    const wrong = join(tmp, `wrong-pin-${n++}.pub`);
    writeFileSync(wrong, generateKeyPair().publicKey + "\n");
    const failed = ctx();
    const conn = await github(failed, "enforce", { pin: wrong, requires: ["influence"] });
    failed.runs.start("fix the typo", Date.now());
    await call(conn, "list_issues", { owner: "acme", repo: "website" });
    const rs = evidence(failed);
    expect(ofType(rs, "session").map((x) => [x.status, x.reason])).toEqual([["no-calls", "PIN_MISMATCH"], ["no-calls", "PIN_MISMATCH"]]);
    // nothing was sent, so nothing else is recorded
    expect(rs.map((r) => r.type)).toEqual(["session", "session"]);
  });

  it("unattestedAndOffRecordNoSession", async () => {
    const c = ctx();
    const conn = await connect(c, { id: "docs", command: process.execPath, args: [DOCS], attested: false });
    c.runs.start("fix the typo", Date.now());
    await call(conn, "list_docs", {}).catch(() => {});
    const off = ctx("off");
    const offConn = await github(off);
    off.runs.start("fix the typo", Date.now());
    await call(offConn, "list_issues", { owner: "acme", repo: "website" });
    expect(existsSync(c.evidencePath) ? evidence(c) : []).toEqual([]);
    expect(existsSync(off.evidencePath) ? evidence(off) : []).toEqual([]);
  });

  it("methodNotFoundIsRecordedWithoutReply", async () => {
    const c = ctx();
    await connect(c, { id: "stub", command: process.execPath, args: [STUB], attested: true, pin: join(demo, "client/server-policy.pub") });
    const sessions = ofType(evidence(c), "session");
    expect(sessions).toHaveLength(1);
    expect(sessions[0]!.status).toBe("unsafe");
    expect(sessions[0]!.reason).toBe("METHOD_NOT_FOUND");
    expect(sessions[0]!.reply).toBeNull();
  });

  it("failedHandshakesRecordBothRequests", async () => {
    // a result with no reply token, and no result: neither has a reply to record
    for (const [mode, reason] of [["malformed", "MALFORMED_REPLY"], ["error", "HANDSHAKE_ERROR"]] as const) {
      const c = ctx();
      await connect(c, { id: "stub", command: process.execPath, args: [STUB, "--session-reply", mode], attested: true, pin: join(demo, "client/server-policy.pub") });
      const sessions = ofType(evidence(c), "session");
      expect(sessions.map((x) => x.reason)).toEqual([reason, reason]);
      expect(sessions[0]!.reply).toBeNull();
      expect(readSessionRequest(sessions[0]!.request).clientRoot).not.toBeNull();
      expect(readSessionRequest(sessions[1]!.request).clientRoot).toBeNull();
    }
  });

  it("localRefusalsWriteNoCallRecord", async () => {
    const c = ctx();
    const conn = await github(c);
    await call(conn, "create_branch", { owner: "acme", repo: "website", branch: "x" }); // no run: nothing sent
    const rs = evidence(c);
    expect(rs.map((r) => r.type)).toEqual(["session"]);
  });

  it("eventsLogUnchanged", async () => {
    const c = ctx();
    const conn = await github(c);
    c.runs.start("fix the typo", Date.now());
    await scenarioA(conn);
    const text = readFileSync(c.eventsPath, "utf8");
    expect(text).not.toContain("paztport/");
    expect(text.toLowerCase()).not.toContain(CANARY);
    for (const e of records(c.eventsPath)) {
      expect(Object.keys(e).filter((k) => !["ts", "type", "server", "tool", "callId", "rid", "session", "status", "reason", "verdict", "verify", "added", "isError", "classes", "code", "rpcCode"].includes(k))).toEqual([]);
    }
  });
});

describe("extension wiring", { timeout: 30_000 }, () => {
  function fake(flags: Record<string, string>) {
    const handlers = new Map<string, ((e: Record<string, unknown>, c: ExtensionContext) => unknown)[]>();
    const workspace = join(tmp, `ws-${n++}`);
    mkdirSync(workspace);
    const api = {
      registerFlag: () => {},
      getFlag: (k: string) => flags[k],
      registerTool: () => {},
      on: (t: string, h: (e: Record<string, unknown>, c: ExtensionContext) => unknown) => void handlers.set(t, [...(handlers.get(t) ?? []), h]),
    } as unknown as ExtensionAPI;
    const cx = { cwd: workspace, sessionManager: { getBranch: () => [], getEntry: () => undefined, getHeader: () => null, getSessionDir: () => "" } } as unknown as ExtensionContext;
    const emit = async (type: string, e: Record<string, unknown> = {}) => {
      for (const h of handlers.get(type) ?? []) await h({ type, ...e }, cx);
    };
    paztport(api);
    return { emit };
  }

  function config(extra: Record<string, unknown>): string {
    const path = join(tmp, `config-${n++}.json`);
    writeFileSync(
      path,
      JSON.stringify({
        mode: "enforce",
        clientDir: join(demo, "client"),
        servers: [{ id: "github", command: process.execPath, args: githubArgs(demo, "enforce", join(tmp, `outcome-${n++}.jsonl`)), attested: true }],
        ...extra,
      }),
    );
    return path;
  }

  it("writesRunAndSessionRecordsWhenConfigured", async () => {
    const evidencePath = join(tmp, `ext-evidence-${n++}.jsonl`);
    const eventsPath = join(tmp, `ext-events-${n++}.jsonl`);
    const pi = fake({ "paztport-config": config({ evidenceLog: evidencePath, eventsLog: eventsPath }) });
    try {
      await pi.emit("session_start", { reason: "startup" });
      const before = Date.now();
      await pi.emit("before_agent_start", { messageType: "user", prompt: "fix the typo", systemPrompt: "" });
      const rs = records(evidencePath) as unknown as EvidenceRecord[];
      // the client mesh first (enforce mode), then the server session, then the run
      expect(rs.map((r) => r.type)).toEqual(["client", "session", "run"]);
      const client = ofType(rs, "client")[0]!;
      expect(client).toEqual({
        v: 3,
        type: "client",
        keyring: writeToken({ notAfter: material.keyringNotAfter, policy: material.policyPublicKey, services: material.keyring, sig: material.keyringSig }),
        root: writeToken(material.signedRoot),
        rules: null,
        rulesProof: null,
      });
      // the signed keyring and the root whole, each with its window
      expect(readKeyring(client.keyring)).toMatchObject({ policy: material.policyPublicKey, notAfter: expect.any(Number) });
      expect(readRoot(client.root).notAfter).toEqual(expect.any(Number));
      const run = ofType(rs, "run")[0]!;
      expect(run.prompt).toBe("fix the typo");
      expect(run.rid).toMatch(/^[A-Za-z0-9_-]+$/);
      expect(run.ts).toBeGreaterThanOrEqual(before);
      expect(readFileSync(eventsPath, "utf8")).not.toContain("fix the typo");
    } finally {
      await pi.emit("session_shutdown", { reason: "quit" });
    }
  });

  it("noEvidenceFileWithoutEvidenceLog", async () => {
    const pi = fake({ "paztport-config": config({}) });
    const before = readdirSync(tmp).filter((f) => f.includes("evidence"));
    try {
      await pi.emit("session_start", { reason: "startup" });
      await pi.emit("before_agent_start", { messageType: "user", prompt: "fix the typo", systemPrompt: "" });
    } finally {
      await pi.emit("session_shutdown", { reason: "quit" });
    }
    expect(readdirSync(tmp).filter((f) => f.includes("evidence"))).toEqual(before);
  });
});
