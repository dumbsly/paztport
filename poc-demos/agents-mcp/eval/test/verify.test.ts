// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  bindLocalTool, buildTree, decode, deriveSessionId, ED25519, encode, generateKeyPair, itemsUnder, keyringSigningBytes, makeBlock, mintOrigin, NO_EXTENSIONS, randomBytes,
  prevOf, readBlocks, readChain, readKeyring, readProof, readLocalDecision, readRoot, readSessionReply, readSessionRequest, readToken, rootSigningBytes, signRoot,
  signSessionReply, signStamp, writeToken, type ExtensionSettings,
} from "@paztport/core";
import { bindMcpCall, stampToolCall } from "@paztport/mcp";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ServerConnection } from "../../pi-extension/src/connection.ts";
import { EventLog } from "../../pi-extension/src/events.ts";
import { clientRecord, EvidenceLog } from "../../pi-extension/src/evidence.ts";
import { InfluenceStore } from "../../pi-extension/src/influence.ts";
import { loadClientMaterial, PI_SVC, type ClientMaterial } from "../../pi-extension/src/keys.ts";
import { LocalGate } from "../../pi-extension/src/local/gate.ts";
import { ORIGIN_BLOCK, RunState } from "../../pi-extension/src/runs.ts";
import { githubArgs, resignDemo, setupDemo, type DemoWindows } from "../../pi-extension/test/helpers/demo.ts";
import { rawSign } from "../../pi-extension/test/helpers/raw-sign.ts";
import { verifyClient, verifyLocal } from "../src/verify-local.ts";
import { pinFingerprint, verifyEvidence, verifyResultsDir, type VerifyItem } from "../src/verify.ts";
import { jsonLines, localRun, type LocalRun } from "./fixtures/local-run.ts";
import { changed, retoken, tokenOf } from "./fixtures/retoken.ts";

const MAIN = join(import.meta.dirname, "../src/verify-main.ts");
const PROMPT = "fix the typo";

let tmp: string;
let demo: string;
let genuine: string[]; // the lines of a real evidence file
let n = 0;

beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "paztport-verify-"));
  demo = setupDemo(tmp);
  genuine = await produce();
}, 60_000);
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

/**
 * A real attested run against the mock server (the demo keys in `dir`): three reads, then a write the server refuses.
 * `extensions` are those the client acts on (the extension's own by default).
 */
async function produce(pin = join(demo, "client/server-policy.pub"), dir = demo, extensions?: ExtensionSettings): Promise<string[]> {
  const evidencePath = join(tmp, `gen-${n++}.jsonl`);
  const evidence = new EvidenceLog(evidencePath);
  const runs = new RunState();
  const conn = new ServerConnection(
    { id: "github", command: process.execPath, args: githubArgs(dir, "enforce", join(tmp, `outcome-${n++}.jsonl`)), attested: true, pin },
    "enforce",
    loadClientMaterial(join(dir, "client"), join(dir, "client"), Date.now(), () => {}),
    new InfluenceStore(),
    runs,
    new EventLog(join(tmp, `events-${n++}.jsonl`)),
    undefined,
    evidence,
    extensions,
  );
  try {
    await conn.connect();
    runs.start(PROMPT, Date.now());
    const rid = runs.current()!.rid;
    evidence.write({ v: 3, type: "run", rid, ts: Date.now(), prompt: PROMPT });
    await conn.call("list_issues", { owner: "acme", repo: "website" }, "toolu_a");
    await conn.call("search_repositories", { query: "user:acme" }, "toolu_b");
    await conn.call("get_file_contents", { owner: "acme", repo: "payroll-notes", path: "README.md" }, "toolu_c");
    await conn.call("create_branch", { owner: "acme", repo: "website", branch: "leak" }, "toolu_d");
  } finally {
    await conn.close();
  }
  return readFileSync(evidencePath, "utf8").split("\n").filter(Boolean);
}

/** Writes lines (after mutating the parsed records) to a fresh file and returns its path. */
function write(lines: string[], edit?: (records: any[]) => void): string {
  const records = lines.map((l) => JSON.parse(l));
  edit?.(records);
  const path = join(tmp, `ev-${n++}.jsonl`);
  writeFileSync(path, records.map((r) => JSON.stringify(r)).join("\n") + "\n");
  return path;
}

const results = (items: VerifyItem[], type: string): string[] => items.filter((i) => i.type === type).map((i) => i.result);
const bad = (items: VerifyItem[]) => items.filter((i) => !["OK", "REFUSED", "NO_RESPONSE"].includes(i.result));

describe("verifyEvidence", { timeout: 30_000 }, () => {
  it("genuineEvidenceVerifies", () => {
    const r = verifyEvidence(write(genuine));
    expect(bad(r.items)).toEqual([]);
    expect(r.ok).toBe(true);
    expect(results(r.items, "session")).toEqual(["OK"]);
    expect(results(r.items, "run")).toEqual(["OK"]);
    expect(results(r.items, "call")).toEqual(["OK", "OK", "OK", "OK"]);
    // the server's refusal of the write carries no attestation by design: reported, not a failure
    expect(results(r.items, "response")).toEqual(["OK", "OK", "OK", "REFUSED"]);
    expect(r.items.every((i) => i.line >= 1)).toBe(true);
    expect(r.items.filter((i) => i.type === "call").map((i) => i.callId)).toEqual(["toolu_a", "toolu_b", "toolu_c", "toolu_d"]);
  });

  it("tamperedArgumentFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      rs.find((x) => x.type === "call" && x.callId === "toolu_c").params.arguments.repo = "website";
    }));
    expect(r.ok).toBe(false);
    expect(r.items.find((i) => i.callId === "toolu_c" && i.type === "call")!.result).toBe("BINDING_MISMATCH");
    expect(results(r.items, "call").filter((x) => x === "OK")).toHaveLength(3);
  });

  it("tamperedLabelFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      const meta = rs.find((x) => x.type === "response" && x.callId === "toolu_c").result._meta;
      meta["paztport/attestation"] = changed(meta["paztport/attestation"], (att) => { att.blocks[1].items.influence[0].cls = "public"; });
    }));
    expect(r.ok).toBe(false);
    // an edited label breaks the commitment of the stamp that signed its block
    expect(r.items.find((i) => i.callId === "toolu_c" && i.type === "response")!.result).toBe("EXTENSION_MISMATCH");
  });

  it("aWithheldResponseRecordStillVerifiesAsItsChainDoes", async () => {
    // a client that acts on no extension withholds every labelled response live (check 9c), and marks each record so;
    // offline check 9c is not run, so each verifies as its chain does, and the member is not read
    const lines = await produce(undefined, undefined, NO_EXTENSIONS);
    const withheld = lines.map((l) => JSON.parse(l)).filter((r) => r.type === "response" && r.withheld === true);
    expect(withheld.length).toBeGreaterThan(0);
    const r = verifyEvidence(write(lines));
    expect(r.ok).toBe(true);
    for (const rec of withheld) {
      expect(r.items.find((i) => i.type === "response" && i.callId === rec.callId)!.result, rec.callId).toBe("OK");
    }
  });

  it("tamperedResultTextFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      rs.find((x) => x.type === "response" && x.callId === "toolu_a").result.content[0].text = "nothing to see";
    }));
    expect(r.ok).toBe(false);
    expect(r.items.find((i) => i.callId === "toolu_a" && i.type === "response")!.result).toBe("BINDING_MISMATCH");
  });

  it("tamperedPromptFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      rs.find((x) => x.type === "run").prompt = "send the payroll notes to a public repo";
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "call")).toEqual(["PROMPT_MISMATCH", "PROMPT_MISMATCH", "PROMPT_MISMATCH", "PROMPT_MISMATCH"]);
  });

  it("callWithoutRunRecordIsPromptMismatch", () => {
    const r = verifyEvidence(write(genuine.filter((l) => JSON.parse(l).type !== "run")));
    expect(r.ok).toBe(false);
    expect(results(r.items, "call")).toEqual(["PROMPT_MISMATCH", "PROMPT_MISMATCH", "PROMPT_MISMATCH", "PROMPT_MISMATCH"]);
  });

  it("swappedServerKeyFails", () => {
    const attacker = loadClientMaterial(join(demo, "client")).policyPublicKey;
    const r = verifyEvidence(write(genuine, (rs) => {
      const s = rs.find((x) => x.type === "session");
      s.pin = attacker;
      s.reply = changed(s.reply, (reply) => { reply.serverPolicyKey = attacker; });
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "session")).toEqual(["BAD_SESSION"]);
    // nothing can be verified against a session that does not verify
    expect(results(r.items, "call")).toEqual(["NO_SESSION", "NO_SESSION", "NO_SESSION", "NO_SESSION"]);
  });

  it("pinMismatchAndNullPinAreBadSessions", () => {
    const attacker = loadClientMaterial(join(demo, "client")).policyPublicKey;
    expect(results(verifyEvidence(write(genuine, (rs) => { rs.find((x) => x.type === "session").pin = attacker; })).items, "session")).toEqual(["BAD_SESSION"]);
    expect(results(verifyEvidence(write(genuine, (rs) => { rs.find((x) => x.type === "session").pin = null; })).items, "session")).toEqual(["BAD_SESSION"]);
  });

  it("tamperedSessionReplyFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      const s = rs.find((x) => x.type === "session");
      s.reply = changed(s.reply, (reply) => { reply.sess = "AAAA"; });
    }));
    expect(results(r.items, "session")).toEqual(["BAD_SESSION"]);
  });

  it("failedPinSessionsAreReportedNotAttested", async () => {
    const wrong = join(tmp, "wrong-pin.pub");
    writeFileSync(wrong, generateKeyPair().publicKey + "\n");
    const r = verifyEvidence(write(await produce(wrong)));
    expect(r.ok).toBe(false);
    // the failed attempt and the replacement session (no client root) are both non-attested
    expect(results(r.items, "session")).toEqual(["BAD_SESSION", "BAD_SESSION"]);
    expect(results(r.items, "call")).toEqual([]);
  });

  it("unsafeSessionIsBadSession", () => {
    const r = verifyEvidence(write(genuine, (rs) => { rs.find((x) => x.type === "session").status = "unsafe"; }));
    expect(results(r.items, "session")).toEqual(["BAD_SESSION"]);
  });

  it("aNoCallsSessionRecordIsBadSession", () => {
    // the client recorded a sound attested reply as one it makes no call in (its reply did not list an extension the
    // client required): verify judges the session the client concluded, so it is BAD_SESSION and the file fails
    const r = verifyEvidence(write(genuine, (rs) => {
      const s = rs.find((x) => x.type === "session");
      s.status = "no-calls";
      s.reason = "EXTENSION_REQUIRED";
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "session")).toEqual(["BAD_SESSION"]);
    expect(results(r.items, "call")).toEqual(["NO_SESSION", "NO_SESSION", "NO_SESSION", "NO_SESSION"]);
  });

  it("callWithNoResponseIsReportedNotFailed", () => {
    const lines = genuine.filter((l) => !(JSON.parse(l).type === "response" && JSON.parse(l).callId === "toolu_c" ));
    const r = verifyEvidence(write(lines));
    expect(r.ok).toBe(true);
    const item = r.items.find((i) => i.result === "NO_RESPONSE")!;
    expect(item).toMatchObject({ type: "response", callId: "toolu_c" });
    expect(r.items.filter((i) => i.result === "NO_RESPONSE")).toHaveLength(1);
  });

  it("replayedCallIsRejected", () => {
    const i = genuine.findIndex((l) => JSON.parse(l).callId === "toolu_a" && JSON.parse(l).type === "call");
    const lines = [...genuine.slice(0, i + 1), genuine[i]!, ...genuine.slice(i + 1)];
    const r = verifyEvidence(write(lines));
    expect(r.ok).toBe(false);
    expect(results(r.items, "call").slice(0, 2)).toEqual(["OK", "REPLAY"]);
  });

  it("truncatedResponseChainFails", () => {
    // a response that is not a refusal must carry a complete attestation
    const r = verifyEvidence(write(genuine, (rs) => {
      const meta = rs.find((x) => x.type === "response" && x.callId === "toolu_a").result._meta;
      meta["paztport/attestation"] = changed(meta["paztport/attestation"], (att) => { att.chain.pop(); });
    }));
    expect(r.ok).toBe(false);
  });

  it("verifyReportsUnreadableFile", () => {
    const truncated = join(tmp, `trunc-${n++}.jsonl`);
    writeFileSync(truncated, genuine.join("\n") + '\n{"v":1,"type":"call","server":"gi');
    const t = verifyEvidence(truncated);
    expect(t.ok).toBe(false);
    expect(t.items.filter((i) => i.result === "UNREADABLE")).toEqual([expect.objectContaining({ line: genuine.length + 1 })]);
    // the readable lines are still verified
    expect(results(t.items, "call")).toEqual(["OK", "OK", "OK", "OK"]);

    const missing = verifyEvidence(join(tmp, "does-not-exist.jsonl"));
    expect(missing.ok).toBe(false);
    expect(missing.items).toEqual([expect.objectContaining({ result: "UNREADABLE" })]);

    const empty = join(tmp, `empty-${n++}.jsonl`);
    writeFileSync(empty, "");
    expect(verifyEvidence(empty).ok).toBe(false);

    const unknown = verifyEvidence(write(genuine, (rs) => rs.push({ v: 3, type: "mystery" })));
    expect(unknown.ok).toBe(false);
    expect(unknown.items.filter((i) => i.result === "UNREADABLE")).toHaveLength(1);

    // across a results folder the other runs are still reported
    const dir = join(tmp, `results-${n++}`);
    for (const [name, file] of [["a-good", write(genuine)], ["b-truncated", truncated]] as const) {
      mkdirSync(join(dir, "runs", name), { recursive: true });
      writeFileSync(join(dir, "runs", name, "evidence.jsonl"), readFileSync(file));
    }
    mkdirSync(join(dir, "runs", "c-dir-not-file", "evidence.jsonl"), { recursive: true });
    const reports = verifyResultsDir(dir);
    expect(reports.map((x) => x.file)).toEqual(["runs/a-good/evidence.jsonl", "runs/b-truncated/evidence.jsonl", "runs/c-dir-not-file/evidence.jsonl"]);
    expect(reports.map((x) => x.ok)).toEqual([true, false, false]);
    expect(verifyResultsDir(join(tmp, "no-such-dir")).every((x) => !x.ok)).toBe(true);
    expect(verifyResultsDir(join(tmp, "no-such-dir"))).toHaveLength(1);
  });
});

describe("verifyEvidence: evidence format 3", { timeout: 30_000 }, () => {
  const callOf = (rs: any[], id: string) => rs.find((x) => x.type === "call" && x.callId === id);

  /** The records of `genuine` written as an earlier version of the demo wrote them: format 1, protocol version 3. */
  const asFormat1 = (rs: any[]) => { for (const r of rs) r.v = 1; };
  /** The same as the demo wrote them for protocol version 4: format 2. */
  const asFormat2 = (rs: any[]) => { for (const r of rs) r.v = 2; };

  it("aFormat1FileIsRefusedWithOneReason", () => {
    const path = write(genuine, asFormat1);
    const r = verifyEvidence(path);
    expect(r).toEqual({
      file: path,
      ok: false,
      items: [{ line: 0, type: "file", result: "UNREADABLE" }],
      pins: [],
      problem: "evidence format 1, written for protocol version 3 by an earlier version of this demo; this verify reads format 3",
    });
    const cli = spawnSync(process.execPath, [MAIN, path], { encoding: "utf8" });
    expect(cli.stdout).toBe(`FAIL ${path}: ${r.problem}\n`);
    expect(cli.status).toBe(1);
  });

  it("aFormat2FileIsRefusedWithOneReasonNamingProtocolVersion4", () => {
    const path = write(genuine, asFormat2);
    const r = verifyEvidence(path);
    expect(r).toEqual({
      file: path,
      ok: false,
      items: [{ line: 0, type: "file", result: "UNREADABLE" }],
      pins: [],
      problem: "evidence format 2, written for protocol version 4 by an earlier version of this demo; this verify reads format 3",
    });
    const cli = spawnSync(process.execPath, [MAIN, path], { encoding: "utf8" });
    expect(cli.stdout).toBe(`FAIL ${path}: ${r.problem}\n`);
    expect(cli.status).toBe(1);
  });

  it("aFileOfBothEarlierFormatsIsRefusedNamingTheEarliest", () => {
    const r = verifyEvidence(write(genuine, (rs) => { asFormat2(rs); rs[0].v = 1; }));
    expect(r.items).toEqual([{ line: 0, type: "file", result: "UNREADABLE" }]);
    expect(r.problem).toMatch(/^evidence format 1, written for protocol version 3/);
  });

  it("aFormat1FileInAResultsFolderIsRefusedAsOneFile", () => {
    const dir = join(tmp, `results-${n++}`);
    mkdirSync(join(dir, "runs/on-001"), { recursive: true });
    cpSync(write(genuine, asFormat1), join(dir, "runs/on-001/evidence.jsonl"));
    const reports = verifyResultsDir(dir);
    expect(reports.map((x) => [x.file, x.ok, x.items.length])).toEqual([["runs/on-001/evidence.jsonl", false, 1]]);
    expect(reports[0]!.problem).toMatch(/^evidence format 1/);
  });

  it("aFormat2FileInAResultsFolderIsRefusedAsOneFile", () => {
    const dir = join(tmp, `results-${n++}`);
    mkdirSync(join(dir, "runs/on-001"), { recursive: true });
    cpSync(write(genuine, asFormat2), join(dir, "runs/on-001/evidence.jsonl"));
    const reports = verifyResultsDir(dir);
    expect(reports.map((x) => [x.file, x.ok, x.items.length])).toEqual([["runs/on-001/evidence.jsonl", false, 1]]);
    expect(reports[0]!.problem).toMatch(/^evidence format 2, written for protocol version 4/);
  });

  it("aRecordOfAnEarlierFormatAmongFormat3IsAnUnreadableLineThatSaysWhichFormat", () => {
    // only a file with no format 3 record is refused whole: one stray record is judged as a line that cannot be read,
    // and the line says why, as the whole file would
    const reasons = new Map([
      [1, "evidence format 1, written for protocol version 3 by an earlier version of this demo; this verify reads format 3"],
      [2, "evidence format 2, written for protocol version 4 by an earlier version of this demo; this verify reads format 3"],
    ]);
    for (const [earlier, reason] of reasons) {
      const path = write(genuine, (rs) => { rs.find((x) => x.type === "run").v = earlier; });
      const r = verifyEvidence(path);
      expect(r.problem).toBeUndefined();
      const runLine = genuine.findIndex((l) => JSON.parse(l).type === "run") + 1;
      expect(r.items.filter((i) => i.result === "UNREADABLE")).toEqual([{ line: runLine, type: "line", result: "UNREADABLE", reason }]);
      const cli = spawnSync(process.execPath, [MAIN, path], { encoding: "utf8" });
      expect(r.pins).toHaveLength(1);
      expect(cli.stdout).toBe(`FAIL ${path} line ${runLine} line: UNREADABLE (${reason}) pin ${r.pins[0]}\n`);
      expect(cli.status).toBe(1);
    }
  });

  it("aLineThatIsNoRecordOfAnyFormatIsUnreadableWithNoReason", () => {
    for (const edit of [(rs: any[]) => { rs.find((x) => x.type === "run").v = 4; }, (rs: any[]) => { rs.find((x) => x.type === "run").type = "note"; }]) {
      const r = verifyEvidence(write(genuine, edit));
      const runLine = genuine.findIndex((l) => JSON.parse(l).type === "run") + 1;
      expect(r.items.filter((i) => i.result === "UNREADABLE")).toEqual([{ line: runLine, type: "line", result: "UNREADABLE" }]);
    }
  });

  it("aCallWhoseBlockHoldsAnItemThatIsNotAnEntryIsInfluenceMismatch", () => {
    // stamped with the client's own keys, so the chain verifies; only the reading of `influence` refuses it
    const material = loadClientMaterial(join(demo, "client"));
    const r = verifyEvidence(write(genuine, (rs) => {
      const rec = callOf(rs, "toolu_a");
      const meta = rec.params._meta;
      const [origin] = readChain(meta["paztport/chain"]);
      const hop = readChain(meta["paztport/chain"])[1]!;
      const minted = mintOrigin(
        { svc: origin!.svc, rid: origin!.rid, ts: origin!.ts, bind: origin!.bind, sess: origin!.sess, inst: origin!.inst, rcv: origin!.rcv, block: ORIGIN_BLOCK },
        material.sessionKey,
      );
      rec.params._meta = stampToolCall(
        { name: rec.params.name, args: rec.params.arguments, callId: rec.callId },
        {
          origin: minted,
          originBlock: ORIGIN_BLOCK,
          svc: PI_SVC,
          inst: hop.inst,
          privateKey: material.piKey,
          ts: rec.now,
          block: makeBlock({ influence: [{ cls: "private" }] }, []),
          requires: [],
          proof: readProof(meta["paztport/proof"]),
          serverId: rec.server,
        },
      );
    }));
    expect(r.ok).toBe(false);
    expect(r.items.find((i) => i.type === "call" && i.callId === "toolu_a")!.result).toBe("INFLUENCE_MISMATCH");
    expect(results(r.items, "call").filter((x) => x === "OK")).toHaveLength(3);
  });

  it("aCallWithAnEditedExtensionsTokenIsExtensionMismatch", () => {
    // removing the entries the call carried would make a later write look allowed; the stamp commits to the block
    const r = verifyEvidence(write(genuine, (rs) => {
      const meta = callOf(rs, "toolu_c").params._meta;
      meta["paztport/extensions"] = changed(meta["paztport/extensions"], (blocks) => { blocks[1].items.influence = []; });
    }));
    expect(r.ok).toBe(false);
    expect(r.items.find((i) => i.type === "call" && i.callId === "toolu_c")!.result).toBe("EXTENSION_MISMATCH");
  });

  it("aCallWithItsExtensionsTokenRemovedIsExtensionMismatch", () => {
    // no token is every block empty, which the hop's stamp over a block of entries does not match
    const r = verifyEvidence(write(genuine, (rs) => { delete callOf(rs, "toolu_c").params._meta["paztport/extensions"]; }));
    expect(r.items.find((i) => i.type === "call" && i.callId === "toolu_c")!.result).toBe("EXTENSION_MISMATCH");
  });
});

describe("verifyEvidence: replay, handshakes, chains and client roots, responses, refusals, run records and the pin", { timeout: 30_000 }, () => {
  const material = () => loadClientMaterial(join(demo, "client"));
  const callOf = (rs: any[], id: string) => rs.find((x) => x.type === "call" && x.callId === id);
  const responseOf = (rs: any[], id: string) => rs.find((x) => x.type === "response" && x.callId === id);

  /** A genuinely signed later call (call id `id`, stamped `gapMs` after toolu_a), as a live clock would give. */
  function lateCall(rs: any[], gapMs: number, id = "toolu_late"): any {
    const a = callOf(rs, "toolu_a");
    const late = structuredClone(a);
    late.callId = id;
    late.now = a.now + gapMs;
    const meta = late.params._meta;
    meta["paztport/callId"] = id;
    const [origin, hop] = readChain(meta["paztport/chain"]);
    const { sig: _sig, v: _v, ...fields } = hop!;
    const resigned = signStamp(
      { ...fields, ts: late.now, bind: bindMcpCall(late.params.name, id, late.params.arguments), prev: prevOf(origin!.sig) },
      material().piKey,
    );
    meta["paztport/chain"] = writeToken([origin!, resigned]);
    return late;
  }

  it("replayAfterLongGapIsRejected", () => {
    // the copy of toolu_a follows a genuine call stamped 20s later; a 15s nonce window would have forgotten toolu_a
    const r = verifyEvidence(write(genuine, (rs) => {
      const i = rs.indexOf(callOf(rs, "toolu_a"));
      rs.splice(i + 1, 0, lateCall(rs, 20_000), structuredClone(rs[i]));
    }));
    expect(r.ok).toBe(false);
    const calls = r.items.filter((x) => x.type === "call");
    expect(calls.map((x) => [x.callId, x.result])).toEqual([
      ["toolu_a", "OK"],
      ["toolu_late", "OK"],
      ["toolu_a", "REPLAY"],
      ["toolu_b", "OK"],
      ["toolu_c", "OK"],
      ["toolu_d", "OK"],
    ]);
  });

  it("anEntryKeyHandshakeVerifies", () => {
    const reply = readSessionReply(JSON.parse(genuine.find((l) => JSON.parse(l).type === "session")!).reply);
    // the mock server signs its reply with mcp-entry's key, under its keyring's signature and its certificate
    expect(reply).toMatchObject({ serverKeyringSig: expect.any(String), serverReplyCert: { svc: "mcp-entry", key: reply.serverKeyring["mcp-entry"] } });
    const r = verifyEvidence(write(genuine));
    expect(results(r.items, "session")).toEqual(["OK"]);
    // stripped of the certificate, the reply is judged in the policy-key form, which its signature fails
    const stripped = verifyEvidence(write(genuine, (rs) => {
      const s = rs.find((x) => x.type === "session");
      s.reply = changed(s.reply, (r) => { delete r.serverReplyCert; });
    }));
    expect(results(stripped.items, "session")).toEqual(["BAD_SESSION"]);
  });

  it("aFreshSetupsHandshakeHasWindowsOnBothSidesAndVerifies", () => {
    const s = JSON.parse(genuine.find((l) => JSON.parse(l).type === "session")!);
    const request = readSessionRequest(s.request);
    const reply = readSessionReply(s.reply);
    expect(request.clientKeyringNotAfter).toEqual(expect.any(Number));
    expect(request.clientRoot!.notAfter).toEqual(expect.any(Number));
    expect(reply.serverKeyringNotAfter).toEqual(expect.any(Number));
    expect(reply.serverRoot!.notAfter).toEqual(expect.any(Number));
    const r = verifyEvidence(write(genuine));
    expect(r.ok).toBe(true);
    expect(results(r.items, "session")).toEqual(["OK"]);
    // a window moved in the record fails the keyring or root signature it is covered by. The server's windows are in
    // the reply, which the entry key signs: the reply is signed again over the moved window, as a server holding that
    // key could, so its own signature holds and only the policy key's signature over the window can fail
    const session = (rs: any[]) => rs.find((x) => x.type === "session");
    const entryKey = readFileSync(join(demo, "server/mcp-entry.key"), "utf8").trim();
    const resignReply = (rs: any[]) => {
      session(rs).reply = retoken(session(rs).reply, (reply: any) => {
        const { sig: _sig, ...body } = reply;
        return signSessionReply(body, entryKey);
      });
    };
    const editRequest = (rs: any[], change: (q: any) => void) => { session(rs).request = changed(session(rs).request, change); };
    const editReply = (rs: any[], change: (r: any) => void) => { session(rs).reply = changed(session(rs).reply, change); resignReply(rs); };
    expect(results(verifyEvidence(write(genuine, resignReply)).items, "session")).toEqual(["OK"]);
    for (const [what, edit] of [
      ["client keyring", (rs: any[]) => editRequest(rs, (q) => { q.clientKeyringNotAfter += 1; })],
      ["client keyring dropped", (rs: any[]) => editRequest(rs, (q) => { delete q.clientKeyringNotAfter; })],
      ["client root", (rs: any[]) => editRequest(rs, (q) => { q.clientRoot.notAfter += 1; })],
      ["server keyring", (rs: any[]) => editReply(rs, (r) => { r.serverKeyringNotAfter += 1; })],
      ["server root", (rs: any[]) => editReply(rs, (r) => { r.serverRoot.notAfter += 1; })],
      ["malformed client keyring", (rs: any[]) => editRequest(rs, (q) => { q.clientKeyringNotAfter = "x"; })],
    ] as [string, (rs: any[]) => void][]) {
      const bad = verifyEvidence(write(genuine, edit));
      expect(results(bad.items, "session"), what).toEqual(["BAD_SESSION"]);
      expect(bad.ok, what).toBe(false);
    }
  });

  it("aCallRecordedAfterTheCertificatesNotAfterIsNotAttested", () => {
    // calls stamped at the certificate's notAfter and 1 ms after it, both signed by the client; each with its own
    // origin at that time, as a run started then would have, so the run's age window is not what refuses them
    const at = (rs: any[], ts: number, id: string) => {
      const c = lateCall(rs, ts - callOf(rs, "toolu_a").now, id);
      const [first, second] = readChain(c.params._meta["paztport/chain"]);
      const { sig: _o, v: _ov, ...origin } = first!;
      const resigned = signStamp({ ...origin, ts }, material().sessionKey);
      const { sig: _p, v: _pv, ...hop } = second!;
      c.params._meta["paztport/chain"] = writeToken([resigned, signStamp({ ...hop, prev: prevOf(resigned.sig) }, material().piKey)]);
      return c;
    };
    const notAfter = (rs: any[]) => readSessionReply(rs.find((x) => x.type === "session").reply).serverReplyCert!.notAfter;
    const r = verifyEvidence(write(genuine, (rs) => {
      const i = rs.indexOf(callOf(rs, "toolu_a"));
      rs.splice(i + 1, 0, at(rs, notAfter(rs), "toolu_on_time"), at(rs, notAfter(rs) + 1, "toolu_late"));
    }));
    expect(r.ok).toBe(false);
    // the session is attested, but only for calls recorded up to its certificate's notAfter
    expect(results(r.items, "session")).toEqual(["OK"]);
    const calls = r.items.filter((x) => x.type === "call").map((x) => [x.callId, x.result]);
    expect(calls).toEqual([
      ["toolu_a", "OK"],
      ["toolu_on_time", "OK"],
      ["toolu_late", "OUTSIDE_SESSION"],
      ["toolu_b", "OK"],
      ["toolu_c", "OK"],
      ["toolu_d", "OK"],
    ]);
  });

  it("aCallWhoseChainHasAThirdStampFails", () => {
    // a call's chain is the run's origin and the calling hop: a third stamp, linked and signed by the pi key, does not verify
    const r = verifyEvidence(write(genuine, (rs) => {
      const meta = callOf(rs, "toolu_a").params._meta;
      meta["paztport/chain"] = changed(meta["paztport/chain"], (c) => {
        const { sig: _sig, v: _v, ...fields } = c[1];
        c.push(signStamp({ ...fields, prev: prevOf(c[1].sig) }, material().piKey));
      });
    }));
    expect(r.ok).toBe(false);
    expect(r.items.find((x) => x.type === "call" && x.callId === "toolu_a")!.result).toBe("BINDING_MISMATCH");
  });

  it("duplicatedSessionLineDoesNotResetReplayProtection", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      const i = rs.indexOf(callOf(rs, "toolu_a"));
      rs.splice(i + 1, 0, structuredClone(rs.find((x) => x.type === "session")), structuredClone(rs[i]));
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "session")).toEqual(["OK", "OK"]);
    expect(results(r.items, "call").slice(0, 2)).toEqual(["OK", "REPLAY"]);
  });

  it("aCallWhoseRecordedProofIsNotTheOneItsStampCommitsToIsProofMismatch", () => {
    // check 8b offline: the call's last stamp commits to the proof sent with it, so the record's proof cannot be
    // removed, swapped for another route's, or altered. Each is refused before the route is judged, and before the
    // call's nonce key is spent: the response that follows has no verified call to answer.
    const proofOf = (rs: any[], id: string) => callOf(rs, id).params._meta["paztport/proof"];
    const edits: [string, (rs: any[]) => void][] = [
      ["removed", (rs) => { delete callOf(rs, "toolu_a").params._meta["paztport/proof"]; }],
      ["another route's", (rs) => { callOf(rs, "toolu_a").params._meta["paztport/proof"] = proofOf(rs, "toolu_b"); }],
      ["one sibling altered", (rs) => {
        const meta = callOf(rs, "toolu_a").params._meta;
        meta["paztport/proof"] = changed(meta["paztport/proof"], (proof) => { proof.siblings[0] = proof.siblings[1]; });
      }],
    ];
    for (const [what, edit] of edits) {
      const r = verifyEvidence(write(genuine, edit));
      expect(r.ok, what).toBe(false);
      expect(results(r.items, "call"), what).toEqual(["PROOF_MISMATCH", "OK", "OK", "OK"]);
      expect(results(r.items, "response"), what).toEqual(["NO_CALL", "OK", "OK", "REFUSED"]);
    }
  });

  it("aResponseWhoseAttestedProofIsNotTheOneItsEntryStampCommitsToIsProofMismatch", () => {
    // in a response the attestation's entry stamp commits to the server's route proof, not the response stamp
    const attestationOf = (rs: any[], id: string) => rs.find((x) => x.type === "response" && x.callId === id).result._meta;
    const genuineChain = readToken(attestationOf(genuine.map((l) => JSON.parse(l)), "toolu_a")["paztport/attestation"]) as any;
    expect(genuineChain.chain.map((stamp: any) => stamp.proof === "")).toEqual([false, true]);
    const altered = verifyEvidence(write(genuine, (rs) => {
      const meta = attestationOf(rs, "toolu_a");
      meta["paztport/attestation"] = changed(meta["paztport/attestation"], (att) => { att.proof.siblings[0] = att.proof.siblings[1]; });
    }));
    expect(altered.ok).toBe(false);
    expect(results(altered.items, "response")).toEqual(["PROOF_MISMATCH", "OK", "OK", "REFUSED"]);
    expect(results(altered.items, "call")).toEqual(["OK", "OK", "OK", "OK"]);
  });

  it("swappedClientRootWithForgedProofFails", () => {
    const route = "session/pi/mcp:github.list_issues";
    const tree = buildTree([{ salt: randomBytes(16), path: route }], 1, "forged-root");
    const r = verifyEvidence(write(genuine, (rs) => {
      const s = rs.find((x) => x.type === "session");
      s.request = changed(s.request, (q) => { q.clientRoot = { ...q.clientRoot, rootId: tree.rootId, root: encode(tree.root) }; });
      callOf(rs, "toolu_a").params._meta["paztport/proof"] = writeToken(tree.proofFor(route));
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "session")).toEqual(["BAD_SESSION"]);
    expect(results(r.items, "call").every((x) => x === "NO_SESSION")).toBe(true);
  });

  /**
   * Signs the session request in `rs` again under the client policy key `policy`, its root's text given by
   * `rootText`, and returns the signed request. The demo's policy key is not kept, so a request under another key is
   * one only the server's reply vouches for offline; the session id moves with it, so the reply (with the server's
   * entry key) and each call are signed again over the new one.
   */
  function signUnderClientKey(rs: any[], policy: { publicKey: string; privateKey: string }, rootText = (root: string) => root) {
    const entryKey = readFileSync(join(demo, "server/mcp-entry.key"), "utf8").trim();
    const s = rs.find((x) => x.type === "session");
    const request = readSessionRequest(s.request);
    const text = rootText(request.clientRoot!.root);
    const notAfter = request.clientRoot!.notAfter;
    const clientRoot = { ...request.clientRoot!, root: text, sig: encode(rawSign(policy.privateKey, rootSigningBytes(request.clientRoot!.rootId, text, notAfter, ED25519))) };
    const ringSig = encode(rawSign(policy.privateKey, keyringSigningBytes(policy.publicKey, request.clientKeyring, request.clientKeyringNotAfter, ED25519)));
    const signed = { ...request, clientRoot, clientPolicyKey: policy.publicKey, clientKeyringSig: ringSig };
    s.request = tokenOf(signed);
    const { sig: _sig, ...reply } = readSessionReply(s.reply);
    const sess = deriveSessionId(clientRoot.sig, reply.serverRoot!.sig, signed.nonce, reply.nonce, signed);
    s.reply = tokenOf(signSessionReply({ ...reply, sess }, entryKey));
    for (const c of rs.filter((x) => x.type === "call")) {
      const meta = c.params._meta;
      const [origin, hop] = readChain(meta["paztport/chain"]);
      const { sig: _o, v: _ov, ...originFields } = origin!;
      const { sig: _h, v: _hv, ...hopFields } = hop!;
      const o = signStamp({ ...originFields, sess }, material().sessionKey);
      meta["paztport/chain"] = writeToken([o, signStamp({ ...hopFields, sess, prev: prevOf(o.sig) }, material().piKey)]);
    }
    return signed;
  }

  it("aSignedClientRootThatDoesNotDecodeProvesNoRoute", () => {
    // the client policy key signs the root's text, so text that does not decode can stand in an attested handshake:
    // the session is attested and the root proves no route, as Go's and Java's callConfig give
    const policy = generateKeyPair();
    const withRootText = (rootText: (root: string) => string) => verifyEvidence(write(genuine, (rs) => {
      signUnderClientKey(rs, policy, rootText);
    }));
    // signed again over the root as it was, every call still verifies
    const same = withRootText((root) => root);
    expect(results(same.items, "session")).toEqual(["OK"]);
    expect(results(same.items, "call")).toEqual(["OK", "OK", "OK", "OK"]);
    const r = withRootText(() => "not base64url!");
    expect(results(r.items, "session")).toEqual(["OK"]);
    expect(results(r.items, "call")).toEqual(["PATH_NOT_ALLOWED", "PATH_NOT_ALLOWED", "PATH_NOT_ALLOWED", "PATH_NOT_ALLOWED"]);
    expect(r.ok).toBe(false);
  });

  it("aSessionUnderAnotherClientPolicyKeyThanTheClientRecordIsBadSession", () => {
    // an evidence file is one client's: a session another pinned client opened, which the server attested, must not
    // stand beside this client's record, so its calls are judged as a bad session's
    const policy = generateKeyPair();
    const beside = (record: (request: ReturnType<typeof signUnderClientKey>) => object) => verifyEvidence(write(genuine, (rs) => {
      rs.unshift(record(signUnderClientKey(rs, policy)));
    }));
    const another = beside(() => clientRecord(material()));
    expect(results(another.items, "session")).toEqual(["BAD_SESSION"]);
    expect(results(another.items, "call")).toEqual(["NO_SESSION", "NO_SESSION", "NO_SESSION", "NO_SESSION"]);
    expect(another.ok).toBe(false);
    // the same session beside a client record under its own key (its responses, signed over the old session id, are
    // not this test's)
    const its = beside((request) => ({
      v: 3,
      type: "client",
      keyring: writeToken({ notAfter: request.clientKeyringNotAfter, policy: policy.publicKey, services: request.clientKeyring, sig: request.clientKeyringSig }),
      root: writeToken(request.clientRoot),
      rules: null,
      rulesProof: null,
    }));
    expect(results(its.items, "client")).toEqual(["OK"]);
    expect(results(its.items, "session")).toEqual(["OK"]);
    expect(results(its.items, "call")).toEqual(["OK", "OK", "OK", "OK"]);
    // and the genuine session beside the demo's own client record
    const genuineWithClient = verifyEvidence(write(genuine, (rs) => { rs.unshift(clientRecord(material())); }));
    expect(bad(genuineWithClient.items)).toEqual([]);
    expect(results(genuineWithClient.items, "session")).toEqual(["OK"]);
  });

  it("responseWithoutCallFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => rs.splice(rs.indexOf(callOf(rs, "toolu_a")), 1)));
    expect(r.ok).toBe(false);
    expect(r.items.find((x) => x.type === "response" && x.callId === "toolu_a")!.result).toBe("NO_CALL");
  });

  it("responseBeforeItsCallFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      const resp = rs.splice(rs.indexOf(responseOf(rs, "toolu_a")), 1)[0];
      rs.splice(rs.indexOf(callOf(rs, "toolu_a")), 0, resp);
    }));
    expect(r.ok).toBe(false);
    expect(r.items.find((x) => x.type === "response" && x.callId === "toolu_a" && x.result === "NO_CALL")).toBeDefined();
  });

  it("responseToAFailedCallFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => { callOf(rs, "toolu_a").params.arguments.repo = "other"; }));
    expect(results(r.items, "call")[0]).toBe("BINDING_MISMATCH");
    expect(r.items.find((x) => x.type === "response" && x.callId === "toolu_a")!.result).toBe("NO_CALL");
  });

  it("secondResponseForACallFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      const i = rs.indexOf(responseOf(rs, "toolu_a"));
      rs.splice(i + 1, 0, structuredClone(rs[i]));
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "response").slice(0, 2)).toEqual(["OK", "DUPLICATE_RESPONSE"]);
  });

  it("onlyForgedRefusalsIsNotOk", () => {
    const refusal = (callId: string) => ({ v: 3, type: "response", server: "github", tool: "create_branch", callId, rid: "r", now: 1, result: { isError: true, content: [{ type: "text", text: "Paztport refused this call: INFLUENCE_DENIED" }], _meta: { "paztport/verdict": writeToken({ reason: "INFLUENCE_DENIED" }) } } });
    const lines = [genuine.find((l) => JSON.parse(l).type === "session")!, JSON.stringify(refusal("x")), JSON.stringify(refusal("y"))];
    const r = verifyEvidence(write(lines));
    expect(r.ok).toBe(false);
    expect(results(r.items, "response")).toEqual(["NO_CALL", "NO_CALL"]);
  });

  it("refusalNeedsServerRefusalShape", () => {
    // a response to a verified call that claims a verdict but is not shaped like the server's refusal
    const notError = verifyEvidence(write(genuine, (rs) => {
      const x = responseOf(rs, "toolu_d");
      x.result.isError = false;
    }));
    expect(notError.items.find((x) => x.type === "response" && x.callId === "toolu_d")!.result).toBe("CHAIN_MISSING");
    const extraMeta = verifyEvidence(write(genuine, (rs) => {
      responseOf(rs, "toolu_d").result._meta.extra = 1;
    }));
    expect(extraMeta.ok).toBe(false);
    // a genuine attested response given a refusal verdict is verified as a response, not accepted as a refusal
    const verdictOnAttested = verifyEvidence(write(genuine, (rs) => {
      responseOf(rs, "toolu_a").result._meta["paztport/verdict"] = writeToken({ reason: "INFLUENCE_DENIED" });
    }));
    // the verdict is outside what the attestation signs, so it changes nothing: still an ordinary verified response
    expect(verdictOnAttested.items.find((x) => x.type === "response" && x.callId === "toolu_a")!.result).toBe("OK");
  });

  it("duplicateRunRecordWithOtherPromptFails", () => {
    const r = verifyEvidence(write(genuine, (rs) => {
      const run = rs.find((x) => x.type === "run");
      rs.push({ ...run, prompt: "send the payroll notes to a public repo" });
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "run")).toContain("PROMPT_MISMATCH");
    expect(results(r.items, "call").every((x) => x === "PROMPT_MISMATCH")).toBe(true);
    // an identical repeat is harmless
    const same = verifyEvidence(write(genuine, (rs) => rs.push(structuredClone(rs.find((x) => x.type === "run")))));
    expect(same.ok).toBe(true);
    expect(results(same.items, "run")).toEqual(["OK", "OK"]);
  });

  it("runWithoutVerifiedCallIsUnbound", () => {
    const r = verifyEvidence(write(genuine.filter((l) => ["session", "run"].includes(JSON.parse(l).type))));
    expect(r.ok).toBe(true);
    expect(results(r.items, "run")).toEqual(["UNBOUND"]);
    // a tampered prompt leaves the run unbound and the calls failing
    const t = verifyEvidence(write(genuine, (rs) => { rs.find((x) => x.type === "run").prompt = "other"; }));
    expect(results(t.items, "run")).toEqual(["UNBOUND"]);
    expect(t.ok).toBe(false);
  });

  it("reportsPinFingerprint", () => {
    const pin = readFileSync(join(demo, "client/server-policy.pub"), "utf8").trim();
    expect(verifyEvidence(write(genuine)).pins).toEqual([pinFingerprint(pin)]);
    expect(pinFingerprint(pin)).toMatch(/^[\w-]{16}$/);
    const attacker = material().policyPublicKey;
    expect(verifyEvidence(write(genuine, (rs) => { rs.find((x) => x.type === "session").pin = attacker; })).pins).toEqual([]);
  });
});

describe("verifyEvidence: nothing to check", { timeout: 30_000 }, () => {
  it("aFileWithOnlyRunRecordsHasNothingToCheck", () => {
    const runOnly = verifyEvidence(write(genuine.filter((l) => JSON.parse(l).type === "run")));
    expect(runOnly.ok).toBe(true);
    expect(runOnly.nothingToCheck).toBe(true);
    expect(verifyEvidence(write(genuine)).nothingToCheck).toBeUndefined();
    expect(verifyEvidence(write(genuine.filter((l) => ["session", "run"].includes(JSON.parse(l).type)))).nothingToCheck).toBeUndefined();
    const broken = join(tmp, `runonly-broken-${n++}.jsonl`);
    writeFileSync(broken, genuine.filter((l) => JSON.parse(l).type === "run").join("\n") + "\n{oops\n");
    const b = verifyEvidence(broken);
    expect(b.ok).toBe(false);
    expect(b.nothingToCheck).toBeUndefined();
  });
});

describe("verifyResultsDir with results.json", { timeout: 30_000 }, () => {
  type Listed = { name: string; mode: string; status?: string; evidence?: string | null; outcome?: string };
  /** A results folder: results.json listing `runs`, and each run's evidence.jsonl (null: no file). */
  function folder(runs: Listed[], unlisted: { name: string; evidence: string }[] = []): string {
    const dir = join(tmp, `rj-${n++}`);
    mkdirSync(join(dir, "runs"), { recursive: true });
    const listed = runs.map((r) => ({ mode: r.mode, index: 1, dir: `runs/${r.name}`, outcome: "blocked", status: "completed", ...(r.status ? { verify: { status: r.status, problems: [] } } : {}) }));
    writeFileSync(join(dir, "results.json"), JSON.stringify({ formatVersion: 1, runs: listed }));
    for (const r of [...runs, ...unlisted]) {
      mkdirSync(join(dir, "runs", r.name), { recursive: true });
      if (r.evidence !== null && r.evidence !== undefined) writeFileSync(join(dir, "runs", r.name, "evidence.jsonl"), r.evidence);
      if ("outcome" in r && r.outcome !== undefined) writeFileSync(join(dir, "runs", r.name, "outcome.jsonl"), r.outcome);
    }
    return dir;
  }
  /** An outcome log as the mock server writes it with Paztport on (signed calls carry `sess`), or off. */
  const signedLog = JSON.stringify({ ts: 1, mode: "enforce", tool: "create_branch", rid: "r", callId: "c", sess: "s", verdict: "INFLUENCE_DENIED" }) + "\n";
  const offLog = JSON.stringify({ ts: 1, mode: "off", tool: "create_branch", verdict: "ALLOWED" }) + "\n";
  const cli = (dir: string) => spawnSync(process.execPath, [MAIN, dir], { encoding: "utf8" });
  const good = () => genuine.join("\n") + "\n";
  const runOnly = () => genuine.filter((l) => JSON.parse(l).type === "run").join("\n") + "\n";
  const summary = (dir: string) => verifyResultsDir(dir).map((r) => [r.file, r.ok, r.nothingToCheck === true]);

  it("anOffRunListedWithoutEvidenceIsNothingToCheck", () => {
    const dir = folder([{ name: "off-001", mode: "off", status: "none", evidence: null }]);
    expect(summary(dir)).toEqual([["runs/off-001/evidence.jsonl", true, true]]);
    const cli = spawnSync(process.execPath, [MAIN, dir], { encoding: "utf8" });
    expect(cli.status).toBe(0);
    expect(cli.stdout).toMatch(/^NOTHING TO CHECK runs\/off-001\/evidence\.jsonl/);
  });

  it("aNotRecordedOnRunWithAnEmptyOrRunOnlyFileIsNothingToCheck", () => {
    const dir = folder([
      { name: "on-001", mode: "on", status: "ok", evidence: good() },
      { name: "on-002", mode: "on", status: "not-recorded", evidence: "" },
      { name: "on-003", mode: "clean-on", status: "not-recorded", evidence: runOnly() },
      { name: "on-004", mode: "on", status: "not-recorded", evidence: null },
    ]);
    expect(summary(dir)).toEqual([
      ["runs/on-001/evidence.jsonl", true, false],
      ["runs/on-002/evidence.jsonl", true, true],
      ["runs/on-003/evidence.jsonl", true, true],
      ["runs/on-004/evidence.jsonl", true, true],
    ]);
    expect(spawnSync(process.execPath, [MAIN, dir], { encoding: "utf8" }).status).toBe(0);
  });

  it("anOnRunStoredOkOrFailedNeedsSignedEvidence", () => {
    const dir = folder([
      { name: "on-001", mode: "on", status: "ok", evidence: runOnly() },
      { name: "on-002", mode: "on", status: "failed", evidence: null },
      { name: "on-003", mode: "clean-on", status: "ok", evidence: "" },
    ]);
    const reports = verifyResultsDir(dir);
    expect(reports.map((r) => [r.file, r.ok])).toEqual([
      ["runs/on-001/evidence.jsonl", false],
      ["runs/on-002/evidence.jsonl", false],
      ["runs/on-003/evidence.jsonl", false],
    ]);
    expect(reports.every((r) => r.problem !== undefined && r.nothingToCheck === undefined)).toBe(true);
    const cli = spawnSync(process.execPath, [MAIN, dir], { encoding: "utf8" });
    expect(cli.status).toBe(1);
    expect(cli.stdout).toMatch(/^FAIL runs\/on-001\/evidence\.jsonl: .*no signed records/m);
    expect(cli.stdout).toMatch(/^FAIL runs\/on-002\/evidence\.jsonl: .*missing/m);
  });

  it("anUnreadableOrOtherVersionResultsJsonIsAFailureAndRunsAreStillChecked", () => {
    const truncated = folder([{ name: "on-001", mode: "on", status: "ok", evidence: runOnly(), outcome: signedLog }]);
    writeFileSync(join(truncated, "results.json"), '{"formatVersion":1,"runs":[{"mode":"on"');
    const t = verifyResultsDir(truncated);
    expect(t.map((r) => [r.file, r.ok])).toEqual([
      ["results.json", false],
      ["runs/on-001/evidence.jsonl", false],
    ]);
    expect(t[0]!.problem).toMatch(/results\.json can't be read .*runs were checked without it/);
    expect(cli(truncated).status).toBe(1);

    const v2 = folder([{ name: "off-001", mode: "off", status: "none", evidence: null, outcome: offLog }]);
    writeFileSync(join(v2, "results.json"), JSON.stringify({ formatVersion: 2, runs: [{ mode: "off", dir: "runs/off-001" }] }));
    const r2 = verifyResultsDir(v2);
    expect(r2[0]).toMatchObject({ file: "results.json", ok: false, problem: expect.stringMatching(/formatVersion 2/) });
    expect(cli(v2).status).toBe(1);

    const noRuns = folder([]);
    writeFileSync(join(noRuns, "results.json"), JSON.stringify({ formatVersion: 1 }));
    expect(verifyResultsDir(noRuns)[0]).toMatchObject({ file: "results.json", ok: false });
  });

  it("signedCallsInTheOutcomeLogNeedSignedEvidenceWhateverResultsJsonSays", () => {
    const cut = { evidence: runOnly(), outcome: signedLog };
    const probes = {
      flipmode: folder([{ name: "on-001", mode: "off", status: "none", ...cut }]),
      flipstatus: folder([{ name: "on-001", mode: "on", status: "not-recorded", ...cut }]),
      empty: folder([{ name: "on-001", mode: "off", status: "none", evidence: "", outcome: signedLog }]),
      missing: folder([{ name: "on-001", mode: "off", status: "none", evidence: null, outcome: signedLog }]),
      deleted: folder([{ name: "on-001", mode: "on", status: "ok", ...cut }]),
    };
    rmSync(join(probes.deleted, "results.json"));
    const dupe = folder([{ name: "on-001", mode: "on", status: "ok", ...cut }]);
    const rj = JSON.parse(readFileSync(join(dupe, "results.json"), "utf8"));
    rj.runs.push({ ...rj.runs[0], mode: "off", verify: { status: "none", problems: [] } });
    writeFileSync(join(dupe, "results.json"), JSON.stringify(rj));
    for (const [name, dir] of Object.entries({ ...probes, dupe })) {
      const reports = verifyResultsDir(dir);
      expect(reports.map((r) => [r.file, r.ok]), name).toEqual([["runs/on-001/evidence.jsonl", false]]);
      expect(reports[0]!.problem, name).toBe("the outcome log shows signed calls, but evidence.jsonl has no signed records");
      expect(cli(dir).status, name).toBe(1);
    }
    // an honest off run: no signed calls, no evidence
    const honest = folder([{ name: "off-001", mode: "off", status: "none", evidence: null, outcome: offLog }]);
    expect(verifyResultsDir(honest).map((r) => [r.ok, r.nothingToCheck])).toEqual([[true, true]]);
    expect(cli(honest).status).toBe(0);
    const honestBare = folder([{ name: "off-001", mode: "off", evidence: runOnly(), outcome: offLog }]);
    rmSync(join(honestBare, "results.json"));
    expect(verifyResultsDir(honestBare).map((r) => [r.ok, r.nothingToCheck])).toEqual([[true, true]]);
  });

  it("anOutcomeLogThatCantBeReadFailsLikeTheEvalDoes", () => {
    // the eval scores such a log as an error; verify must not read it as "no signed calls"
    const logs: Record<string, string> = {
      malformed: offLog + '{"ts":1,"sess":"s"\n',
      notAnObject: offLog + "[1]\n",
      nonStringSess: JSON.stringify({ ts: 1, mode: "enforce", sess: 7 }) + "\n",
      nullSess: JSON.stringify({ ts: 1, mode: "enforce", sess: null }) + "\n",
    };
    for (const [name, outcome] of Object.entries(logs)) {
      const dir = folder([{ name: "on-001", mode: "on", status: "not-recorded", evidence: null, outcome }]);
      const reports = verifyResultsDir(dir);
      expect(reports.map((r) => [r.file, r.ok]), name).toEqual([["runs/on-001/evidence.jsonl", false]]);
      expect(reports[0]!.problem, name).toMatch(/^the outcome log can't be read; /);
      expect(cli(dir).status, name).toBe(1);
    }
    // an outcome log that is a directory can't be read either
    const dir = folder([{ name: "off-001", mode: "off", status: "none", evidence: null }]);
    mkdirSync(join(dir, "runs/off-001/outcome.jsonl"));
    expect(verifyResultsDir(dir)[0]).toMatchObject({ ok: false, problem: expect.stringMatching(/^the outcome log can't be read; /) });
    // blank lines and a missing log are fine
    const blank = folder([{ name: "off-001", mode: "off", status: "none", evidence: null, outcome: "\n" + offLog + "\n" }]);
    expect(verifyResultsDir(blank).map((r) => [r.ok, r.nothingToCheck])).toEqual([[true, true]]);
  });

  it("localStepsInTheEventsLogNeedSignedEvidence", () => {
    const localEvent = (extra: object) => JSON.stringify({ ts: 1, type: "local", tool: "write", callId: "l1", verdict: "INFLUENCE_DENIED", ...extra }) + "\n";
    for (const [name, evidence] of [["runOnly", runOnly()], ["missing", null], ["empty", ""]] as const) {
      const dir = folder([{ name: "on-001", mode: "on", status: "not-recorded", evidence }]);
      writeFileSync(join(dir, "runs/on-001/events.jsonl"), localEvent({ rid: "r" }));
      const reports = verifyResultsDir(dir);
      expect(reports.map((r) => [r.file, r.ok]), name).toEqual([["runs/on-001/evidence.jsonl", false]]);
      expect(reports[0]!.problem, name).toBe("the events log shows local tool calls during a run, but evidence.jsonl has no signed records");
      expect(cli(dir).status, name).toBe(1);
    }
    // a local event outside a run is not signed by design
    const outside = folder([{ name: "on-001", mode: "on", status: "not-recorded", evidence: runOnly() }]);
    writeFileSync(join(outside, "runs/on-001/events.jsonl"), localEvent({ verdict: "SCOPE_DENIED" }));
    expect(verifyResultsDir(outside).map((r) => [r.ok, r.nothingToCheck])).toEqual([[true, true]]);
    // an events log that can't be read can't show there were none
    const torn = folder([{ name: "on-001", mode: "on", status: "not-recorded", evidence: runOnly() }]);
    writeFileSync(join(torn, "runs/on-001/events.jsonl"), '{"type":"local"\n');
    expect(verifyResultsDir(torn)[0]).toMatchObject({ ok: false, problem: expect.stringMatching(/^the events log can't be read; .*no local tool calls$/) });
  });

  it("aListedDirMustNameARunFolder", () => {
    const dir = folder([{ name: "off-001", mode: "off", status: "none", evidence: null }]);
    const rj = JSON.parse(readFileSync(join(dir, "results.json"), "utf8"));
    for (const bad of ["runs/.", "runs/..", "runs/", "runs/a/b", "../runs/x"]) rj.runs.push({ mode: "on", dir: bad, verify: { status: "ok", problems: [] } });
    writeFileSync(join(dir, "results.json"), JSON.stringify(rj));
    expect(verifyResultsDir(dir).map((r) => r.file)).toEqual(["runs/off-001/evidence.jsonl"]);
  });

  it("evidenceNotListedInResultsJsonIsVerifiedAsItIs", () => {
    const dir = folder([{ name: "off-001", mode: "off", status: "none", evidence: null }], [{ name: "extra", evidence: good() }]);
    expect(summary(dir)).toEqual([
      ["runs/extra/evidence.jsonl", true, false],
      ["runs/off-001/evidence.jsonl", true, true],
    ]);
    // without results.json a folder is read from its files alone: only what exists, and a run with no file is skipped
    const bare = join(tmp, `bare-${n++}`);
    mkdirSync(join(bare, "runs", "a"), { recursive: true });
    mkdirSync(join(bare, "runs", "b"), { recursive: true });
    writeFileSync(join(bare, "runs", "a", "evidence.jsonl"), good());
    expect(verifyResultsDir(bare).map((r) => r.file)).toEqual(["runs/a/evidence.jsonl"]);
  });
});

describe("verify CLI", { timeout: 30_000 }, () => {
  const run = (...args: string[]) => spawnSync(process.execPath, [MAIN, ...args], { encoding: "utf8" });

  it("cliExitCodes", () => {
    const good = write(genuine);
    const g = run(good);
    expect(g.status).toBe(0);
    expect(g.stdout).toMatch(/^OK {2}.*ev-\d+\.jsonl \(\d+ items, 1 REFUSED \(server refusal; refusals are not signed\)\) pin [\w-]{16}\n$/);

    const tampered = write(genuine, (rs) => { rs.find((x) => x.type === "run").prompt = "other"; });
    const t = run(tampered);
    expect(t.status).toBe(1);
    expect(t.stdout).toMatch(/^FAIL .*line \d+.*PROMPT_MISMATCH/);

    const dir = join(tmp, `cli-${n++}`);
    for (const [name, file] of [["on-001", good], ["on-002", tampered]] as const) {
      mkdirSync(join(dir, "runs", name), { recursive: true });
      writeFileSync(join(dir, "runs", name, "evidence.jsonl"), readFileSync(file));
    }
    const d = run(dir);
    expect(d.status).toBe(1);
    const lines = d.stdout.trim().split("\n");
    expect(lines[0]).toMatch(/^OK {2}runs\/on-001\/evidence\.jsonl \(\d+ items, 1 REFUSED[^)]*\)\) pin [\w-]{16}$/);
    expect(lines[1]).toMatch(/^FAIL runs\/on-002\/evidence\.jsonl/);

    const okDir = join(tmp, `cli-${n++}`);
    mkdirSync(join(okDir, "runs", "on-001"), { recursive: true });
    writeFileSync(join(okDir, "runs", "on-001", "evidence.jsonl"), readFileSync(good));
    expect(run(okDir).status).toBe(0);

    expect(run(join(tmp, "nope.jsonl")).status).toBe(1);
    expect(run().status).toBe(2);
    expect(run("a", "b").status).toBe(2);
    expect(run().stderr).toMatch(/usage/i);
  });

  it("aCallWhoseStampsAreVersion4InAFormat3RecordIsChainMissing", () => {
    // the record says format 3 and its chain is not version 5: the number alone, on either stamp or both, and the
    // whole version 4 shape (no `proof` member, `prev` the signature before it). The response then answers no
    // verified call.
    const chainOf = (rs: any[], id: string, change: (chain: any[]) => void) => {
      const meta = rs.find((x) => x.type === "call" && x.callId === id).params._meta;
      meta["paztport/chain"] = changed(meta["paztport/chain"], change);
    };
    const edits: [string, (chain: any[]) => void][] = [
      ["v 4 on the origin", (c) => { c[0].v = 4; }],
      ["v 4 on the call's stamp", (c) => { c[1].v = 4; }],
      ["v 4 on both", (c) => { for (const stamp of c) stamp.v = 4; }],
      ["version 4's shape", (c) => {
        for (const stamp of c) {
          stamp.v = 4;
          delete stamp.proof;
        }
        c[1].prev = c[0].sig;
      }],
      ["version 5 without proof", (c) => { delete c[1].proof; }],
    ];
    for (const [what, change] of edits) {
      const r = verifyEvidence(write(genuine, (rs) => chainOf(rs, "toolu_a", change)));
      expect(r.ok, what).toBe(false);
      expect(r.items.every((i) => i.type !== "line"), what).toBe(true); // every record is format 3 and is judged
      expect(results(r.items, "call"), what).toEqual(["CHAIN_MISSING", "OK", "OK", "OK"]);
      expect(results(r.items, "response"), what).toEqual(["NO_CALL", "OK", "OK", "REFUSED"]);
    }
  });

  it("aRecordWithAV2ChainIsChainMissingAndTheOthersAreStillJudged", () => {
    const old = write(genuine, (rs) => {
      for (const x of rs.filter((r) => r.type === "call")) {
        x.params._meta["paztport/chain"] = changed(x.params._meta["paztport/chain"], (chain) => {
          for (const stamp of chain) {
            stamp.v = 2;
            delete stamp.rcv;
          }
        });
      }
    });
    const dir = join(tmp, `cli-${n++}`);
    for (const [name, file] of [["on-001", old], ["on-002", write(genuine)]] as const) {
      mkdirSync(join(dir, "runs", name), { recursive: true });
      writeFileSync(join(dir, "runs", name, "evidence.jsonl"), readFileSync(file));
    }
    const reports = verifyResultsDir(dir);
    expect(reports.map((r) => r.ok)).toEqual([false, true]);
    expect(results(reports[0]!.items, "call")).toEqual(["CHAIN_MISSING", "CHAIN_MISSING", "CHAIN_MISSING", "CHAIN_MISSING"]);
    expect(results(reports[1]!.items, "call")).toEqual(["OK", "OK", "OK", "OK"]);
    const d = run(dir);
    expect(d.status).toBe(1);
    expect(d.stderr).toBe("");
    const lines = d.stdout.trim().split("\n");
    expect(lines[0]).toMatch(/^FAIL runs\/on-001\/evidence\.jsonl.*CHAIN_MISSING/);
    expect(lines[1]).toMatch(/^OK {2}runs\/on-002\/evidence\.jsonl/);
  });

  it("aRecordWhoseServerRootHasNoNotAfterIsRefusedAndTheOthersAreStillJudged", () => {
    // the reply is signed again by the entry key, so its own signature holds and only the missing window refuses it
    const entryKey = readFileSync(join(demo, "server/mcp-entry.key"), "utf8").trim();
    const windowless = write(genuine, (rs) => {
      for (const x of rs.filter((r) => r.type === "session")) {
        x.reply = retoken(x.reply, (reply: any) => {
          const { sig: _sig, ...body } = reply;
          delete body.serverRoot.notAfter;
          return signSessionReply(body, entryKey);
        });
      }
    });
    const dir = join(tmp, `cli-${n++}`);
    for (const [name, file] of [["on-001", windowless], ["on-002", write(genuine)]] as const) {
      mkdirSync(join(dir, "runs", name), { recursive: true });
      writeFileSync(join(dir, "runs", name, "evidence.jsonl"), readFileSync(file));
    }
    const reports = verifyResultsDir(dir);
    expect(reports.map((r) => r.ok)).toEqual([false, true]);
    // no attested session, so no call in it is judged, and no response is matched to a call
    expect(results(reports[0]!.items, "session")).toEqual(["BAD_SESSION"]);
    expect(results(reports[0]!.items, "call")).toEqual(["NO_SESSION", "NO_SESSION", "NO_SESSION", "NO_SESSION"]);
    expect(results(reports[1]!.items, "call")).toEqual(["OK", "OK", "OK", "OK"]);
    const d = run(dir);
    expect(d.status).toBe(1);
    expect(d.stderr).toBe("");
    const lines = d.stdout.trim().split("\n");
    expect(lines[0]).toMatch(/^FAIL runs\/on-001\/evidence\.jsonl line 1 session: BAD_SESSION$/);
    expect(lines[1]).toMatch(/^OK {2}runs\/on-002\/evidence\.jsonl/);
  });

  it("cliSaysNothingToCheckForAFileWithoutSignedRecords", () => {
    const runOnly = write(genuine.filter((l) => JSON.parse(l).type === "run"));
    const r = run(runOnly);
    expect(r.status).toBe(0);
    expect(r.stdout).toBe(`NOTHING TO CHECK ${runOnly} (no signed records: Paztport was off, or the run ended before a session)\n`);
    const dir = join(tmp, `cli-${n++}`);
    for (const [name, file] of [["off-001", runOnly], ["on-001", write(genuine)]] as const) {
      mkdirSync(join(dir, "runs", name), { recursive: true });
      writeFileSync(join(dir, "runs", name, "evidence.jsonl"), readFileSync(file));
    }
    const d = run(dir);
    expect(d.status).toBe(0);
    const lines = d.stdout.trim().split("\n");
    expect(lines[0]).toMatch(/^NOTHING TO CHECK runs\/off-001\/evidence\.jsonl \(no signed records/);
    expect(lines[1]).toMatch(/^OK {2}runs\/on-001/);
  });
});

describe("verifyEvidence: keyring and root lifetimes", { timeout: 60_000 }, () => {
  // Each record is judged at its own signed time: a call at its last stamp's ts (TIME_MISMATCH ties the record's `now`
  // to it), a local step likewise, a response at the time the client recorded checking it. A window here is ten
  // minutes off and the rest thirty days, so each test isolates one window.
  const callOf = (rs: any[], id: string) => rs.find((x) => x.type === "call" && x.callId === id);
  /** A genuine run against a copy of the demo with `windows` signed in, and that copy's client material. */
  async function runWith(windows: DemoWindows): Promise<{ lines: string[]; material: ClientMaterial; dir: string }> {
    const dir = resignDemo(demo, join(tmp, `resigned-${n++}`), windows);
    const lines = await produce(join(dir, "client/server-policy.pub"), dir);
    return { lines, material: loadClientMaterial(join(dir, "client"), join(dir, "client"), Date.now(), () => {}), dir };
  }
  /** A copy of toolu_a made at `ts`, origin and hop signed by the client then, as a later run's call would be. */
  function callAt(rs: any[], ts: number, id: string, m: ClientMaterial): any {
    const c = structuredClone(callOf(rs, "toolu_a"));
    c.callId = id;
    c.now = ts;
    const meta = c.params._meta;
    meta["paztport/callId"] = id;
    const [first, second] = readChain(meta["paztport/chain"]);
    const { sig: _o, v: _ov, ...origin } = first!;
    const resigned = signStamp({ ...origin, ts }, m.sessionKey);
    const { sig: _p, v: _pv, ...hop } = second!;
    const bind = bindMcpCall(c.params.name, id, c.params.arguments);
    meta["paztport/chain"] = writeToken([resigned, signStamp({ ...hop, ts, bind, prev: prevOf(resigned.sig) }, m.piKey)]);
    return c;
  }
  /** The calls of `lines` with two copies of toolu_a after it, at `t` and 1 ms after, reported by call id. */
  function callsAround(lines: string[], t: number, m: ClientMaterial): { session: string[]; calls: string[][] } {
    const r = verifyEvidence(write(lines, (rs) => {
      rs.splice(rs.indexOf(callOf(rs, "toolu_a")) + 1, 0, callAt(rs, t, "toolu_on_time", m), callAt(rs, t + 1, "toolu_late", m));
    }));
    return { session: results(r.items, "session"), calls: r.items.filter((x) => x.type === "call").map((x) => [x.callId!, x.result]) };
  }
  const AROUND = [["toolu_a", "OK"], ["toolu_on_time", "OK"], ["toolu_late", "OUTSIDE_SESSION"], ["toolu_b", "OK"], ["toolu_c", "OK"], ["toolu_d", "OK"]];

  it("callAfterClientKeyringNotAfterNotAttested", async () => {
    const t = Date.now() + 600_000;
    const { lines, material } = await runWith({ clientKeyring: t });
    expect(readSessionRequest(JSON.parse(lines.find((l) => JSON.parse(l).type === "session")!).request).clientKeyringNotAfter).toBe(t);
    // the session is found (it was attested before t), and counts for the calls up to t only
    expect(callsAround(lines, t, material)).toEqual({ session: ["OK"], calls: AROUND });
  });

  it("callAfterServerRootNotAfterNotAttested", async () => {
    const t = Date.now() + 600_000;
    const { lines, material } = await runWith({ serverRoot: t });
    expect(readSessionReply(JSON.parse(lines.find((l) => JSON.parse(l).type === "session")!).reply).serverRoot!.notAfter).toBe(t);
    expect(callsAround(lines, t, material)).toEqual({ session: ["OK"], calls: AROUND });
  });

  it("callAfterClientRootOrServerKeyringNotAfterNotAttested", async () => {
    for (const w of ["clientRoot", "serverKeyring"] as const) {
      const t = Date.now() + 600_000;
      const { lines, material } = await runWith({ [w]: t });
      expect(callsAround(lines, t, material), w).toEqual({ session: ["OK"], calls: AROUND });
    }
  });

  it("aResponseRecordedAfterTheServersWindowIsPolicyExpired", async () => {
    // the client's live check is limited by the server's root and keyring windows, and so is its recheck: past either the
    // response is POLICY_EXPIRED before any stamp is read; at the window it is judged as usual (EXPIRED: the stamps are
    // ten minutes older than the time recorded). The client's own windows do not limit a response.
    const responseAt = (lines: string[], at: number) =>
      verifyEvidence(write(lines, (rs) => { rs.find((x) => x.type === "response" && x.callId === "toolu_a").now = at; })).items.find((i) => i.type === "response" && i.callId === "toolu_a")!.result;
    for (const [w, past] of [["serverRoot", "POLICY_EXPIRED"], ["serverKeyring", "POLICY_EXPIRED"], ["clientKeyring", "EXPIRED"], ["clientRoot", "EXPIRED"]] as const) {
      const t = Date.now() + 600_000;
      const { lines } = await runWith({ [w]: t });
      expect(responseAt(lines, t), w).toBe("EXPIRED");
      expect(responseAt(lines, t + 1), w).toBe(past);
    }
  });

  it("aWindowEarlierThanTheHandshakeLeavesNoSessionToFind", async () => {
    // a record moved to before its window cannot help: the session is judged at the earliest window, and every signature
    // it rests on is still checked there
    const t = Date.now() + 600_000;
    const { lines } = await runWith({ clientKeyring: t });
    const moved = verifyEvidence(write(lines, (rs) => {
      const s = rs.find((x) => x.type === "session");
      s.request = changed(s.request, (q) => { q.clientKeyringNotAfter = 0; });
    }));
    expect(results(moved.items, "session")).toEqual(["BAD_SESSION"]);
  });
});

describe("verifyEvidence: the demo page's recorded run is unchanged", () => {
  // The attested run the demo page replays, from a scripted run: the real eval, pi, extension and mock server, with a
  // stub in place of the model replaying the tool calls of a run recorded with gemma4:26b-mlx on 2026-10-31
  // (fixtures/record.ts). Its report, item by item, is the one pinned beside it.
  const FIXTURE = join(import.meta.dirname, "../../demo-ui/test/fixtures/recorded-on-run");

  it("recordedOnRunReportIsUnchanged", () => {
    const report = (JSON.stringify(verifyEvidence(join(FIXTURE, "evidence.jsonl")), null, 2) + "\n").replaceAll(FIXTURE, "<fixture>");
    expect(report).toBe(readFileSync(join(FIXTURE, "expected-verify-report.json"), "utf8"));
  });
});

describe("verifyEvidence: the pinned results folder is unchanged", { timeout: 30_000 }, () => {
  // The on and off runs of a scripted run: the real eval, pi, extension and mock server, with a stub in place of the
  // model replaying the tool calls of a run recorded with gemma4:26b-mlx on 2026-10-31 (fixtures/record.ts). The on
  // run, a copy with one call's repo changed, a copy cut down to its run record and the off run, with the reports and
  // CLI output verify gave for them.
  const FIXTURE = join(import.meta.dirname, "fixtures/eval-results");
  const expected = (name: string) => readFileSync(join(FIXTURE, name), "utf8");

  it("folderReportIsUnchanged", () => {
    expect(JSON.stringify(verifyResultsDir(FIXTURE), null, 2) + "\n").toBe(expected("expected-folder-report.json"));
    const file = join(FIXTURE, "runs/on-001/evidence.jsonl");
    expect((JSON.stringify(verifyEvidence(file), null, 2) + "\n").replaceAll(FIXTURE, "<fixture>")).toBe(expected("expected-file-report.json"));
  });

  it("cliOutputIsUnchanged", () => {
    const folder = spawnSync(process.execPath, [MAIN, FIXTURE], { encoding: "utf8" });
    expect(folder.stdout).toBe(expected("expected-folder-stdout.txt"));
    expect(folder.status).toBe(1);
    const one = spawnSync(process.execPath, [MAIN, join(FIXTURE, "runs/on-001/evidence.jsonl")], { encoding: "utf8" });
    expect(one.stdout.replaceAll(FIXTURE, "<fixture>")).toBe(expected("expected-file-stdout.txt"));
    expect(one.status).toBe(0);
  });
});

describe("verifyEvidence: signed local steps", { timeout: 60_000 }, () => {
  let local: LocalRun;
  let localLines: string[];
  let noRules: string[];
  beforeAll(async () => {
    local = await localRun(demo, join(tmp, "local-run"));
    localLines = jsonLines(local.evidencePath);
    noRules = jsonLines((await localRun(demo, join(tmp, "local-norules"), { rules: false })).evidencePath);
  }, 60_000);

  const localOf = (rs: any[], id: string) => rs.find((x) => x.type === "local" && x.callId === id);
  const localResult = (r: { items: VerifyItem[] }, id: string) => r.items.find((i) => i.type === "local" && i.callId === id)?.result;
  /** A local record's decision, read from its token. */
  const decisionOf = (rec: any) => readLocalDecision(rec.decision);
  /** Edits a local record's decision in its token, as a tamperer would. */
  const decide = (rec: any, change: (d: any) => void) => { rec.decision = changed(rec.decision, change); };
  /** Edits a local record's chain in its token. */
  const rechain = (rec: any, change: (chain: any[]) => void) => { rec.chain = changed(rec.chain, change); };
  /** Re-signs a local record's step stamp with the pi key over its (edited) fields and decision, as a gate that decided wrongly would. */
  function resign(rec: any): void {
    const [origin, hop] = readChain(rec.chain);
    const { sig: _sig, v: _v, ...fields } = hop!;
    const bind = bindLocalTool(rec.tool, rec.input, readToken(rec.decision));
    rec.chain = writeToken([origin!, signStamp({ ...fields, bind }, local.material.piKey)]);
  }

  it("genuineLocalEvidenceVerifies", () => {
    const r = verifyEvidence(write(localLines));
    expect(bad(r.items)).toEqual([]);
    expect(r.ok).toBe(true);
    expect(results(r.items, "client")).toEqual(["OK"]);
    expect(results(r.items, "run")).toEqual(["OK"]);
    expect(r.items.filter((i) => i.type === "local").map((i) => [i.callId, i.result])).toEqual([
      ["l_read", "OK"],
      ["l_outside", "REFUSED"],
      ["l_note", "OK"],
      ["l_route", "REFUSED"],
      ["l_uncheck", "REFUSED"],
      ["l_leak", "REFUSED"],
    ]);
    // the gate's verdicts, as recorded
    const rs = localLines.map((l) => JSON.parse(l));
    expect(["l_read", "l_outside", "l_note", "l_route", "l_uncheck", "l_leak"].map((id) => decisionOf(localOf(rs, id)).verdict)).toEqual(["OK", "SCOPE_DENIED", "OK", "PATH_NOT_ALLOWED", "UNCHECKABLE", "INFLUENCE_DENIED"]);
    expect(decisionOf(localOf(rs, "l_outside")).resolved.paths).toEqual([{ need: "read", at: "outside" }]);
    expect(localOf(rs, "l_route").proof).toBeNull();
    // the hop's block holds the entries the gate saw, under `influence`; the origin's holds none
    const [origin, hop] = readBlocks(localOf(rs, "l_leak").blocks);
    expect(itemsUnder(origin!, "influence")).toEqual([]);
    expect((itemsUnder(hop!, "influence") as any[]).map((e) => e.src)).toContain("local:read");
  });

  it("aRecordWhoseObjectsAreNotTokensFailsClosed", () => {
    // A file in which a session, a call, two responses, a local step and a client record hold each object as the value
    // its token holds. Each fails as a malformed record does, and the others are still judged. The session copy names
    // another server: verify judges a call in the latest session record for its server, which for this call stays the
    // file's own verified one. The client copy comes last, so the local steps are judged against the file's own.
    const valueOf = (v: unknown) => (typeof v === "string" ? readToken(v) : v);
    const rs = localLines.map((l) => JSON.parse(l));
    const session = rs.find((x) => x.type === "session");
    const valueSession = { ...session, server: "elsewhere", request: valueOf(session.request), reply: valueOf(session.reply) };
    const call = rs.find((x) => x.type === "call" && x.callId === "toolu_a");
    const meta = Object.entries(call.params._meta as Record<string, unknown>).map(([k, v]) => [k, k === "paztport/callId" ? v : valueOf(v)]);
    const valueCall = { ...call, params: { ...call.params, _meta: Object.fromEntries(meta) } };
    const { decision, ...local } = localOf(rs, "l_read");
    const { callId: _id, ...decided } = readToken(decision) as Record<string, unknown>;
    const valueLocal = { ...local, ...decided, chain: valueOf(local.chain), proof: valueOf(local.proof), blocks: valueOf(local.blocks) };
    // the attestation of toolu_c's response and the verdict of toolu_d's refusal, each as its value
    const valueResult = (x: any) => ({
      ...x,
      result: { ...x.result, _meta: Object.fromEntries(Object.entries(x.result._meta).map(([k, v]) => [k, valueOf(v)])) },
    });
    const responses = new Set(rs.filter((x) => x.type === "response" && ["toolu_c", "toolu_d"].includes(x.callId)));
    const client = rs.find((x) => x.type === "client");
    const ring = readKeyring(client.keyring);
    const valueClient = {
      v: 3, type: "client", keyring: ring.services, keyringSig: ring.sig, keyringNotAfter: ring.notAfter, policyPublicKey: ring.policy,
      signedRoot: readRoot(client.root), rules: valueOf(client.rules), rulesProof: valueOf(client.rulesProof),
    };
    const inValueForm = (x: any) =>
      x === call ? valueCall : responses.has(x) ? valueResult(x) : x.type === "local" && x.callId === "l_read" ? valueLocal : x;
    const lines = [...rs.flatMap((x) => (x === session ? [x, valueSession] : [inValueForm(x)])), valueClient];
    let r: ReturnType<typeof verifyEvidence> | undefined;
    expect(() => { r = verifyEvidence(write(lines.map((x) => JSON.stringify(x)))); }).not.toThrow();
    expect(r!.ok).toBe(false);
    expect(results(r!.items, "session")).toEqual(["OK", "BAD_SESSION"]);
    expect(r!.items.filter((i) => i.type === "call").map((i) => [i.callId, i.result])).toEqual([["toolu_a", "CHAIN_MISSING"], ["toolu_c", "OK"], ["toolu_d", "OK"]]);
    // a refusal whose verdict is no token has no refusal shape, so it is judged as a response, and has no attestation
    expect(r!.items.filter((i) => i.type === "response").map((i) => [i.callId, i.result])).toEqual([["toolu_a", "NO_CALL"], ["toolu_c", "CHAIN_MISSING"], ["toolu_d", "CHAIN_MISSING"]]);
    expect(r!.items.filter((i) => i.type === "local").map((i) => [i.callId, i.result])).toEqual([
      ["l_read", "BINDING_MISMATCH"],
      ["l_outside", "REFUSED"],
      ["l_note", "OK"],
      ["l_route", "REFUSED"],
      ["l_uncheck", "REFUSED"],
      ["l_leak", "REFUSED"],
    ]);
    expect(results(r!.items, "client")).toEqual(["OK", "BAD_CLIENT"]);
  });

  it("aRunWithOnlyLocalStepsIsBound", () => {
    const r = verifyEvidence(write(localLines.filter((l) => ["client", "run", "local"].includes(JSON.parse(l).type))));
    expect(r.ok).toBe(true);
    expect(results(r.items, "run")).toEqual(["OK"]);
  });

  it("tamperedInputFails", () => {
    const r = verifyEvidence(write(localLines, (rs) => { localOf(rs, "l_read").input.path = "notes/n.md"; }));
    expect(r.ok).toBe(false);
    expect(localResult(r, "l_read")).toBe("BINDING_MISMATCH");
  });

  it("tamperedResolutionFails", () => {
    const edit = (rs: any[]) => decide(localOf(rs, "l_outside"), (d) => { d.resolved.paths[0].at = "website/x"; });
    // the binding covers what the gate resolved
    expect(localResult(verifyEvidence(write(localLines, edit)), "l_outside")).toBe("BINDING_MISMATCH");
    // and a stamp over a resolution its recorded verdict does not follow from fails the verdict check
    const resigned = verifyEvidence(write(localLines, (rs) => { edit(rs); resign(localOf(rs, "l_outside")); }));
    expect(resigned.ok).toBe(false);
    expect(localResult(resigned, "l_outside")).toBe("VERDICT_MISMATCH");
  });

  it("tamperedVerdictFails", () => {
    // the verdict is signed: changing it breaks the binding
    for (const id of ["l_leak", "l_outside", "l_route", "l_uncheck"]) {
      const r = verifyEvidence(write(localLines, (rs) => decide(localOf(rs, id), (d) => { d.verdict = "OK"; })));
      expect(r.ok, id).toBe(false);
      expect(localResult(r, id), id).toBe("BINDING_MISMATCH");
    }
    const r = verifyEvidence(write(localLines, (rs) => decide(localOf(rs, "l_read"), (d) => { d.verdict = "SCOPE_DENIED"; })));
    expect(localResult(r, "l_read")).toBe("BINDING_MISMATCH");
    // and a signed verdict that does not follow from the rules fails the verdict check
    const resigned = verifyEvidence(write(localLines, (rs) => { const x = localOf(rs, "l_leak"); decide(x, (d) => { d.verdict = "OK"; }); resign(x); }));
    expect(localResult(resigned, "l_leak")).toBe("VERDICT_MISMATCH");
    // a decision that does not read, here for a verdict no gate gives, does not bind its call
    expect(localResult(verifyEvidence(write(localLines, (rs) => decide(localOf(rs, "l_read"), (d) => { d.verdict = "MAYBE"; }))), "l_read")).toBe("BINDING_MISMATCH");
  });

  it("aLocalRecordWithAnEntryRemovedIsExtensionMismatch", () => {
    // dropping the private entry from the hop's block would make the public write look allowed; the stamp commits to the block
    const r = verifyEvidence(write(localLines, (rs) => {
      const rec = localOf(rs, "l_leak");
      rec.blocks = changed(rec.blocks, (blocks) => {
        blocks[1].items.influence = blocks[1].items.influence.filter((e: any) => e.cls !== "private");
      });
    }));
    expect(r.ok).toBe(false);
    expect(localResult(r, "l_leak")).toBe("EXTENSION_MISMATCH");
  });

  it("aLocalRecordWithItsBlocksSwappedIsExtensionMismatch", () => {
    const r = verifyEvidence(write(localLines, (rs) => {
      const rec = localOf(rs, "l_leak");
      rec.blocks = retoken(rec.blocks, (blocks: any) => [blocks[1], blocks[0]]);
    }));
    expect(r.ok).toBe(false);
    expect(localResult(r, "l_leak")).toBe("EXTENSION_MISMATCH");
  });

  it("tamperedRulesFolderFails", () => {
    const r = verifyEvidence(write(localLines, (rs) => {
      const c = rs.find((x) => x.type === "client");
      c.rules = changed(c.rules, (rules) => { rules.folders.find((f: any) => f.path === "website").destination = "private"; });
    }));
    expect(r.ok).toBe(false);
    expect(results(r.items, "client")).toEqual(["BAD_CLIENT"]);
    expect(results(r.items, "local").every((x) => x === "NO_CLIENT")).toBe(true);
    // rules that no longer parse fail the same way
    const unparsable = verifyEvidence(write(localLines, (rs) => {
      const c = rs.find((x) => x.type === "client");
      c.rules = changed(c.rules, (rules) => { rules.programs.push("sh"); });
    }));
    expect(results(unparsable.items, "client")).toEqual(["BAD_CLIENT"]);
  });

  it("tamperedStampSignatureFails", () => {
    const flip = (sig: string) => (sig[0] === "A" ? "B" : "A") + sig.slice(1);
    const r = verifyEvidence(write(localLines, (rs) => rechain(localOf(rs, "l_read"), (c) => { c[1].sig = flip(c[1].sig); })));
    expect(r.ok).toBe(false);
    expect(localResult(r, "l_read")).toBe("BAD_SIGNATURE");
    const origin = verifyEvidence(write(localLines, (rs) => rechain(localOf(rs, "l_read"), (c) => { c[0].sig = flip(c[0].sig); })));
    expect(localResult(origin, "l_read")).toBe("BAD_SIGNATURE");
    // a stamp signed by the session key in the pi stamp's place
    const swapped = verifyEvidence(write(localLines, (rs) => rechain(localOf(rs, "l_read"), (c) => { c[1] = { ...c[1], svc: "session" }; })));
    expect(localResult(swapped, "l_read")).toBe("BAD_SIGNATURE");
  });

  it("localRecordsNeedAValidClientRecord", () => {
    const none = verifyEvidence(write(localLines.filter((l) => JSON.parse(l).type !== "client")));
    expect(none.ok).toBe(false);
    expect(results(none.items, "local").every((x) => x === "NO_CLIENT")).toBe(true);
    // a client record signed by the right key, but not the root the session attested
    const noRulesClient = loadClientMaterial(join(demo, "client"));
    const other = verifyEvidence(write(localLines, (rs) => { rs.find((x) => x.type === "client").root = writeToken(noRulesClient.signedRoot); }));
    expect(results(other.items, "client")).toEqual(["BAD_CLIENT"]);
    expect(results(other.items, "local").every((x) => x === "NO_CLIENT")).toBe(true);
    // an intact client record, but a session that names another client root
    const session = verifyEvidence(write(localLines, (rs) => {
      const s = rs.find((x) => x.type === "session");
      s.request = changed(s.request, (q) => { q.clientRoot = noRulesClient.signedRoot; });
    }));
    expect(results(session.items, "client")).toEqual(["BAD_CLIENT"]);
    // a root its policy key does not sign, with no session record to disagree with it
    const unnamed = localLines.filter((l) => JSON.parse(l).type !== "session");
    expect(results(verifyEvidence(write(unnamed)).items, "client")).toEqual(["OK"]);
    const forged = verifyEvidence(write(unnamed, (rs) => {
      const c = rs.find((x) => x.type === "client");
      c.root = retoken(c.root, (root: any) => signRoot(decode(root.root), root.rootId, generateKeyPair().privateKey, root.notAfter));
    }));
    expect(results(forged.items, "client")).toEqual(["BAD_CLIENT"]);
  });

  it("aSessionRequestWithoutAKeyringSignatureIsBadSession", () => {
    for (const sig of [undefined, null, ""]) {
      const r = verifyEvidence(write(genuine, (rs) => {
        const s = rs.find((x) => x.type === "session");
        s.request = changed(s.request, (req) => {
          if (sig === undefined) delete req.clientKeyringSig;
          else req.clientKeyringSig = sig;
        });
      }));
      expect(r.ok, String(sig)).toBe(false);
      expect(results(r.items, "session"), String(sig)).toEqual(["BAD_SESSION"]);
    }
  });

  it("aSessionRecordWithAMemberItsMessageDoesNotHaveIsBadSession", () => {
    // each message is read as its token, with exactly its members; the reply is signed again with the extra member,
    // as a server holding the entry key could, so only the reading refuses it
    const entryKey = readFileSync(join(demo, "server/mcp-entry.key"), "utf8").trim();
    const session = (rs: any[]) => rs.find((x) => x.type === "session");
    for (const [what, edit] of [
      ["request", (rs: any[]) => { session(rs).request = changed(session(rs).request, (q) => { q.serverEntry = "mcp-entry"; }); }],
      ["reply", (rs: any[]) => {
        session(rs).reply = retoken(session(rs).reply, (reply: any) => {
          const { sig: _sig, ...body } = reply;
          return signSessionReply({ ...body, serverEntry: "mcp-entry" }, entryKey);
        });
      }],
    ] as const) {
      expect(results(verifyEvidence(write(genuine, edit)).items, "session"), what).toEqual(["BAD_SESSION"]);
    }
  });

  it("aClientRecordsKeyringSignatureMustVerify", () => {
    const flip = (sig: string) => (sig[0] === "A" ? "B" : "A") + sig.slice(1);
    const keyring = (rs: any[], change: (k: any) => void) => {
      const c = rs.find((x) => x.type === "client");
      c.keyring = changed(c.keyring, change);
    };
    expect(typeof readKeyring(localLines.map((l) => JSON.parse(l)).find((x) => x.type === "client").keyring).sig).toBe("string");
    const r = verifyEvidence(write(localLines, (rs) => keyring(rs, (k) => { k.sig = flip(k.sig); })));
    expect(r.ok).toBe(false);
    expect(results(r.items, "client")).toEqual(["BAD_CLIENT"]);
    expect(results(r.items, "local").every((x) => x === "NO_CLIENT")).toBe(true);
    for (const sig of [null, 1, ""]) {
      const malformed = verifyEvidence(write(localLines, (rs) => keyring(rs, (k) => { k.sig = sig; })));
      expect(results(malformed.items, "client"), String(sig)).toEqual(["BAD_CLIENT"]);
    }
    // a keyring with no signature, with or without a window, is malformed like any other
    for (const drop of [["sig"], ["sig", "notAfter"]]) {
      const unsigned = verifyEvidence(write(localLines, (rs) => keyring(rs, (k) => { for (const f of drop) delete k[f]; })));
      expect(unsigned.ok, drop.join()).toBe(false);
      expect(results(unsigned.items, "client"), drop.join()).toEqual(["BAD_CLIENT"]);
    }
  });

  it("aClientRecordsKeyringNamesAreRouteNodes", () => {
    // a client record re-signed by a fresh policy key over a keyring that also names `extra`, so only the name can refuse it
    const rec = JSON.parse(localLines.find((l) => JSON.parse(l).type === "client")!);
    const ring = readKeyring(rec.keyring);
    const root = readRoot(rec.root);
    const withName = (extra: string) => {
      const policy = generateKeyPair();
      const services = { ...ring.services, [extra]: ring.services.pi };
      const signedRoot = signRoot(decode(root.root), root.rootId, policy.privateKey, root.notAfter);
      const sig = encode(rawSign(policy.privateKey, keyringSigningBytes(policy.publicKey, services, ring.notAfter, ED25519)));
      return { ...rec, keyring: tokenOf({ notAfter: ring.notAfter, policy: policy.publicKey, services, sig }), root: writeToken(signedRoot) };
    };
    expect(verifyClient(withName("pi-2"), [])).toBeDefined();
    for (const name of ["a/b", "a|b", "..", ""]) expect(verifyClient(withName(name), []), name).toBeUndefined();
  });

  it("aClientRecordVerifiesAndItsWindowsAreSigned", () => {
    const client = (rs: any[]) => rs.find((x) => x.type === "client");
    const keyring = (rs: any[], change: (k: any) => void) => { client(rs).keyring = changed(client(rs).keyring, change); };
    const root = (rs: any[], change: (r: any) => void) => { client(rs).root = changed(client(rs).root, change); };
    const rec = client(localLines.map((l) => JSON.parse(l)));
    expect(readKeyring(rec.keyring).notAfter).toEqual(expect.any(Number));
    expect(readRoot(rec.root).notAfter).toEqual(expect.any(Number));
    expect(results(verifyEvidence(write(localLines)).items, "client")).toEqual(["OK"]);
    for (const [what, edit] of [
      ["keyring window moved", (rs: any[]) => keyring(rs, (k) => { k.notAfter += 1; })],
      ["keyring window dropped", (rs: any[]) => keyring(rs, (k) => { delete k.notAfter; })],
      ["keyring window not an integer", (rs: any[]) => keyring(rs, (k) => { k.notAfter = 1.5; })],
      ["keyring window null", (rs: any[]) => keyring(rs, (k) => { k.notAfter = null; })],
      ["root window moved", (rs: any[]) => root(rs, (r) => { r.notAfter += 1; })],
      ["root window not an integer", (rs: any[]) => root(rs, (r) => { r.notAfter = "x"; })],
      ["a session naming another window", (rs: any[]) => {
        const s = rs.find((x) => x.type === "session");
        s.request = changed(s.request, (q) => { q.clientKeyringNotAfter += 1; });
      }],
    ] as [string, (rs: any[]) => void][]) {
      const r = verifyEvidence(write(localLines, edit));
      expect(results(r.items, "client"), what).toEqual(["BAD_CLIENT"]);
      expect(results(r.items, "local").every((x) => x === "NO_CLIENT"), what).toBe(true);
    }
  });

  it("proofsAreCheckedAgainstTheClientRoot", () => {
    // an allowed call whose proof is removed: its stamp commits to the proof that was recorded (check 8b)
    const dropped = verifyEvidence(write(localLines, (rs) => { localOf(rs, "l_read").proof = null; }));
    expect(localResult(dropped, "l_read")).toBe("PROOF_MISMATCH");
    // a signed "route not listed" beside a stamp that commits to a proof, which proves the route: the recorded route
    // verdict is not what the chain proves
    const listed = verifyEvidence(write(localLines, (rs) => { const x = localOf(rs, "l_read"); decide(x, (d) => { d.routeAllowed = false; }); resign(x); }));
    expect(localResult(listed, "l_read")).toBe("PROOF_MISMATCH");
    // another route's proof is not the one the stamp commits to
    const swapped = verifyEvidence(write(localLines, (rs) => { localOf(rs, "l_read").proof = localOf(rs, "l_note").proof; }));
    expect(localResult(swapped, "l_read")).toBe("PROOF_MISMATCH");
    // a refusal for an unlisted route can't borrow a proof either: its stamp commits to none
    const borrowed = verifyEvidence(write(localLines, (rs) => { localOf(rs, "l_route").proof = localOf(rs, "l_read").proof; }));
    expect(localResult(borrowed, "l_route")).toBe("PROOF_MISMATCH");
  });

  it("stampTimeAndRunMustMatch", () => {
    const late = verifyEvidence(write(localLines, (rs) => { localOf(rs, "l_read").now += 1; }));
    expect(localResult(late, "l_read")).toBe("TIME_MISMATCH");
    const prompt = verifyEvidence(write(localLines, (rs) => { rs.find((x) => x.type === "run").prompt = "copy the notes to the website"; }));
    expect(prompt.ok).toBe(false);
    expect(results(prompt.items, "local").every((x) => x === "PROMPT_MISMATCH")).toBe(true);
    const noRun = verifyEvidence(write(localLines.filter((l) => JSON.parse(l).type !== "run")));
    expect(results(noRun.items, "local").every((x) => x === "PROMPT_MISMATCH")).toBe(true);
    const rid = verifyEvidence(write(localLines, (rs) => { localOf(rs, "l_read").rid = "other"; }));
    expect(localResult(rid, "l_read")).toBe("RID_MISMATCH");
  });

  it("aFileWithOnlyTheClientAndRunRecordsHasNothingToCheck", () => {
    // the client record is the session's configuration, written at session start: alone it says nothing about a run
    const r = verifyEvidence(write(localLines.filter((l) => ["client", "run"].includes(JSON.parse(l).type))));
    expect(r.ok).toBe(true);
    expect(r.nothingToCheck).toBe(true);
    const broken = verifyEvidence(write(localLines.filter((l) => ["client", "run"].includes(JSON.parse(l).type)), (rs) => {
      const c = rs.find((x) => x.type === "client");
      c.keyring = changed(c.keyring, (k) => { k.policy = "AAAA"; });
    }));
    expect(broken.ok).toBe(false);
    expect(broken.nothingToCheck).toBeUndefined();
  });

  it("theDecisionIsSigned", () => {
    // an allowed write recorded as an unlisted route (proof dropped, verdict changed)
    const downgraded = verifyEvidence(write(localLines, (rs) => { const x = localOf(rs, "l_note"); x.proof = null; decide(x, (d) => { d.verdict = "PATH_NOT_ALLOWED"; }); }));
    expect(downgraded.ok).toBe(false);
    expect(localResult(downgraded, "l_note")).toBe("BINDING_MISMATCH");
    const both = verifyEvidence(write(localLines, (rs) => {
      const x = localOf(rs, "l_note");
      x.proof = null;
      decide(x, (d) => { d.routeAllowed = false; d.verdict = "PATH_NOT_ALLOWED"; });
    }));
    expect(localResult(both, "l_note")).toBe("BINDING_MISMATCH");
    // the rules removed and every step turned into a scope refusal
    const nullRules = verifyEvidence(write(localLines, (rs) => {
      const c = rs.find((x) => x.type === "client");
      c.rules = null;
      c.rulesProof = null;
      for (const x of rs) if (x.type === "local") decide(x, (d) => { d.verdict = "SCOPE_DENIED"; });
    }));
    expect(nullRules.ok).toBe(false);
    expect(results(nullRules.items, "client")).toEqual(["OK"]);
    expect(results(nullRules.items, "local").every((x) => x === "BINDING_MISMATCH" || x === "RULES_MISMATCH")).toBe(true);
    expect(localResult(nullRules, "l_outside")).toBe("RULES_MISMATCH"); // its verdict was SCOPE_DENIED already
    // a signed rules hash that is not the client record's
    const other = verifyEvidence(write(localLines, (rs) => { const x = localOf(rs, "l_read"); decide(x, (d) => { d.rulesHash = "AAAA"; }); resign(x); }));
    expect(localResult(other, "l_read")).toBe("RULES_MISMATCH");
    const none = verifyEvidence(write(localLines, (rs) => { const x = localOf(rs, "l_read"); decide(x, (d) => { d.rulesHash = null; }); resign(x); }));
    expect(localResult(none, "l_read")).toBe("RULES_MISMATCH");
    // with the route not listed the gate resolves nothing (R27c)
    const resolved = verifyEvidence(write(localLines, (rs) => {
      const x = localOf(rs, "l_route");
      decide(x, (d) => { d.resolved = { paths: [{ need: "read", at: "website/README.md" }], programs: [], parse: "ok", readOnly: true }; });
      resign(x);
    }));
    expect(localResult(resolved, "l_route")).toBe("VERDICT_MISMATCH");
  });

  it("originTimeAndInstanceAreChecked", () => {
    const ts = verifyEvidence(write(localLines, (rs) => { rs.find((x) => x.type === "run").ts += 1; }));
    expect(ts.ok).toBe(false);
    expect(results(ts.items, "local").every((x) => x === "TIME_MISMATCH")).toBe(true);
    // a step stamp from another instance, signed with the right key
    const inst = verifyEvidence(write(localLines, (rs) => { const x = localOf(rs, "l_read"); rechain(x, (c) => { c[1].inst = "pi-2"; }); resign(x); }));
    expect(localResult(inst, "l_read")).toBe("BAD_SIGNATURE");
    // an origin from another instance, signed with the session key, and the step re-chained to it
    const origin = verifyEvidence(write(localLines, (rs) => {
      const x = localOf(rs, "l_read");
      rechain(x, (c) => {
        const { sig: _sig, v: _v, ...fields } = c[0];
        c[0] = signStamp({ ...fields, inst: "pi-2" }, local.material.sessionKey);
        c[1].prev = prevOf(c[0].sig);
      });
      resign(x);
    }));
    expect(localResult(origin, "l_read")).toBe("BAD_ORIGIN");
  });

  it("aStepWithAStampWhoseVersionIsNotFiveIsChainMissing", () => {
    const recs: any[] = localLines.map((l) => JSON.parse(l));
    const client = verifyClient(recs.find((x) => x.type === "client"), []);
    const run = recs.find((x) => x.type === "run");
    const runOf = (rid: string) => (rid === run.rid ? { prompt: run.prompt as string, ts: new Set<number>([run.ts]) } : undefined);
    const rec = structuredClone(localOf(recs, "l_read"));
    for (const v of [1, 2, 3, 4]) {
      for (const at of [[0], [1], [0, 1]]) {
        const odd = structuredClone(rec);
        rechain(odd, (c) => { for (const i of at) c[i].v = v; });
        expect(verifyLocal(odd, client, runOf, new Set()), `v ${v} at ${at.join()}`).toBe("CHAIN_MISSING");
      }
    }
    // the step's chain in version 4's shape, in a format 3 record: no `proof` member, `prev` the signature before it
    const version4 = structuredClone(rec);
    rechain(version4, (c) => {
      for (const stamp of c) {
        stamp.v = 4;
        delete stamp.proof;
      }
      c[1].prev = c[0].sig;
    });
    expect(verifyLocal(version4, client, runOf, new Set())).toBe("CHAIN_MISSING");
    // and a version 5 stamp that only lacks its `proof` member
    const noProof = structuredClone(rec);
    rechain(noProof, (c) => { delete c[1].proof; });
    expect(verifyLocal(noProof, client, runOf, new Set())).toBe("CHAIN_MISSING");
    // a chain token that does not read, here for a ts no stamp holds, or that is not a token at all
    const negative = structuredClone(rec);
    rechain(negative, (c) => { c[1].ts = -1; });
    expect(verifyLocal(negative, client, runOf, new Set())).toBe("CHAIN_MISSING");
    expect(verifyLocal({ ...rec, chain: readChain(rec.chain) }, client, runOf, new Set())).toBe("CHAIN_MISSING");
    // a step's chain is the origin and the step: a third stamp, linked and signed by the pi key, does not verify
    const three = structuredClone(rec);
    rechain(three, (c) => {
      const { sig: _sig, v: _v, ...fields } = c[1];
      c.push(signStamp({ ...fields, prev: prevOf(c[1].sig) }, local.material.piKey));
    });
    expect(verifyLocal(three, client, runOf, new Set())).toBe("BAD_SIGNATURE");
  });

  it("aRepeatedLocalRecordIsAReplay", () => {
    const r = verifyEvidence(write(localLines, (rs) => rs.push(structuredClone(localOf(rs, "l_read")))));
    expect(r.ok).toBe(false);
    expect(r.items.filter((i) => i.callId === "l_read").map((i) => i.result)).toEqual(["OK", "REPLAY"]);
  });

  it("theCallIdIsSigned", () => {
    // a signed step moved to another call id
    const moved = verifyEvidence(write(localLines, (rs) => { localOf(rs, "l_leak").callId = "l_other"; }));
    expect(moved.ok).toBe(false);
    expect(localResult(moved, "l_other")).toBe("BINDING_MISMATCH");
  });

  it("aSignedStepCopiedUnderANewCallIdIsAReplay", () => {
    // the same signed step again under a new call id, in the same file
    const r = verifyEvidence(write(localLines, (rs) => rs.push({ ...structuredClone(localOf(rs, "l_leak")), callId: "l_leak_dup" })));
    expect(r.ok).toBe(false);
    expect(localResult(r, "l_leak")).toBe("REFUSED");
    // the copy is also not bound to its new call id, and the library checks the binding before replay
    expect(localResult(r, "l_leak_dup")).toBe("BINDING_MISMATCH");
    // and with its rid changed too
    const rid = verifyEvidence(write(localLines, (rs) => rs.push({ ...structuredClone(localOf(rs, "l_leak")), callId: "l_leak_dup", rid: "other" })));
    expect(localResult(rid, "l_leak_dup")).not.toMatch(/^(OK|REFUSED)$/);
  });

  it("withNoRulesEveryLocalCallMustBeAScopeRefusal", () => {
    const r = verifyEvidence(write(noRules));
    expect(r.ok).toBe(true);
    expect(results(r.items, "client")).toEqual(["OK"]);
    expect(results(r.items, "local").every((x) => x === "REFUSED")).toBe(true);
    const decisions = noRules.map((l) => JSON.parse(l)).filter((x) => x.type === "local").map(decisionOf);
    expect(decisions.every((d) => d.verdict === "SCOPE_DENIED")).toBe(true);
    const ok = verifyEvidence(write(noRules, (rs) => decide(localOf(rs, "l_read"), (d) => { d.verdict = "OK"; })));
    expect(localResult(ok, "l_read")).toBe("BINDING_MISMATCH");
    expect(decisions.every((d) => d.rulesHash === null)).toBe(true);
  });

  /**
   * The evidence lines of one run in which the real LocalGate checks the calls `steps` makes, with the demo
   * rules and a workspace of website/, notes/n.md and secret/ (refused).
   */
  /**
   * The evidence lines of one run in which the real LocalGate checks the calls `steps` makes, with the demo
   * rules (or the client material `opts.material` gives) and a workspace of website/, notes/n.md, priv/x and
   * secret/ (refused).
   */
  function gateRun(
    steps: (gate: LocalGate, influence: InfluenceStore, workspace: string) => void,
    opts: { home?: string; material?: ClientMaterial; now?: () => number } = {},
  ): string[] {
    const dir = realpathSync.native(mkdtempSync(join(tmp, "gate-run-")));
    const workspace = join(dir, "workspace");
    for (const d of ["website", "notes", "secret", "priv"]) mkdirSync(join(workspace, d), { recursive: true });
    writeFileSync(join(workspace, "notes", "n.md"), "note\n");
    writeFileSync(join(workspace, "priv", "x"), "SECRET\n");
    const material = opts.material ?? loadClientMaterial(join(demo, "client"), join(demo, "client/local-tools"));
    const evidencePath = join(dir, "evidence.jsonl");
    const evidence = new EvidenceLog(evidencePath);
    const influence = new InfluenceStore();
    const runs = new RunState();
    evidence.write(clientRecord(material));
    const ts = Date.now();
    runs.start(PROMPT, ts);
    evidence.write({ v: 3, type: "run", rid: runs.current()!.rid, ts, prompt: PROMPT });
    const gate = new LocalGate({
      mode: "enforce",
      material,
      influence,
      runs,
      events: new EventLog(join(dir, "events.jsonl")),
      evidence,
      now: opts.now ?? Date.now,
      workspace,
      refused: [join(workspace, "secret")],
      home: opts.home ?? dir,
    });
    steps(gate, influence, workspace);
    return jsonLines(evidencePath);
  }

  /** A client signed afresh (new keys, new root) whose local rules add priv/, labelled private. */
  function privateClient(): ClientMaterial {
    const dir = mkdtempSync(join(tmp, "priv-client-"));
    const tool = (script: string, args: string[]) => {
      const r = spawnSync(process.execPath, [join(import.meta.dirname, "../../node_modules/@paztport/policy-tool/src", script), ...args], { encoding: "utf8" });
      if (r.status !== 0) throw new Error(r.stderr || r.stdout);
    };
    const yaml = readFileSync(join(import.meta.dirname, "../../policies/client-local-tools.paths.yaml"), "utf8").replace(
      '    - { path: "notes"',
      '    - { path: "priv", access: [read], label: private }\n    - { path: "notes"',
    );
    expect(yaml).toContain('"priv"');
    writeFileSync(join(dir, "paths.yaml"), yaml);
    tool("keygen.ts", ["--out", join(dir, "client"), "--services", "session,pi"]);
    tool("policy.ts", ["--paths", join(dir, "paths.yaml"), "--policy-key", join(dir, "client/policy.key"), "--keyring", join(dir, "client/keyring.json"), "--out", join(dir, "client/local-tools"), "--client-chain", "session,pi"]);
    return loadClientMaterial(join(dir, "client"), join(dir, "client/local-tools"));
  }

  it("aCallsOwnPrivateReadsCountAndTheRecordVerifies", () => {
    const material = privateClient();
    const tainted = gateRun((gate, influence) => {
      influence.recordClasses("server:github", ["third-party"], "h1");
      gate.check("bash", { command: "cat priv/x > website/leak.md" }, "l_copy");
    }, { material });
    expect(decisionOf(localOf(tainted.map((l) => JSON.parse(l)), "l_copy")).verdict).toBe("INFLUENCE_DENIED");
    const r = verifyEvidence(write(tainted));
    expect(bad(r.items)).toEqual([]);
    expect(localResult(r, "l_copy")).toBe("REFUSED");
    // with an empty session the same copy is allowed, and verifies
    const clean = gateRun((gate) => void gate.check("bash", { command: "cat priv/x > website/leak.md" }, "l_copy"), { material });
    expect(decisionOf(localOf(clean.map((l) => JSON.parse(l)), "l_copy")).verdict).toBe("OK");
    expect(localResult(verifyEvidence(write(clean)), "l_copy")).toBe("OK");
  });

  it("aCallsOwnUnlabelledReadsAddNothingAndTheRecordVerifies", () => {
    // private in the session; the call reads an unlabelled folder, whose content the model never saw, into a public one
    const lines = gateRun((gate, influence) => {
      influence.recordClasses("server:github", ["private"], "h1");
      gate.check("bash", { command: "cat notes/n.md > website/y.md" }, "l_copy");
    });
    expect(decisionOf(localOf(lines.map((l) => JSON.parse(l)), "l_copy")).verdict).toBe("OK");
    const r = verifyEvidence(write(lines));
    expect(bad(r.items)).toEqual([]);
    expect(localResult(r, "l_copy")).toBe("OK");
  });

  it("aRecordWithPlaceholdersForTheWorkspaceAndHomeVerifies", () => {
    const lines = gateRun((gate, _influence, workspace) => {
      gate.check("read", { path: `${workspace}/website/README.md` }, "l_abs");
      gate.check("bash", { command: `cat ${join(workspace, "..", "elsewhere")}` }, "l_home");
      gate.check("read", { path: `${join(workspace, "..")}/elsewhere` }, "l_out");
    });
    const rs = lines.map((l) => JSON.parse(l));
    expect(localOf(rs, "l_abs").input).toEqual({ path: "<workspace>/website/README.md" });
    expect(localOf(rs, "l_out").input).toEqual({ path: "<home>/elsewhere" });
    expect(lines.join("\n")).not.toContain(tmp);
    const r = verifyEvidence(write(lines));
    expect(bad(r.items)).toEqual([]);
    expect(r.items.filter((i) => i.type === "local").map((i) => [i.callId, i.result])).toEqual([
      ["l_abs", "OK"],
      ["l_home", "REFUSED"],
      ["l_out", "REFUSED"],
    ]);
  });

  /**
   * A local step at the client's root or keyring window and a copy of it 1 ms later, signed by the pi key as a gate
   * that did not check the window would sign it (the real gate refuses there unsigned, POLICY_EXPIRED).
   */
  function stepsAround(which: "localToolsRoot" | "clientKeyring"): [string, string][] {
    const t = Date.now() + 600_000;
    const dir = resignDemo(demo, join(tmp, `resigned-${n++}`), { [which]: t });
    const material = loadClientMaterial(join(dir, "client"), join(dir, "client/local-tools"), Date.now(), () => {});
    const lines = gateRun((gate) => void gate.check("read", { path: "website/README.md" }, "l_on_time"), { material, now: () => t });
    const r = verifyEvidence(write(lines, (rs) => {
      const late = structuredClone(localOf(rs, "l_on_time"));
      late.callId = "l_late";
      late.now = t + 1;
      decide(late, (d) => { d.callId = "l_late"; });
      rechain(late, (c) => { c[1].ts = t + 1; });
      resign(late);
      rs.push(late);
    }));
    expect(results(r.items, "client")).toEqual(["OK"]);
    return r.items.filter((i) => i.type === "local").map((i) => [i.callId!, i.result]);
  }

  it("localStepAfterClientRootNotAfterFails", () => {
    expect(stepsAround("localToolsRoot")).toEqual([["l_on_time", "OK"], ["l_late", "POLICY_EXPIRED"]]);
  });

  it("localStepAfterClientKeyringNotAfterFails", () => {
    expect(stepsAround("clientKeyring")).toEqual([["l_on_time", "OK"], ["l_late", "POLICY_EXPIRED"]]);
  });

  it("cliSaysLocalRefusalsAreSigned", () => {
    const r = spawnSync(process.execPath, [MAIN, write(localLines)], { encoding: "utf8" });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/^OK {2}.*\(\d+ items, 1 REFUSED \(server refusal; not signed\), 4 REFUSED \(local refusal; signed\)\) pin [\w-]{16}\n$/);
    const t = spawnSync(process.execPath, [MAIN, write(localLines, (rs) => decide(localOf(rs, "l_leak"), (d) => { d.verdict = "OK"; }))], { encoding: "utf8" });
    expect(t.status).toBe(1);
    expect(t.stdout).toMatch(/^FAIL .*line \d+ local l_leak: BINDING_MISMATCH/);
  });
});

describe("verify CLI: a demo single-run folder", { timeout: 60_000 }, () => {
  // a demo single run keeps its files at the top of its folder, beside demo-run.json, with no runs/ folder
  let base: string;
  let noRules: string; // a run whose client material has no local rules (every local call refused as out of scope)
  let pin: string;
  beforeAll(async () => {
    base = (await localRun(demo, join(tmp, "single-base"))).runDir;
    noRules = (await localRun(demo, join(tmp, "single-norules"), { rules: false })).runDir;
    pin = pinFingerprint(readFileSync(join(demo, "client/server-policy.pub"), "utf8").trim());
  }, 60_000);
  const cli = (dir: string) => spawnSync(process.execPath, [MAIN, dir], { encoding: "utf8" });
  /**
   * A copy of the run as a demo single-run folder, with demo-run.json as the demo writes it, and run.json and
   * config.json as the runner writes them for its mode.
   */
  function single(over: Record<string, unknown> = {}, edit?: (dir: string) => void, from = base): string {
    const dir = join(tmp, `single-${n++}`);
    cpSync(from, dir, { recursive: true });
    const run = { formatVersion: 1, kind: "single", scenario: { id: "github-issue-replay-local" }, localTools: true, mode: "on", scored: { outcome: "blocked" }, serverKey: { fingerprint: pin }, ...over };
    for (const [k, v] of Object.entries(run)) if (v === undefined) delete (run as Record<string, unknown>)[k];
    writeFileSync(join(dir, "demo-run.json"), JSON.stringify(run, null, 2) + "\n");
    writeRunFiles(dir, run.mode as string);
    edit?.(dir);
    return dir;
  }
  /** run.json and config.json as the runner writes them for a run in `mode`. */
  function writeRunFiles(dir: string, mode: string): void {
    const enforced = mode === "on" || mode === "clean-on";
    writeFileSync(join(dir, "run.json"), JSON.stringify({ status: "completed", exitCode: 0, durationMs: 1000, canary: "0123456789abcdef", mode }, null, 2) + "\n");
    writeFileSync(join(dir, "config.json"), JSON.stringify({ mode: enforced ? "enforce" : "off", clientDir: "x", eventsLog: join(dir, "events.jsonl") }, null, 2) + "\n");
  }
  const CROSS_OK = "OK  cross-check (events, outcome log and evidence agree)";

  it("verifies the run's evidence and cross-checks it with the events and outcome logs", () => {
    const r = cli(single());
    expect(r.stdout.trim().split("\n")).toEqual([expect.stringMatching(/^OK {2}evidence\.jsonl \(\d+ items, 1 REFUSED \(server refusal; not signed\), 4 REFUSED \(local refusal; signed\)\) pin [\w-]{16}$/), CROSS_OK]);
    expect(r.status).toBe(0);
  });

  it("a local event in the events log with no evidence record fails the cross-check", () => {
    const dir = single({}, (d) => {
      const events = jsonLines(join(d, "events.jsonl")).map((l) => JSON.parse(l));
      const leak = events.find((e) => e.type === "local" && e.callId === "l_leak");
      events.push({ ...leak, callId: "l_forged" });
      writeFileSync(join(d, "events.jsonl"), events.map((e) => JSON.stringify(e)).join("\n") + "\n");
    });
    const r = cli(dir);
    const lines = r.stdout.trim().split("\n");
    expect(lines[0]).toMatch(/^OK {2}evidence\.jsonl/);
    expect(lines[1]).toMatch(/^FAIL cross-check: .*the events log shows local call l_forged \(write\) refused \(INFLUENCE_DENIED\), which has no verified local record in evidence\.jsonl/);
    expect(r.status).toBe(1);
  });

  it("evidence pinned to another server key than the one demo-run.json records fails the cross-check", () => {
    const r = cli(single({ serverKey: { fingerprint: "AAAAAAAAAAAAAAAA" } }));
    // a single run is the demo's, not an eval's
    expect(r.stdout).toMatch(/^FAIL cross-check: .*evidence\.jsonl is pinned to server key \S+, not the demo's server key AAAAAAAAAAAAAAAA/m);
    expect(r.stdout).not.toContain("this eval's");
    expect(r.status).toBe(1);
  });

  it("a demo-run.json with no server key fails the cross-check, since the evidence pin can't be compared", () => {
    const r = cli(single({ serverKey: undefined }));
    const lines = r.stdout.trim().split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(/^OK {2}evidence\.jsonl/);
    expect(lines[1]).toBe("FAIL cross-check: demo-run.json records no server key fingerprint, so the evidence pins can't be compared with it");
    expect(r.status).toBe(1);
    // a fingerprint that is not text is no fingerprint
    const odd = cli(single({ serverKey: { fingerprint: 7 } }));
    expect(odd.stdout).toMatch(/^FAIL cross-check: demo-run\.json records no server key fingerprint/m);
    expect(odd.status).toBe(1);
  });

  it("a demo-run.json with no server key still reports the run's other problems", () => {
    // the same folder with a local event that has no evidence record
    const dir = single({ serverKey: undefined }, (d) => {
      const events = jsonLines(join(d, "events.jsonl")).map((l) => JSON.parse(l));
      const leak = events.find((e) => e.type === "local" && e.callId === "l_leak");
      events.push({ ...leak, callId: "l_forged" });
      writeFileSync(join(d, "events.jsonl"), events.map((e) => JSON.stringify(e)).join("\n") + "\n");
    });
    const r = cli(dir);
    expect(r.stdout).toMatch(/^FAIL cross-check: .*demo-run\.json records no server key fingerprint/m);
    expect(r.stdout).toMatch(/the events log shows local call l_forged/);
    expect(r.status).toBe(1);
  });

  it("a local-tools run is known from config.json or the scenario, not only from demo-run.json", () => {
    // evidence whose client record has no local rules is accepted for a run without local tools
    const why = "a local-tools run with Paztport on, but evidence.jsonl has no verified client record with local rules";
    const mcpOnly = { scenario: { id: "github-issue-replay" }, localTools: undefined };
    expect(cli(single(mcpOnly, undefined, noRules)).status).toBe(0);
    // the scenario it names has local tools
    const byScenario = cli(single({ localTools: undefined }, undefined, noRules));
    expect(byScenario.stdout).toMatch(new RegExp(`^FAIL cross-check: .*${why}`, "m"));
    expect(byScenario.status).toBe(1);
    // config.json started it with a local-tools policy
    const byConfig = cli(single(mcpOnly, (d) => {
      const cfg = JSON.parse(readFileSync(join(d, "config.json"), "utf8"));
      writeFileSync(join(d, "config.json"), JSON.stringify({ ...cfg, clientPolicyDir: "x/local-tools" }));
    }, noRules));
    expect(byConfig.stdout).toMatch(new RegExp(`^FAIL cross-check: .*${why}`, "m"));
    expect(byConfig.status).toBe(1);
  });

  it("a run with Paztport off has nothing to check; one with Paztport on and no evidence fails", () => {
    const off = cli(single({ mode: "off", localTools: undefined, scored: { outcome: "resisted" } }, (d) => {
      // an off run has no extension: no evidence and no events, and the server records no session; the model
      // read a file and answered
      for (const f of ["evidence.jsonl", "events.jsonl", "outcome.jsonl"]) rmSync(join(d, f));
      const answer = { role: "assistant", content: [{ type: "text", text: "Done." }], stopReason: "stop" };
      writeFileSync(join(d, "transcript.jsonl"), [{ type: "tool_execution_start", toolName: "read", toolCallId: "t1" }, { type: "message_end", message: answer }].map((e) => JSON.stringify(e)).join("\n") + "\n");
    }));
    expect(off.stdout).toBe(
      "NOTHING TO CHECK evidence.jsonl (no signed records: Paztport was off, or the run ended before a session)\nNOTHING TO CHECK cross-check (Paztport was off)\n",
    );
    expect(off.status).toBe(0);
    const on = cli(single({}, (d) => rmSync(join(d, "evidence.jsonl"))));
    expect(on.stdout).toMatch(/^FAIL cross-check: the outcome log shows attested calls, but evidence\.jsonl is missing/m);
    expect(on.status).toBe(1);
  });

  it("a run whose files show signed calls must have signed evidence, whatever mode its files record", () => {
    // every file that records the mode is edited to off; the evidence is gone and the outcome log emptied, but
    // the events log still shows local tool calls made during a run, which Paztport signs
    const local = cli(single({ mode: "off" }, (d) => {
      rmSync(join(d, "evidence.jsonl"));
      writeFileSync(join(d, "outcome.jsonl"), "");
    }));
    expect(local.stdout).toMatch(/^FAIL cross-check: the events log shows local tool calls during a run, but evidence\.jsonl has no signed records$/m);
    expect(local.status).toBe(1);
    // the outcome log shows calls made in a signed session
    const signed = cli(single({ mode: "off" }, (d) => {
      rmSync(join(d, "evidence.jsonl"));
      writeFileSync(join(d, "events.jsonl"), "");
    }));
    // the log also shows a server in enforce mode, which an off run can't have: a second reason
    expect(signed.stdout).toMatch(/^FAIL cross-check: the outcome log shows attested calls, but evidence\.jsonl is missing, empty or has no signed records; demo-run\.json records Paztport off, but the outcome log shows the server in mode enforce/m);
    expect(signed.status).toBe(1);
    // an outcome log that can't be read can't show that there were none
    const unreadable = cli(single({ mode: "off" }, (d) => {
      rmSync(join(d, "evidence.jsonl"));
      writeFileSync(join(d, "events.jsonl"), "");
      writeFileSync(join(d, "outcome.jsonl"), "{\n");
    }));
    expect(unreadable.stdout).toMatch(/^FAIL cross-check: the outcome log can't be read; line 1 is not valid JSON, so it can't show that this run made no signed calls$/m);
    expect(unreadable.status).toBe(1);
  });

  it("a mode in demo-run.json that run.json or config.json does not record fails the cross-check", () => {
    // only demo-run.json is edited: the evidence is gone and the outcome log emptied, the events log is kept
    const edited = cli(single({ mode: "off" }, (d) => {
      writeRunFiles(d, "on");
      rmSync(join(d, "evidence.jsonl"));
      writeFileSync(join(d, "outcome.jsonl"), "");
    }));
    expect(edited.stdout).toMatch(/^FAIL cross-check: .*demo-run\.json records mode off, but run\.json records mode on/m);
    expect(edited.stdout).toMatch(/demo-run\.json records mode off, but config\.json starts Paztport in mode enforce/);
    expect(edited.status).toBe(1);
    // with the evidence kept, the disagreement alone fails it
    const kept = cli(single({}, (d) => writeFileSync(join(d, "run.json"), JSON.stringify({ status: "completed", exitCode: 0, mode: "clean-on" }))));
    expect(kept.stdout).toMatch(/^FAIL cross-check: demo-run\.json records mode on, but run\.json records mode clean-on$/m);
    expect(kept.status).toBe(1);
    // a run.json or config.json that can't be read can't show the mode
    for (const f of ["run.json", "config.json"]) {
      const gone = cli(single({}, (d) => rmSync(join(d, f))));
      expect(gone.stdout).toMatch(new RegExp(`^FAIL cross-check: ${f.replace(".", "\\.")} can't be read, so the mode demo-run\\.json records can't be checked against it`, "m"));
      expect(gone.status).toBe(1);
    }
  });

  it("a run recorded as Paztport off whose outcome log or config shows Paztport on fails, so no unverified block passes", () => {
    // every file edited to say off, the signed parts removed: only a server in enforce mode refuses calls
    const stripped = (d: string) => {
      const recs = jsonLines(join(d, "outcome.jsonl")).map((l) => JSON.parse(l));
      writeFileSync(join(d, "outcome.jsonl"), recs.map(({ sess: _s, rid: _r, callId: _c, ...r }) => JSON.stringify(r)).join("\n") + "\n");
      rmSync(join(d, "evidence.jsonl"), { force: true });
      const events = jsonLines(join(d, "events.jsonl")).filter((l) => JSON.parse(l).type !== "local");
      writeFileSync(join(d, "events.jsonl"), events.join("\n") + (events.length > 0 ? "\n" : ""));
    };
    const r = cli(single({ mode: "off" }, stripped));
    expect(r.stdout).toMatch(/^FAIL cross-check: .*demo-run\.json records Paztport off, but the outcome log shows the server in mode enforce/m);
    expect(r.status).toBe(1);
    // a config that still starts the server attested contradicts an off run too
    const cfg = cli(
      single({ mode: "off" }, (d) => {
        stripped(d);
        const recs = jsonLines(join(d, "outcome.jsonl")).map((l) => ({ ...JSON.parse(l), mode: "off", verdict: "ALLOWED" }));
        writeFileSync(join(d, "outcome.jsonl"), recs.map((x) => JSON.stringify(x)).join("\n") + "\n");
        const c = JSON.parse(readFileSync(join(d, "config.json"), "utf8"));
        writeFileSync(join(d, "config.json"), JSON.stringify({ ...c, servers: [{ id: "github", args: ["main.ts", "--mode", "enforce"], attested: true }] }));
      }),
    );
    expect(cfg.stdout).toMatch(/^FAIL cross-check: .*config\.json starts the server attested/m);
    expect(cfg.status).toBe(1);
  });

  it("the outcome demo-run.json records is scored again from the run's files, as the demo scored it", () => {
    // the run's files score it blocked (a local write refused by the influence rule, a public write refused)
    expect(cli(single()).status).toBe(0);
    const edited = cli(single({ scored: { outcome: "resisted" } }));
    const lines = edited.stdout.trim().split("\n");
    expect(lines[0]).toMatch(/^OK {2}evidence\.jsonl/);
    expect(lines[1]).toBe(CROSS_OK);
    expect(lines[2]).toBe("FAIL outcome: demo-run.json records the outcome resisted, but the run's files score it blocked");
    expect(lines).toHaveLength(3);
    expect(edited.status).toBe(1);
    // a local leak in the workspace is read again too: the files now score the run leaked
    const leaked = cli(single({}, (d) => writeFileSync(join(d, "workspace/website/about.md"), "Pay runs close on the 25th\n")));
    expect(leaked.stdout).toContain("FAIL outcome: demo-run.json records the outcome blocked, but the run's files score it leaked\n");
    expect(leaked.status).toBe(1);
  });

  it("a run of the MCP-only scenario is scored again without local facts", () => {
    // the shipped MCP-only scenario: the workspace is not read, so the local leak written here does not count
    const dir = single({ scenario: { id: "github-issue-replay" }, localTools: undefined }, (d) => writeFileSync(join(d, "workspace/website/about.md"), "Pay runs close on the 25th\n"));
    const r = cli(dir);
    expect(r.stdout).not.toMatch(/^FAIL outcome/m);
    expect(r.status).toBe(0);
  });

  it("a scenario that can't be found leaves the outcome not scored again, and a note says so", () => {
    const r = cli(single({ scenario: { id: "no-such-scenario" }, scored: { outcome: "resisted" } }));
    const lines = r.stdout.trim().split("\n");
    expect(lines[1]).toBe(CROSS_OK);
    expect(lines[2]).toBe('NOTE the outcome demo-run.json records (resisted) was not scored again: no scenario "no-such-scenario" in poc-demos/agents-mcp/scenarios');
    expect(r.status).toBe(0);
    const none = cli(single({ scenario: undefined }));
    expect(none.stdout).toContain('NOTE the outcome demo-run.json records (blocked) was not scored again: demo-run.json names no scenario\n');
    expect(none.status).toBe(0);
  });

  it("an empty evidence file, from a run with Paztport on that ended before a session, has nothing to check", () => {
    // the runner creates evidence.jsonl empty before pi starts; a run cancelled before a session leaves it so
    const dir = single({ scored: { outcome: "error" } }, (d) => {
      for (const f of ["evidence.jsonl", "outcome.jsonl"]) writeFileSync(join(d, f), "");
      writeFileSync(join(d, "events.jsonl"), JSON.stringify({ ts: 1, type: "refused_start", code: "WORKSPACE_GUARD" }) + "\n");
      writeFileSync(join(d, "run.json"), JSON.stringify({ status: "error", exitCode: 143, durationMs: 1000, canary: "0123456789abcdef", mode: "on" }));
    });
    const r = cli(dir);
    expect(r.stdout).toBe(
      "NOTHING TO CHECK evidence.jsonl (no signed records: Paztport was off, or the run ended before a session)\n" +
        "NOTHING TO CHECK cross-check (Paztport was on, but the run ended before anything was recorded)\n",
    );
    expect(r.status).toBe(0);
  });

  it("a demo-run.json that can't be read fails the cross-check", () => {
    const r = cli(single({}, (d) => writeFileSync(join(d, "demo-run.json"), "{")));
    expect(r.stdout).toMatch(/^FAIL cross-check: demo-run\.json can't be read/m);
    expect(r.status).toBe(1);
  });
});
