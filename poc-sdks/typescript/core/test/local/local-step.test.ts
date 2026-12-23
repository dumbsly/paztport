// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Pinned stamps: the pi extension's local gate signs these bytes for these inputs. Change only with a
// protocol change.

import { describe, expect, it } from "vitest";
import { encode } from "../../src/encoding/b64url.ts";
import { influenceBlock, type InfluenceEntry } from "../../src/influence/influence.ts";
import type { JsonValue } from "../../src/encoding/json.ts";
import { writeToken } from "../../src/encoding/jcs.ts";
import { buildTree, commitProof, type MerkleProof } from "../../src/policy/merkle.ts";
import { commitBlock, EMPTY_BLOCK } from "../../src/stamp/block.ts";
import { prevOf } from "../../src/stamp/stamp.ts";
import {
  LOCAL_RECEIVER_PREFIX, localReceiver, localStepBind, readLocalDecision, stampLocalStep, type LocalDecision,
} from "../../src/local/local-step.ts";

/** An Ed25519 PKCS#8 private key, as key text, whose 32-byte seed is `b` repeated. */
const key = (b: number) => "ed25519." + encode(Uint8Array.from([...Buffer.from("302e020100300506032b657004220420", "hex"), ...new Array<number>(32).fill(b)]));

const PI_KEY = key(2);
const RID = "cmlkLWZpeGVk";
/** The signature of the run's origin stamp, the one origin.test.ts pins. */
const ORIGIN_SIG = "C-P3OcZQOC6g68IK-u5hh20e0-1-GtEizSAJvlz0sylQpcIcj3MWR_XelfTi3iaRuVw95ibCp6TQSUwwgnLVBw";
/** The `prev` of the stamp after it, worked out by hand: b64url(SHA-256("paztport-prev\n" ‖ the signature's bytes)). */
const PREV = "grXAJyS3vTmLsgDF8RqNC6P8r-sxmUQF7QiXDwjfOcE";
/** A proof of one level: its salt 16 bytes of 0x07 and its sibling 32 bytes of 0x09. A stamp commits to it unchecked. */
const PROOF: MerkleProof = {
  dirs: "L", leafSalt: "BwcHBwcHBwcHBwcHBwcHBw", rootId: "v1", siblings: ["CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"],
};
/** The commitment to PROOF, worked out by hand from its JCS bytes. */
const PROOF_COMMITMENT = "vCIwgKuF3veOuRBl0hYMU7yrrlijSZQhlWQrUbp1WSQ";
const HASH = "O4PSeU3uuGqyHLvGzHPsdxd4NO6wjDdX-J0A5UYU_7A";
const INFLUENCE: InfluenceEntry[] = [
  { cls: "private", src: "server:github", h: "h1" },
  { cls: "third-party", src: "server:github", h: "h1" },
];
/** The commitment to the gate's block, the session's influence, written by hand from its JCS bytes. */
const EXT = "S-hunPYP5kE58pbHpkSu53moA9sED-DvQMGQwCWCwBg";
const step = { svc: "pi", inst: "pi-1", rid: RID, ts: 2000, prev: PREV, block: influenceBlock(INFLUENCE) };

// Each pinned signature below is node:crypto's Ed25519 signature, by the seed of 32 bytes 0x02, over the bytes of
// paztport-stamp\ned25519\n then the JCS of the stamp's eleven members other than sig.
describe("stampLocalStep", () => {
  it("thePinnedPrevAndProofAreTheOnesTheSpecGives", () => {
    expect(prevOf(ORIGIN_SIG)).toBe(PREV);
    expect(commitProof(PROOF)).toBe(PROOF_COMMITMENT);
  });

  it("allowedReadMatchesTheGatesStamp", () => {
    const stamp = stampLocalStep(
      {
        ...step,
        toolName: "read",
        callId: "call-1",
        input: { path: "<workspace>/website/README.md" },
        resolved: { paths: [{ need: "read", at: "website/README.md" }], programs: [], parse: "ok", readOnly: true },
        verdict: "OK",
        listed: true,
        proof: PROOF,
        rulesHash: HASH,
      },
      PI_KEY,
    );
    expect(stamp).toEqual({
      v: 5,
      svc: "pi",
      inst: "pi-1",
      rid: RID,
      ts: 2000,
      sess: "",
      rcv: "local:read",
      bind: "jwh996pnIOX6duRgrsapCa2qnpdwrMiYVmW5VFxeEl4",
      ext: EXT,
      proof: PROOF_COMMITMENT,
      prev: PREV,
      sig: "1GMHobCOpMfstQTDASKogy89dVhs2oG5JpVHw8S9kWiCj6pKJJ0NnpGar_t_l82KSYWRJWxlmHB4wRpePIS5BA",
    });
  });

  it("refusedWriteMatchesTheGatesStamp", () => {
    const stamp = stampLocalStep(
      {
        ...step,
        toolName: "write",
        callId: "call-2",
        input: { path: "website/x.md", content: "hi" },
        resolved: { paths: [{ need: "write", at: "website/x.md" }], programs: [], parse: "ok", readOnly: false },
        verdict: "INFLUENCE_DENIED",
        listed: true,
        proof: PROOF,
        rulesHash: HASH,
      },
      PI_KEY,
    );
    expect(stamp.bind).toBe("AX64BK_1LR20VO6HXvhYKFeMGOxsdByR0Huo3FbQdHU");
    expect(stamp.rcv).toBe("local:write");
    expect(stamp.proof).toBe(PROOF_COMMITMENT);
    expect(stamp.sig).toBe("MiVkVh9fd0Bm9BKrq9mqYVJufPqiMtH9nsFDX4ZMavPFYDwR1fJE7Ak82JoJ-nmaAr3jVBl-KshzcGCdOUuZCw");
  });

  it("unlistedWithNoRulesMatchesTheGatesStamp", () => {
    const stamp = stampLocalStep(
      {
        ...step,
        toolName: "ls",
        callId: "call-3",
        input: { path: "." },
        resolved: { paths: [], programs: [], parse: "ok", readOnly: false },
        verdict: "SCOPE_DENIED",
        listed: false,
        proof: null,
        rulesHash: null,
      },
      PI_KEY,
    );
    expect(stamp.bind).toBe("LF1MWJUcFAoGc5VzK3WV2TH8YL9XlOOo6MHe_mbN-8o");
    expect(stamp.rcv).toBe("local:ls");
    expect(stamp.proof).toBe("");
    expect(stamp.sig).toBe("VHGafYoeV3WK2Tr4r4e-g67IrC6ran4XCiLqQyAmS_omgDJYsXhlVLcTnkFTu86tZQQhMy4FYJr9GdNieCpoAA");
  });
});

describe("stampLocalStep's proof", () => {
  const fields = {
    ...step,
    toolName: "read",
    callId: "call-1",
    input: { path: "notes.md" },
    resolved: { paths: [], programs: [], parse: "ok" as const, readOnly: true },
    verdict: "OK" as const,
    rulesHash: HASH,
  };
  // wire.md, The proof commitment: a local step's stamp commits when its route is listed, and holds "" when it is not
  it("aListedStepsStampCommitsToTheProofRecordedForIt", () => {
    expect(stampLocalStep({ ...fields, listed: true, proof: PROOF }, PI_KEY).proof).toBe(PROOF_COMMITMENT);
    const tree = buildTree([{ salt: new Uint8Array(16), path: "session/pi/local:read" }], 8, "v1");
    const proof = tree.proofFor("session/pi/local:read");
    const stamp = stampLocalStep({ ...fields, listed: true, proof }, PI_KEY);
    expect(stamp.proof).toBe(commitProof(proof));
    expect(stamp.proof).not.toBe(PROOF_COMMITMENT);
  });
  it("anUnlistedStepsStampHoldsNoCommitment", () => {
    const refusal = { ...fields, verdict: "PATH_NOT_ALLOWED" as const, listed: false, proof: null };
    expect(stampLocalStep(refusal, PI_KEY).proof).toBe("");
  });
  it("aProofForAnUnlistedRouteOrNoneForAListedOneIsRefusedAndNothingIsSigned", () => {
    const message = "a local step has a proof exactly when its route is listed";
    expect(() => stampLocalStep({ ...fields, listed: true, proof: null }, PI_KEY)).toThrow(message);
    expect(() => stampLocalStep({ ...fields, listed: false, proof: PROOF }, PI_KEY)).toThrow(message);
    // the refusal comes before the key is used
    expect(() => stampLocalStep({ ...fields, listed: true, proof: null }, "not a key")).toThrow(message);
    expect(() => stampLocalStep({ ...fields, listed: false, proof: PROOF }, "not a key")).toThrow(message);
  });
  it("theProofIsNotPartOfTheBinding", () => {
    // the decision binds whether the route is listed; the stamp's own proof member holds the commitment
    const listed = { ...fields, listed: true, proof: PROOF };
    const other: MerkleProof = { ...PROOF, rootId: "v2" };
    const a = stampLocalStep(listed, PI_KEY);
    const b = stampLocalStep({ ...listed, proof: other }, PI_KEY);
    expect(a.bind).toBe(b.bind);
    expect(a.proof).not.toBe(b.proof);
    expect(a.sig).not.toBe(b.sig);
  });
  it("theStampsPrevIsTheOneItIsGiven", () => {
    expect(stampLocalStep({ ...fields, listed: true, proof: PROOF }, PI_KEY).prev).toBe(PREV);
  });
});

describe("stampLocalStep's block", () => {
  const fields = {
    ...step,
    toolName: "read",
    callId: "call-1",
    input: { path: "<workspace>/website/README.md" },
    resolved: { paths: [], programs: [], parse: "ok" as const, readOnly: true },
    verdict: "OK" as const,
    listed: true,
    proof: PROOF,
    rulesHash: HASH,
  };
  it("theStampCommitsToTheBlockItIsGiven", () => {
    expect(commitBlock(step.block)).toBe(EXT);
    expect(stampLocalStep(fields, PI_KEY).ext).toBe(commitBlock(fields.block));
    expect(stampLocalStep({ ...fields, block: EMPTY_BLOCK }, PI_KEY).ext).toBe("");
  });
});

describe("localReceiver", () => {
  it("namesTheToolAfterThePrefix", () => {
    expect(LOCAL_RECEIVER_PREFIX).toBe("local:");
    expect(localReceiver("read")).toBe("local:read");
  });
});

describe("localStepBind", () => {
  it("isTheBindingTheGatesStampCarries", () => {
    const fields = {
      ...step,
      toolName: "read",
      callId: "call-1",
      input: { path: "<workspace>/website/README.md" },
      resolved: { paths: [{ need: "read" as const, at: "website/README.md" }], programs: [], parse: "ok" as const, readOnly: true },
      verdict: "OK" as const,
      listed: true,
      proof: PROOF,
      rulesHash: HASH,
    };
    expect(localStepBind(fields)).toBe("jwh996pnIOX6duRgrsapCa2qnpdwrMiYVmW5VFxeEl4");
    expect(localStepBind(fields)).toBe(stampLocalStep(fields, PI_KEY).bind);
    // the call id and the decision are bound with the call
    expect(localStepBind({ ...fields, callId: "call-2" })).not.toBe(localStepBind(fields));
    expect(localStepBind({ ...fields, listed: false })).not.toBe(localStepBind(fields));
    expect(localStepBind({ ...fields, rulesHash: null })).not.toBe(localStepBind(fields));
  });
});

describe("readLocalDecision", () => {
  const decision: LocalDecision = {
    callId: "tc-1",
    resolved: {
      paths: [{ need: "read", at: "notes.md" }], programs: [{ name: "git", via: "list" }], parse: "ok", readOnly: true,
    },
    verdict: "OK",
    routeAllowed: true,
    rulesHash: HASH,
  };
  /** The token of the decision with `edit` applied to a copy of its JSON. */
  const tokenWith = (edit: (d: any) => void): string => {
    const d = structuredClone(decision) as any;
    edit(d);
    return writeToken(d as JsonValue);
  };

  it("aDecisionReadsBackEqual", () => {
    expect(readLocalDecision(writeToken(decision as unknown as JsonValue))).toEqual(decision);
    const none = { ...decision, rulesHash: null };
    expect(readLocalDecision(writeToken(none as unknown as JsonValue))).toEqual(none);
  });

  it.each([
    ["an unknown verdict", (d: any) => { d.verdict = "MAYBE"; }, "verdict"],
    ["an unknown need", (d: any) => { d.resolved.paths[0].need = "delete"; }, "need"],
    ["an unknown via", (d: any) => { d.resolved.programs[0].via = "guess"; }, "via"],
    ["a parse other than ok or error", (d: any) => { d.resolved.parse = "maybe"; }, "parse"],
    ["a rulesHash that is neither a string nor null", (d: any) => { d.rulesHash = 7; }, "rulesHash"],
    ["a routeAllowed that is not a boolean", (d: any) => { d.routeAllowed = "yes"; }, "routeAllowed"],
    ["a readOnly that is not a boolean", (d: any) => { d.resolved.readOnly = 1; }, "readOnly"],
    ["an extra member in the decision", (d: any) => { d.extra = 1; }, "a member the object does not define"],
    ["an extra member in resolved", (d: any) => { d.resolved.extra = 1; }, "a member the object does not define"],
    [
      "an extra member in a path", (d: any) => { d.resolved.paths[0].extra = 1; },
      "a member the object does not define",
    ],
    [
      "an extra member in a program", (d: any) => { d.resolved.programs[0].extra = 1; },
      "a member the object does not define",
    ],
    ["a missing member", (d: any) => { delete d.rulesHash; }, "no member rulesHash"],
    ["a missing member in resolved", (d: any) => { delete d.resolved.readOnly; }, "no member readOnly"],
    ["a missing member in a path", (d: any) => { delete d.resolved.paths[0].at; }, "no member at"],
    ["a missing member in a program", (d: any) => { delete d.resolved.programs[0].via; }, "no member via"],
  ])("%s is refused", (_name, edit, message) => {
    expect(() => readLocalDecision(tokenWith(edit))).toThrow(message);
  });
});
