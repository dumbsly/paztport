// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { bindPrompt, commitBlock, decode, generateKeyPair, NO_EXTENSIONS, NonceCache, NONCE_TTL_MS, signStamp, verifyChain, writeBlocks, writeToken } from "@paztport/core";
import { ORIGIN_BLOCK, RunState } from "../src/runs.ts";

const key = generateKeyPair();

describe("RunState", () => {
  it("startMintsFreshRid", () => {
    const r = new RunState();
    expect(r.current()).toBeUndefined();
    r.start("hello", 1000);
    const a = r.current()!;
    r.start("hello", 1000);
    const b = r.current()!;
    expect(a.rid).not.toBe(b.rid);
    expect(decode(a.rid)).toHaveLength(16);
    expect(a).toEqual({ rid: a.rid, ts: 1000, bind: bindPrompt("hello") });
  });

  it("clearDropsTheRunAndItsOrigins", () => {
    const r = new RunState();
    r.start("p", 5);
    r.origin("S1", key.privateKey, "inst");
    r.clear();
    expect(r.current()).toBeUndefined();
    expect(() => r.origin("S1", key.privateKey, "inst")).toThrow("no active run");
  });

  it("originCachedPerRidAndSess", () => {
    const r = new RunState();
    r.start("p", 5);
    const a = r.origin("S1", key.privateKey, "inst");
    const b = r.origin("S1", key.privateKey, "inst");
    expect(b).toBe(a);
  });

  it("originDiffersPerSess", () => {
    const r = new RunState();
    r.start("p", 5);
    const a = r.origin("S1", key.privateKey, "inst");
    const b = r.origin("S2", key.privateKey, "inst");
    expect(a.sess).toBe("S1");
    expect(b.sess).toBe("S2");
    expect(a.sig).not.toBe(b.sig);
    expect(a.rid).toBe(b.rid);
  });

  it("newRunNewOrigin", () => {
    const r = new RunState();
    r.start("p", 5);
    const a = r.origin("S1", key.privateKey, "inst");
    r.start("p", 5);
    const b = r.origin("S1", key.privateKey, "inst");
    expect(b).not.toBe(a);
    expect(b.rid).not.toBe(a.rid);
    expect(b.sig).not.toBe(a.sig);
  });

  it("noRunRefusesLocally", () => {
    const r = new RunState();
    expect(() => r.origin("S1", key.privateKey, "inst")).toThrow("no active run");
  });

  it("originUsesRunTimestampAndPromptBind", () => {
    const r = new RunState();
    r.start("the prompt", 4242);
    const o = r.origin("S9", key.privateKey, "my-inst");
    const { sig: _sig, ...rest } = o;
    const fields = {
      svc: "session",
      inst: "my-inst",
      rid: r.current()!.rid,
      ts: 4242,
      sess: "S9",
      rcv: "pi",
      bind: bindPrompt("the prompt"),
      ext: commitBlock(ORIGIN_BLOCK),
      proof: "",
      prev: "",
    };
    expect(rest).toEqual({ v: 5, ...fields });
    // the signature is the SDK's over those fields: Ed25519 is deterministic, so signing them again gives the same stamp
    expect(o).toEqual(signStamp(fields, key.privateKey));
    // and it verifies under the public key, by the SDK's chain verifier over the origin alone. The route session/pi
    // has no proof here, so a chain whose signature holds ends at check 12 (PATH_NOT_ALLOWED), and one judged under
    // another key, or with a field changed after signing, stops at the signature.
    const judged = (stamp: typeof o, publicKey: string) =>
      verifyChain(
        { chain: writeToken([stamp]), expectedBind: bindPrompt("the prompt"), blocks: writeBlocks([ORIGIN_BLOCK]), proof: null, receiver: "pi", receiverInRoute: true },
        {
          keyrings: [{ keys: { session: publicKey }, notAfter: 10_000 }],
          roots: [{ root: new Uint8Array(32), rootId: "v1", notAfter: 10_000 }],
          allowedOrigins: ["session"],
          sess: "S9",
          nonces: new NonceCache(NONCE_TTL_MS),
          nonceKey: "k",
          now: 4242,
          policyNotAfter: 10_000,
          extensions: NO_EXTENSIONS,
        },
      ).reason;
    expect(judged(o, key.publicKey)).toBe("PATH_NOT_ALLOWED");
    expect(judged(o, generateKeyPair().publicKey)).toBe("BAD_SIGNATURE");
    expect(judged({ ...o, inst: "other-inst" }, key.publicKey)).toBe("BAD_SIGNATURE");
  });

  it("theOriginCommitsToTheBlockThatNamesInfluenceWithNothing", () => {
    const r = new RunState();
    r.start("p", 5);
    const o = r.origin("S1", key.privateKey, "inst");
    expect(o.ext).toBe(commitBlock(ORIGIN_BLOCK));
    expect(o.ext).not.toBe("");
  });
});
