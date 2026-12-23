// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { generateKeyPair, utf8 } from "../../src/crypto/crypto.ts";
import { printFile } from "../../src/encoding/json-file.ts";
import * as core from "../../src/index.ts";
import { verifyProof } from "../../src/policy/merkle.ts";
import { buildPolicy, readProofBundleFile } from "../../src/policy/policy.ts";
import { verifyRoot } from "../../src/policy/root.ts";
import { decode } from "../../src/encoding/b64url.ts";

const demo = [["gateway", "orders", "payment"], ["gateway", "orders"], ["gateway", "search"]];
const NOT_AFTER = 4_102_444_800_000;

describe("policy", () => {
  it("bundlesGoToSecondToLastHop", () => {
    const { bundles, signedRoot } = buildPolicy(demo, 8, generateKeyPair().privateKey, NOT_AFTER);
    expect(Object.keys(bundles.orders!.proofs)).toEqual(["gateway/orders/payment"]);
    expect(Object.keys(bundles.gateway!.proofs).sort()).toEqual(["gateway/orders", "gateway/search"]);
    expect(bundles.search!.proofs).toEqual({});
    expect(bundles.payment!.proofs).toEqual({});
    expect(Object.keys(bundles.orders!)).toEqual(["service", "rootId", "proofs"]);
    expect(bundles.orders!.service).toBe("orders");
    const p = bundles.orders!.proofs["gateway/orders/payment"]!;
    expect(verifyProof(p, "gateway/orders/payment", decode(signedRoot.root))).toBe(true);
  });
  it("rejectsRouteWithOneNode", () => {
    expect(() => buildPolicy([["solo"]], 8, generateKeyPair().privateKey, NOT_AFTER)).toThrow();
  });
  it("signedRootVerifies", () => {
    const kp = generateKeyPair();
    const { signedRoot } = buildPolicy(demo, 8, kp.privateKey, NOT_AFTER);
    // signed until the given notAfter, with nothing else to fill in
    expect(Object.keys(signedRoot)).toEqual(["rootId", "root", "sig", "notAfter"]);
    expect(signedRoot.notAfter).toBe(NOT_AFTER);
    expect(verifyRoot(signedRoot, kp.publicKey)).toBe(true);
    expect(verifyRoot({ ...signedRoot, notAfter: NOT_AFTER + 1 }, kp.publicKey)).toBe(false);
    expect(verifyRoot({ ...signedRoot, rootId: "vother" }, kp.publicKey)).toBe(false);
    expect(verifyRoot(signedRoot, generateKeyPair().publicKey)).toBe(false);
  });
  it("refusesAMissingOrBadNotAfter", () => {
    for (const bad of [undefined, 1.5, -1, 2 ** 53]) {
      expect(() => buildPolicy(demo, 8, generateKeyPair().privateKey, bad as unknown as number), String(bad)).toThrow(TypeError);
    }
  });
  it("rootIdIsRandomPerBuild", () => {
    const k = generateKeyPair().privateKey;
    const a = buildPolicy(demo, 8, k, NOT_AFTER).signedRoot;
    const b = buildPolicy(demo, 8, k, NOT_AFTER).signedRoot;
    expect(a.rootId).not.toBe(b.rootId);
    expect(a.rootId).toMatch(/^v[0-9a-f]{12}$/);
    expect(b.rootId).toMatch(/^v[0-9a-f]{12}$/);
    expect(a.root).not.toBe(b.root);
  });
  it("slotsAreNotPolicyOrder", () => {
    const k = generateKeyPair().privateKey;
    let moved = false;
    for (let i = 0; i < 20 && !moved; i++) {
      const dirs = buildPolicy(demo, 8, k, NOT_AFTER).bundles.orders!.proofs["gateway/orders/payment"]!.dirs;
      moved = dirs !== "LLLLLLLL";
    }
    expect(moved).toBe(true);
  });

  it("refusesARouteNodeTheSpecForbidsBeforeSigningAnything", () => {
    const { privateKey } = generateKeyPair();
    for (const node of ["", ".", "..", "a/b", "a\\b", "a|b", "x\ud800"]) {
      expect(() => buildPolicy([["gateway", node]], 4, privateKey, 4_102_444_800_000), JSON.stringify(node)).toThrow(/route node/);
    }
  });
});

describe("readProofBundleFile", () => {
  const bundle = () => buildPolicy(demo, 8, generateKeyPair().privateKey, NOT_AFTER).bundles.gateway!;

  it("reads a bundle in any member order and spacing", () => {
    const b = bundle();
    for (const text of [JSON.stringify(b, null, 2), printFile(b)]) expect(readProofBundleFile(utf8(text))).toEqual(b);
    expect(readProofBundleFile(utf8(printFile({ ...b, proofs: {} }))).proofs).toEqual({});
  });

  it("refuses a member the bundle does not define, and a proof its schema refuses", () => {
    const b = bundle();
    expect(() => readProofBundleFile(utf8(printFile({ ...b, note: "x" }))))
      .toThrow("a member the object does not define");
    const proof = b.proofs["gateway/orders"]!;
    expect(() => readProofBundleFile(utf8(printFile({ ...b, proofs: { "gateway/orders": { ...proof, extra: 1 } } }))))
      .toThrow("a member the object does not define");
    expect(() => readProofBundleFile(utf8(printFile({ ...b, proofs: { "gateway/orders": { ...proof, dirs: "X" } } }))))
      .toThrow("member dirs is not one L or R per sibling");
  });

  it("refuses a name in proofs that is not a route, without the name", () => {
    const proof = bundle().proofs["gateway/orders"]!;
    for (const route of ["gateway", "gateway/", "/orders", "gateway//orders", "gateway/../orders", "a|b/c"]) {
      expect(() => readProofBundleFile(utf8(printFile({ ...bundle(), proofs: { [route]: proof } }))), route)
        .toThrow(/^member proofs holds a name that is not a route$/);
    }
  });

  it("is exported from the core", () => expect("readProofBundleFile" in core).toBe(true));
});

// wire.md, Proof bundles: "each value a proof object, held to those of its checks that need no root": step 1, and
// step 3, a salt of exactly 16 bytes and siblings of exactly 32. A service refuses its own bundle at start-up,
// naming the member and never a value, where a received proof with the same fault reads and proves nothing.
describe("readProofBundleFile holds each proof to the checks that need no root", () => {
  const bundle = () => buildPolicy(demo, 8, generateKeyPair().privateKey, NOT_AFTER).bundles.gateway!;
  const file = (b: unknown) => utf8(printFile(b as never));
  const withProof = (edit: (p: core.MerkleProof) => unknown) => {
    const b = bundle();
    const route = Object.keys(b.proofs)[0]!;
    return file({ ...b, proofs: { ...b.proofs, [route]: edit(b.proofs[route]!) } });
  };
  const short = (text: string, n: number) => core.encode(decode(text).subarray(0, n));

  it("a bundle as the policy tool writes it reads", () => {
    const b = bundle();
    expect(readProofBundleFile(file(b))).toEqual({ ...b, proofs: { ...b.proofs } });
  });
  it("a salt that is not 16 bytes is refused, naming the member", () => {
    expect(() => readProofBundleFile(withProof((p) => ({ ...p, leafSalt: short(p.leafSalt, 15) })))).toThrow(new Error("member leafSalt is not 16 bytes of base64url"));
    expect(() => readProofBundleFile(withProof((p) => ({ ...p, leafSalt: "AB" })))).toThrow(new Error("member leafSalt is not 16 bytes of base64url"));
  });
  it("a sibling that is not 32 bytes, or not canonical base64url, is refused, naming the member", () => {
    const why = new Error("member siblings holds a value that is not 32 bytes of base64url");
    expect(() => readProofBundleFile(withProof((p) => ({ ...p, siblings: [short(p.siblings[0]!, 31), ...p.siblings.slice(1)] })))).toThrow(why);
    expect(() => readProofBundleFile(withProof((p) => ({ ...p, siblings: [...p.siblings.slice(0, -1), "AB"] })))).toThrow(why);
  });
  it("a proof that fails step 1 is refused as before", () => {
    expect(() => readProofBundleFile(withProof((p) => ({ ...p, dirs: p.dirs.slice(1) })))).toThrow("member dirs is not one L or R per sibling");
    expect(() => readProofBundleFile(withProof((p) => ({ ...p, note: "n" })))).toThrow("a member the object does not define");
  });
  it("proofBytes gives the salt and the siblings, and proofMembers exactly a proof's four members", () => {
    const b = bundle();
    const p = Object.values(b.proofs)[0]!;
    const bytes = core.proofBytes(p);
    expect([bytes.salt.length, bytes.siblings.length, ...new Set(bytes.siblings.map((s) => s.length))]).toEqual([16, 8, 32]);
    const more = { ...p, note: "not a proof's" } as core.MerkleProof;
    expect(core.proofMembers(more)).toEqual(p);
    // the token and the commitment are of the same four members, so the proof sent is the one committed to
    expect(core.encodeProof(more)).toBe(core.encodeProof(p));
    expect(core.commitProof(more)).toBe(core.commitProof(p));
    expect(core.commitProof(core.readProof(core.encodeProof(more)))).toBe(core.commitProof(more));
  });
});
