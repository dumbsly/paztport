// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { concat, randomBytes, utf8 } from "../../src/crypto/crypto.ts";
import { decode, encode } from "../../src/encoding/b64url.ts";
import { canonicalize, writeToken } from "../../src/encoding/jcs.ts";
import type { JsonValue } from "../../src/encoding/json.ts";
import { MalformedJson } from "../../src/encoding/json-rules.ts";
import {
  buildTree, commitProof, encodeProof, leafHash, nodeHash, parseProof, proofMembers, provesPath, readProof, verifyProof,
  type MerkleProof,
} from "../../src/policy/merkle.ts";

const paths = ["a/b", "a/c", "a/d"];
const leaves = () => paths.map((path) => ({ salt: randomBytes(16), path }));

describe("merkle", () => {
  it("leafHashRefusesALoneSurrogate", () => {
    expect(() => leafHash(randomBytes(16), "a/\ud800")).toThrow(TypeError);
    expect(leafHash(randomBytes(16), "a/\ud83d\ude00")).toHaveLength(32);
  });
  it("aLoneSurrogateRouteDoesNotVerifyAndDoesNotThrow", () => {
    const t = buildTree(leaves(), 8, "v1");
    expect(verifyProof(t.proofFor("a/b"), "a/\ud800", t.root)).toBe(false);
  });
  it("explicitSlotsProveAndPlace", () => {
    const two = leaves().slice(0, 2);
    const t = buildTree(two, 8, "v1", [5, 200]);
    for (const l of two) expect(verifyProof(t.proofFor(l.path), l.path, t.root)).toBe(true);
    // Slot 5 is binary 00000101, least significant bit first.
    expect(t.proofFor(two[0]!.path).dirs).toBe("RLRLLLLL");
  });
  it("duplicateOrOutOfRangeSlotsRefused", () => {
    expect(() => buildTree(leaves().slice(0, 2), 8, "v1", [3, 3])).toThrow();
    expect(() => buildTree(leaves().slice(0, 1), 8, "v1", [256])).toThrow();
    expect(() => buildTree(leaves().slice(0, 1), 8, "v1", [-1])).toThrow();
    expect(() => buildTree(leaves().slice(0, 2), 8, "v1", [1])).toThrow();
  });
  it("everyLeafProofVerifies", () => {
    const t = buildTree(leaves(), 8, "v1");
    for (const p of paths) {
      const proof = t.proofFor(p);
      expect(proof.siblings).toHaveLength(8);
      expect(proof.dirs).toHaveLength(8);
      expect(proof.rootId).toBe("v1");
      expect(verifyProof(proof, p, t.root)).toBe(true);
    }
  });
  it("proofFailsForOtherPath", () => {
    const t = buildTree(leaves(), 8, "v1");
    expect(verifyProof(t.proofFor("a/b"), "a/c", t.root)).toBe(false);
  });
  it("proofFailsForTamperedSibling", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    const sib = decode(proof.siblings[0]!);
    sib[0] = sib[0]! ^ 1;
    const bad = { ...proof, siblings: [encode(sib), ...proof.siblings.slice(1)] };
    expect(verifyProof(bad, "a/b", t.root)).toBe(false);
  });
  it("proofFailsWhenDirsLengthDiffers", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    expect(verifyProof({ ...proof, dirs: proof.dirs.slice(1) }, "a/b", t.root)).toBe(false);
  });
  it("proofFailsOnUndecodableSibling", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    expect(verifyProof({ ...proof, siblings: ["!!", ...proof.siblings.slice(1)] }, "a/b", t.root)).toBe(false);
  });
  it("tooManyLeavesThrows", () => {
    expect(() => buildTree(leaves(), 1, "v1")).toThrow();
  });
  it("encodeDecodeRoundTrip", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/c");
    const decoded = readProof(encodeProof(proof));
    expect(decoded).toEqual(proof);
    expect(Buffer.from(decode(encodeProof(proof))).toString()).toBe(canonicalize(proof));
    expect(Object.keys(JSON.parse(Buffer.from(decode(encodeProof(proof))).toString()))).toEqual([
      "dirs",
      "leafSalt",
      "rootId",
      "siblings",
    ]);
  });
  it("readProofRefusesGarbage", () => {
    expect(() => readProof("!!!")).toThrow(MalformedJson);
    expect(() => readProof(encode(utf8("not json")))).toThrow(MalformedJson);
    expect(() => readProof(writeToken({ leafSalt: 1 }))).toThrow("no member dirs");
  });
  it("readProofTakesExactlyTheProofsMembersFromItsBytes", () => {
    const proof = buildTree(leaves(), 8, "v1").proofFor("a/b");
    expect(() => readProof(writeToken({ ...proof, extra: "x" }))).toThrow("a member the object does not define");
    expect(() => readProof(writeToken({ ...proof, siblings: [1] }))).toThrow("siblings");
    expect(() => readProof(writeToken({ ...proof, siblings: "x" }))).toThrow("member siblings");
    const wireOrder =
      `{"leafSalt":"${proof.leafSalt}","siblings":${canonicalize(proof.siblings)},"dirs":"${proof.dirs}",` +
      `"rootId":"${proof.rootId}"}`;
    expect(() => readProof(encode(utf8(wireOrder)))).toThrow(MalformedJson);
    expect(readProof(encode(utf8(canonicalize(proof))))).toEqual(proof);
  });
  it("leafAndNodeAreDomainSeparated", () => {
    const salt = randomBytes(16);
    const p = "x/y";
    const l = leafHash(salt, p);
    expect(Buffer.from(l)).not.toEqual(Buffer.from(nodeHash(salt, utf8(p))));
    expect(Buffer.from(leafHash(salt, p))).toEqual(Buffer.from(l));
    expect(concat(salt, utf8(p)).length).toBe(16 + 3);
  });
  it("resaltedSuffixRouteRejected", () => {
    const full = "session/pi/mcp:github.create_pull_request";
    const salt = randomBytes(16);
    const t = buildTree([{ salt, path: full }], 8, "v1");
    const proof = t.proofFor(full);
    // SHA-256(0x00||salt||"session/"||suffix) == leaf of `full`: a longer salt re-splits the path.
    const resalted = { ...proof, leafSalt: encode(concat(salt, utf8("session/"))) };
    expect(verifyProof(resalted, "pi/mcp:github.create_pull_request", t.root)).toBe(false);
    expect(verifyProof(proof, full, t.root)).toBe(true);
  });
  it("shortSaltRejected", () => {
    const t = buildTree([{ salt: randomBytes(8), path: "a/b" }], 8, "v1");
    expect(verifyProof(t.proofFor("a/b"), "a/b", t.root)).toBe(false);
  });
  it("siblingWrongLengthRejected", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    for (const n of [31, 33, 0]) {
      const bad = { ...proof, siblings: [encode(randomBytes(n)), ...proof.siblings.slice(1)] };
      expect(verifyProof(bad, "a/b", t.root)).toBe(false);
    }
  });
  it("dirsWithXRejected", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/c"); // index 1: first direction is "R"
    expect(proof.dirs[0]).toBe("R");
    const bad = { ...proof, dirs: "X" + proof.dirs.slice(1) };
    expect(verifyProof(bad, "a/c", t.root)).toBe(false);
    expect(() => readProof(writeToken(bad))).toThrow();
    expect(() => readProof(writeToken({ ...proof, dirs: proof.dirs.toLowerCase() }))).toThrow();
    expect(readProof(writeToken(proof))).toEqual(proof);
  });
  it("aProofIsReadByStepOneOfTheProofChecks", () => {
    // wire.md, Proof object, step 1: exactly the four members, leafSalt, dirs and rootId strings, siblings an array
    // of strings, dirs matching ^[LR]*$ with one character per sibling
    const proof = buildTree(leaves(), 8, "v1").proofFor("a/b");
    const read = (p: unknown) => () => readProof(writeToken(p as JsonValue));
    expect(read({ ...proof, dirs: proof.dirs.slice(1) })).toThrow("member dirs is not one L or R per sibling");
    expect(read({ ...proof, siblings: proof.siblings.slice(1) })).toThrow("member dirs is not one L or R per sibling");
    expect(read({ ...proof, dirs: `${proof.dirs}\n` })).toThrow("member dirs is not one L or R per sibling");
    expect(read({ ...proof, siblings: [1, ...proof.siblings.slice(1)] })).toThrow("member siblings holds a value that is not a string");
    expect(read({ ...proof, siblings: [null, ...proof.siblings.slice(1)] })).toThrow("member siblings holds a value that is not a string");
    expect(read({ ...proof, leafSalt: 1 })).toThrow("member leafSalt is not a string");
    expect(read({ ...proof, rootId: null })).toThrow("member rootId is not a string");
    expect(read({ ...proof, dirs: 8 })).toThrow("member dirs is not a string");
    for (const member of ["dirs", "leafSalt", "rootId", "siblings"] as const) {
      const { [member]: _gone, ...rest } = proof;
      expect(read(rest), member).toThrow(`no member ${member}`);
    }
    expect(read({ ...proof, extra: "" })).toThrow("a member the object does not define");
    expect(read([proof])).toThrow("not an object");
    expect(read(proof)()).toEqual(proof);
    // a proof of no levels passes step 1
    const none = { dirs: "", leafSalt: "", rootId: "", siblings: [] };
    expect(read(none)()).toEqual(none);
    expect(parseProof(none)).toEqual(none);
  });
  it("aProofWhoseSaltOrSiblingIsOfAnotherLengthReadsAndProvesNothing", () => {
    // wire.md, Proof object: "A proof that passes step 1 reads; steps 2 to 5 decide only whether it proves." The
    // lengths of the salt and the siblings are step 3's.
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    const odd = [
      { ...proof, leafSalt: encode(randomBytes(8)) },
      { ...proof, leafSalt: encode(randomBytes(15)) },
      { ...proof, leafSalt: encode(randomBytes(17)) },
      { ...proof, leafSalt: proof.leafSalt + "A" },
      { ...proof, leafSalt: "" },
      ...[31, 33, 0].map((n) => ({ ...proof, siblings: [encode(randomBytes(n)), ...proof.siblings.slice(1)] })),
      { ...proof, siblings: ["!!", ...proof.siblings.slice(1)] },
    ];
    for (const p of odd) {
      const shown = JSON.stringify(p);
      expect(readProof(writeToken(p)), shown).toEqual(p);
      expect(parseProof(p), shown).toEqual(p);
      expect(verifyProof(p, "a/b", t.root), shown).toBe(false);
      expect(provesPath(p, "a/b", t.root, "v1"), shown).toBe(false);
      // it is a proof like any other to a stamp that commits to it
      expect(commitProof(p), shown).not.toBe(commitProof(proof));
    }
  });
  it("commitProofIsTheHashOfTheProofsCanonicalBytes", () => {
    // wire.md, The proof commitment: "" when the signer sends no proof, otherwise b64url(H(utf8(JCS(proof object))))
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    const hashed = (text: string) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("base64url");
    const jcs =
      `{"dirs":"${proof.dirs}","leafSalt":"${proof.leafSalt}","rootId":"v1",` +
      `"siblings":[${proof.siblings.map((s) => `"${s}"`).join(",")}]}`;
    expect(commitProof(proof)).toBe(hashed(jcs));
    expect(decode(commitProof(proof))).toHaveLength(32);
    // those are the bytes the proof travels as
    expect(commitProof(proof)).toBe(encode(createHash("sha256").update(decode(encodeProof(proof))).digest()));
    expect(commitProof(null)).toBe("");
    // the object's own member order does not matter, and a proof read from its token commits as the one written
    const { siblings, rootId, leafSalt, dirs } = proof;
    expect(commitProof({ siblings, rootId, leafSalt, dirs })).toBe(commitProof(proof));
    expect(commitProof(readProof(encodeProof(proof)))).toBe(commitProof(proof));
  });
  it("commitProofTellsAnyTwoProofsApart", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    const others = [
      t.proofFor("a/c"),
      { ...proof, rootId: "v2" },
      { ...proof, leafSalt: encode(randomBytes(16)) },
      { ...proof, dirs: proof.dirs.replace(/^./, (d) => (d === "L" ? "R" : "L")) },
      { ...proof, siblings: [...proof.siblings.slice(1), proof.siblings[0]!] },
      { dirs: "", leafSalt: "", rootId: "", siblings: [] },
    ];
    const commitments = new Set([commitProof(proof), ...others.map(commitProof)]);
    expect(commitments.size).toBe(others.length + 1);
    // the empty proof object is not the absence of a proof
    expect(commitments.has("")).toBe(false);
  });
  // wire.md, Proof object: a proof that fails step 1 is none received, so a stamp committing to one would be
  // PROOF_MISMATCH at every receiver. A signer never commits to one, and never writes its token.
  it("aProofThatFailsStepOneIsNeitherCommittedToNorEncoded", () => {
    const proof = buildTree(leaves(), 8, "v1").proofFor("a/b");
    const unreadable: [unknown, string][] = [
      [{ ...proof, dirs: `${proof.dirs}L` }, "member dirs is not one L or R per sibling"],
      [{ ...proof, dirs: proof.dirs.toLowerCase() }, "member dirs is not one L or R per sibling"],
      [{ ...proof, siblings: proof.siblings.slice(1) }, "member dirs is not one L or R per sibling"],
      [{ ...proof, siblings: [7, ...proof.siblings.slice(1)] }, "member siblings holds a value that is not a string"],
      [{ ...proof, siblings: "AAAA" }, "member siblings is not an array"],
      [{ ...proof, leafSalt: 1 }, "member leafSalt is not a string"],
      [{ ...proof, rootId: null }, "member rootId is not a string"],
      [{ ...proof, dirs: undefined }, "member dirs is not a string"],
    ];
    for (const [p, why] of unreadable) {
      const message = `a proof no receiver reads: ${why}`;
      expect(() => commitProof(p as MerkleProof), why).toThrow(message);
      expect(() => encodeProof(p as MerkleProof), why).toThrow(message);
      expect(() => proofMembers(p as MerkleProof), why).toThrow(message);
    }
    // members beyond the four are dropped, not refused: the proof sent and committed to is the four
    const more = { ...proof, extra: 1 } as MerkleProof;
    expect(commitProof(more)).toBe(commitProof(proof));
    expect(encodeProof(more)).toBe(encodeProof(proof));
  });
  it("provesPathChecksTheRootId", () => {
    const t = buildTree(leaves(), 8, "v1");
    const proof = t.proofFor("a/b");
    expect(provesPath(proof, "a/b", t.root, "v1")).toBe(true);
    expect(provesPath(proof, "a/c", t.root, "v1")).toBe(false);
    expect(provesPath(proof, "a/b", t.root, "v2")).toBe(false);
    expect(provesPath({ ...proof, dirs: "X" }, "a/b", t.root, "v1")).toBe(false);
  });
});
