// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decode, encode } from "../../src/encoding/b64url.ts";
import { generateKeyPair, utf8 } from "../../src/crypto/crypto.ts";
import { verifyStrict } from "../../src/crypto/ed25519-strict.ts";
import { canonicalize, writeToken } from "../../src/encoding/jcs.ts";
import { MalformedJson } from "../../src/encoding/json-rules.ts";
import { prevOf, readChain, signStamp, signingBytes, verifyStamp } from "../../src/stamp/stamp.ts";
import { rawSign } from "../helpers/raw-sign.ts";

const { privateKey: key, publicKey } = generateKeyPair();
const F = { svc: "pi", inst: "pi-1", rid: "rid-1", ts: 1767225600000, sess: "sess-1", rcv: "mcp:github.create_pull_request", bind: "bind-1", ext: "ext-1", proof: "proof-1", prev: "prev-1" };
const stamp = signStamp(F, key);

/**
 * A token of `value`'s JCS bytes, written by the hashing rules, so a value no protocol writer writes still reaches
 * the reader.
 */
const token = (value: unknown): string => encode(utf8(canonicalize(value)));

describe("stamp", () => {
  it("signedBytesAreThePrefixThenTheSuiteThenTheJcsOfTheElevenMembers", () => {
    // the spec's worked example (wire.md, Fields and signed bytes)
    const s = { v: 5 as const, svc: "pi", inst: "pi-é", rid: "rid-1", ts: 1767225600000, sess: "", rcv: "local:read", bind: "bind-2", ext: "", proof: "", prev: "prev-2" };
    const text = 'paztport-stamp\ned25519\n{"bind":"bind-2","ext":"","inst":"pi-é","prev":"prev-2","proof":"","rcv":"local:read","rid":"rid-1","sess":"","svc":"pi","ts":1767225600000,"v":5}';
    expect(Buffer.from(signingBytes(s, "ed25519"))).toEqual(Buffer.from(text, "utf8"));
    expect(Buffer.from(signingBytes(s, "ed25519")).includes(Buffer.from([0x0a, 0x7b]))).toBe(true);
    expect(Buffer.from(signingBytes(s, "ed25519")).includes(Buffer.from([0xc3, 0xa9]))).toBe(true);
  });
  it("signedBytesCarryTheSuiteLineAndTheProofInJcsOrder", () => {
    // wire.md, Suites: utf8(domain prefix) ‖ utf8(suite) ‖ 0x0A ‖ body; `proof` sorts between `prev` and `rcv`
    const text = `paztport-stamp\ned25519\n${canonicalize({ v: 5, ...F })}`;
    expect(Buffer.from(signingBytes({ v: 5, ...F }, "ed25519"))).toEqual(Buffer.from(text, "utf8"));
    expect(text).toContain('"prev":"prev-1","proof":"proof-1","rcv":');
    // the suite named is the key's, so the same stamp under another suite signs other bytes
    const other = Buffer.from(signingBytes({ v: 5, ...F }, "mldsa44")).toString("utf8");
    expect(other).toBe(`paztport-stamp\nmldsa44\n${canonicalize({ v: 5, ...F })}`);
  });
  it("signStampSignsTheSignedBytesOfItsKeysSuite", () => {
    const bare = publicKey.slice("ed25519.".length);
    expect(verifyStrict(decode(bare), signingBytes(stamp, "ed25519"), decode(stamp.sig))).toBe(true);
    expect(verifyStrict(decode(bare), signingBytes(stamp, "mldsa44"), decode(stamp.sig))).toBe(false);
    // the bytes of a stamp of version 4, with no suite line, are not the ones signed
    const unsuited = utf8(`paztport-stamp\n${canonicalize({ v: 5, ...F })}`);
    expect(verifyStrict(decode(bare), unsuited, decode(stamp.sig))).toBe(false);
    expect(stamp.proof).toBe("proof-1");
    expect(verifyStrict(decode(bare), signingBytes({ ...stamp, proof: "" }, "ed25519"), decode(stamp.sig))).toBe(false);
  });
  it("signingBytesLeaveTheSignatureOut", () => {
    expect(signingBytes(stamp, "ed25519")).toEqual(signingBytes({ v: 5, ...F }, "ed25519"));
  });
  it("aPipeInAFieldSigns", () => {
    const s = signStamp({ ...F, rid: "a|b" }, key);
    expect(s.rid).toBe("a|b");
    expect(verifyStrict(decode(publicKey.slice("ed25519.".length)), signingBytes(s, "ed25519"), decode(s.sig))).toBe(true);
  });
  it("prevOfIsTheHashOfThePrefixAndTheSignaturesBytes", () => {
    // wire.md, Chains, Links: b64url(H(utf8("paztport-prev\n") ‖ sigBytes))
    const hashed = (sigBytes: Uint8Array): string =>
      createHash("sha256").update(Buffer.from("paztport-prev\n", "utf8")).update(sigBytes).digest("base64url");
    expect(prevOf(stamp.sig)).toBe(hashed(decode(stamp.sig)));
    expect(decode(prevOf(stamp.sig))).toHaveLength(32);
    expect(prevOf(stamp.sig)).not.toBe(stamp.sig);
    // a signature of any length has a prev: its suite gives the length, not the link
    expect(prevOf(encode(new Uint8Array(3)))).toBe(hashed(new Uint8Array(3)));
    expect(prevOf(encode(new Uint8Array(2420)))).toBe(hashed(new Uint8Array(2420)));
    expect(prevOf(signStamp({ ...F, ts: F.ts + 1 }, key).sig)).not.toBe(prevOf(stamp.sig));
  });
  it("prevOfRefusesASigThatIsNotCanonicalBase64url", () => {
    for (const sig of [`${stamp.sig}=`, "!!!", stamp.sig.slice(0, -1)]) {
      expect(() => prevOf(sig), sig).toThrow();
    }
  });
  it("refusesALoneSurrogateAndANoncharacter", () => {
    expect(() => signingBytes({ v: 5, ...F, rcv: "\uD800" }, "ed25519")).toThrow("stamp field rcv must not contain a lone surrogate or a noncharacter");
    expect(() => signingBytes({ v: 5, ...F, ext: "\uDC00x" }, "ed25519")).toThrow("stamp field ext must not contain a lone surrogate");
    expect(() => signStamp({ ...F, inst: "\uFFFE" }, key)).toThrow("stamp field inst must not contain a lone surrogate or a noncharacter");
    expect(() => signStamp({ ...F, sess: "\uFDD0" }, key)).toThrow("noncharacter");
    expect(() => signStamp({ ...F, prev: "\u{1FFFF}" }, key)).toThrow("noncharacter");
    expect(() => signStamp({ ...F, proof: "\uD800" }, key)).toThrow("stamp field proof must not contain a lone surrogate or a noncharacter");
    expect(() => signingBytes({ v: 5, ...F, inst: "\uFFFF" }, "ed25519")).toThrow("noncharacter");
  });
  it("signStampRefusesANegativeTs", () => {
    expect(() => signStamp({ ...F, ts: -1 }, key)).toThrow("ts");
    expect(() => signStamp({ ...F, ts: 2 ** 53 }, key)).toThrow("ts");
    expect(() => signStamp({ ...F, ts: 1.5 }, key)).toThrow("ts");
    expect(signStamp({ ...F, ts: 0 }, key).ts).toBe(0);
  });
  it("readChain", () => {
    expect(readChain(writeToken([stamp]))).toEqual([stamp]);
    expect(() => readChain(writeToken([{ ...stamp, v: 3 }]))).toThrow("member v is not 5");
    const { ext, ...noExt } = stamp;
    expect(() => readChain(writeToken([{ ...noExt, infl: ext }]))).toThrow("no member ext");
    expect(() => readChain(writeToken([{ ...stamp, infl: "" }]))).toThrow("a member the object does not define");
  });
  it("readChain takes only stamps with a string rcv and a canonical sig, naming the member it refuses", () => {
    const { rcv: _r, ...noRcv } = stamp;
    expect(() => readChain(writeToken([noRcv]))).toThrow("no member rcv");
    expect(() => readChain(writeToken([{ ...stamp, rcv: 1 }]))).toThrow("member rcv");
    expect(() => readChain(writeToken([{ ...stamp, ext: 1 }]))).toThrow("member ext");
    expect(() => readChain(writeToken([{ ...stamp, extra: 1 }]))).toThrow("a member the object does not define");
    for (const sig of [`${stamp.sig}=`, "!!!", stamp.sig.slice(0, -1)]) {
      expect(() => readChain(writeToken([{ ...stamp, sig }])), sig).toThrow("member sig is not canonical base64url");
    }
  });
  it("readChain refuses a stamp without proof, and one with a member more", () => {
    const { proof: _p, ...noProof } = stamp;
    expect(() => readChain(writeToken([noProof]))).toThrow("no member proof");
    expect(() => readChain(writeToken([stamp, noProof]))).toThrow("no member proof");
    expect(() => readChain(writeToken([{ ...stamp, proof: 1 }]))).toThrow("member proof");
    expect(() => readChain(writeToken([{ ...stamp, proof: null }]))).toThrow("member proof");
    expect(() => readChain(writeToken([{ ...stamp, proofs: "" }]))).toThrow("a member the object does not define");
  });
  it("readChain refuses a stamp of version 4, with its members or with these", () => {
    expect(() => readChain(writeToken([{ ...stamp, v: 4 }]))).toThrow("member v is not 5");
    const { proof: _p, ...v4 } = { ...stamp, v: 4 };
    expect(() => readChain(writeToken([v4]))).toThrow("no member proof");
  });
  it("readChain does not check the length of prev or proof, which are compared as text", () => {
    // wire.md, Stamp field rules: a value of another length matches nothing
    const odd = { ...stamp, prev: "x", proof: "not base64url at all" };
    expect(readChain(writeToken([odd]))).toEqual([odd]);
  });
  it("readChain refuses a stamp of another version, an empty chain and a non-array", () => {
    for (const v of [1, 2, 3, 4, 6]) {
      expect(() => readChain(writeToken([{ ...stamp, v }]))).toThrow();
      expect(() => readChain(writeToken([stamp, { ...stamp, v }]))).toThrow();
      expect(() => readChain(writeToken([{ ...stamp, v }, stamp]))).toThrow();
    }
    expect(() => readChain(writeToken([]))).toThrow();
    expect(() => readChain(writeToken("x"))).toThrow();
  });
  it("readChain refuses bytes that do not read: a negative or fractional ts, a noncharacter, a non-JCS order", () => {
    const tokens = [
      token([{ ...stamp, ts: -1 }]), token([{ ...stamp, ts: 1.5 }]), token([{ ...stamp, inst: "pi-\uFDD0" }]),
    ];
    for (const t of tokens) {
      expect(() => readChain(t)).toThrow(MalformedJson);
    }
    const reordered = `[{"v":5,${canonicalize(stamp).slice(1).replace(',"v":5}', "}")}]`;
    expect(() => readChain(encode(utf8(reordered)))).toThrow(MalformedJson);
    expect(() => readChain("not*base64url")).toThrow(MalformedJson);
  });
  it("theVersionIsWrittenOnce", () => {
    const src = new URL("../../src/", import.meta.url);
    const files = readdirSync(src, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    expect(files).toContain("stamp/stamp.ts");
    for (const f of files.filter((f) => f !== "stamp/stamp.ts")) {
      expect(readFileSync(new URL(f, src), "utf8"), f).not.toMatch(/\bv: [345]\b/);
    }
    // the MCP package signs and reads stamps through the core, so it writes no version either
    const mcp = new URL("../../../mcp/src/", import.meta.url);
    const mcpFiles = readdirSync(mcp, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    expect(mcpFiles).toContain("client.ts");
    for (const f of mcpFiles) {
      expect(readFileSync(new URL(f, mcp), "utf8"), `mcp/src/${f}`).not.toMatch(/\bv: [345]\b/);
    }
    // in stamp.ts itself, the only code lines that write a 3, a 4 or a 5 are the constant and the type's member
    const code = readFileSync(new URL("stamp/stamp.ts", src), "utf8").split("\n").filter((l) => !/^\s*(\/\/|\/\*\*?|\*)/.test(l));
    expect(code.filter((l) => /\b[345]\b/.test(l)).map((l) => l.trim())).toEqual(["export const STAMP_VERSION = 5;", "v: 5;"]);
  });
});

describe("signStamp without a field", () => {
  // A caller with no types, moving from version 4, gets the field's name, and nothing is signed.
  it("names a string field that is missing or of another type", () => {
    const { proof: _proof, ...version4 } = F;
    expect(() => signStamp(version4 as typeof F, key)).toThrow(new Error("stamp field proof must be a string"));
    expect(() => signStamp({ ...F, prev: 7 } as unknown as typeof F, key)).toThrow(new Error("stamp field prev must be a string"));
  });
});

// One signature under one key (wire.md, Fields and signed bytes): what check 3 asks of each stamp, and no more.
describe("verifyStamp", () => {
  const other = generateKeyPair();
  const bare = publicKey.slice("ed25519.".length);

  it("is true for a stamp under the key that signed it, whatever else a chain would refuse", () => {
    expect(verifyStamp(stamp, publicKey)).toBe(true);
    expect(verifyStamp(signStamp({ ...F, rid: "a|b", ts: 0, sess: "", proof: "", prev: "" }, key), publicKey)).toBe(true);
    // a `prev` that links to nothing and a receiver no route holds are a chain's to refuse, not this check's
    expect(verifyStamp(signStamp({ ...F, prev: "no-such-link", rcv: "nowhere" }, key), publicKey)).toBe(true);
  });

  it("is false under another key", () => {
    expect(verifyStamp(stamp, other.publicKey)).toBe(false);
    expect(verifyStamp(signStamp(F, other.privateKey), publicKey)).toBe(false);
  });

  it("is false once any signed member has changed", () => {
    for (const f of ["svc", "inst", "rid", "sess", "rcv", "bind", "ext", "proof", "prev"] as const) {
      expect(verifyStamp({ ...stamp, [f]: `${stamp[f]}x` }, publicKey), f).toBe(false);
      expect(verifyStamp({ ...stamp, [f]: "" }, publicKey), f).toBe(false);
    }
    expect(verifyStamp({ ...stamp, ts: stamp.ts + 1 }, publicKey)).toBe(false);
    expect(verifyStamp({ ...stamp, sig: signStamp({ ...F, ts: F.ts + 1 }, key).sig }, publicKey)).toBe(false);
  });

  it("is false for the key's bytes under another suite's name, and for a key that is not one", () => {
    expect(verifyStamp(stamp, `mldsa44.${bare}`)).toBe(false);
    expect(verifyStamp(stamp, `ed25519-x.${bare}`)).toBe(false);
    for (const k of [bare, "", "ed25519.", `Ed25519.${bare}`, `ed25519.${bare}=`, `ed25519.${bare.slice(0, -4)}`, "ed25519.AAAA", key, null, undefined, 7, {}]) {
      expect(verifyStamp(stamp, k as string), String(k).slice(0, 12)).toBe(false);
    }
  });

  it("is false for a signature over the bytes without the suite line, or under another suite's or domain's", () => {
    const body = canonicalize({ v: 5, ...F });
    const signedOver = (text: string) => ({ ...stamp, sig: encode(rawSign(key, utf8(text))) });
    expect(verifyStamp(signedOver(`paztport-stamp\ned25519\n${body}`), publicKey)).toBe(true);
    expect(verifyStamp(signedOver(`paztport-stamp\n${body}`), publicKey)).toBe(false);
    expect(verifyStamp(signedOver(`paztport-stamp\nmldsa44\n${body}`), publicKey)).toBe(false);
    expect(verifyStamp(signedOver(`paztport-root\ned25519\n${body}`), publicKey)).toBe(false);
    expect(verifyStamp(signedOver(body), publicKey)).toBe(false);
  });

  it("is false for a sig that is not canonical base64url, or not a signature's length", () => {
    for (const sig of [`${stamp.sig}=`, `${stamp.sig}\n`, ` ${stamp.sig}`, stamp.sig.replace(/.$/, "*"), stamp.sig.slice(0, -1), stamp.sig.slice(0, -4), `${stamp.sig}AAAA`, ""]) {
      expect(verifyStamp({ ...stamp, sig }, publicKey), sig).toBe(false);
    }
  });

  it("is false, and does not throw, for what is not a stamp", () => {
    for (const value of [undefined, null, 0, 1, true, "", "stamp", writeToken([stamp]), [], [stamp], () => stamp, Symbol("s"), 5n]) {
      expect(verifyStamp(value, publicKey), String(value).slice(0, 12)).toBe(false);
    }
    for (const m of ["v", "svc", "inst", "rid", "ts", "sess", "rcv", "bind", "ext", "proof", "prev", "sig"] as const) {
      const { [m]: _gone, ...without } = stamp;
      expect(verifyStamp(without, publicKey), `without ${m}`).toBe(false);
      for (const wrong of [null, undefined, 7, true, {}, ["x"]]) {
        if (m === "ts" && wrong === 7) continue;
        expect(verifyStamp({ ...stamp, [m]: wrong }, publicKey), `${m} ${JSON.stringify(wrong)}`).toBe(false);
      }
    }
    expect(verifyStamp({ ...stamp, sig: decode(stamp.sig) }, publicKey)).toBe(false);
    expect(verifyStamp({ ...stamp, inst: "\uD800" }, publicKey)).toBe(false);
    expect(verifyStamp({ ...stamp, more: "" }, publicKey)).toBe(false);
    // a member the prototype holds is not the object's own
    const { proof, ...noProof } = stamp;
    expect(verifyStamp(Object.assign(Object.create({ proof }), noProof), publicKey)).toBe(false);
  });

  it("is false for a stamp signed as another version, or with a ts no stamp holds", () => {
    const as = (members: Record<string, unknown>) => {
      const all = { v: 5, ...F, ...members };
      return { ...all, sig: encode(rawSign(key, utf8(`paztport-stamp\ned25519\n${canonicalize(all)}`))) };
    };
    expect(verifyStamp(as({}), publicKey)).toBe(true);
    for (const members of [{ v: 4 }, { v: 6 }, { v: "5" }, { ts: -1 }, { ts: 1.5 }, { ts: "1767225600000" }, { ts: 2 ** 53 }]) {
      expect(verifyStamp(as(members), publicKey), JSON.stringify(members)).toBe(false);
    }
  });
});
