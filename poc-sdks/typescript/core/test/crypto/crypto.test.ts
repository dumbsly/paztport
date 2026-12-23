// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decode, encode } from "../../src/encoding/b64url.ts";
import {
  concat, ED25519, generateKeyPair, isKeyText, isUsablePublicKey, keyPairMatches, privateKeyProblem, sha256, sign, signedBytes,
  suiteOf, utf8, verify,
} from "../../src/crypto/crypto.ts";
import { SMALL_ORDER_Y, verifyStrict } from "../../src/crypto/ed25519-strict.ts";
import { rawSign } from "../helpers/raw-sign.ts";

const DOMAIN = "paztport-test\n";
const M = utf8("m");
/** The bytes after the suite name and the dot. */
const bytesOf = (keyText: string): Buffer => Buffer.from(decode(keyText.slice(keyText.indexOf(".") + 1)));
/** Key text in the suite `ed25519` over `bytes`. */
const ed = (bytes: Uint8Array): string => `${ED25519}.${encode(bytes)}`;

// The control for the tests' raw signer: the tests that use it expect refusals, so a raw signer that had drifted would
// leave them passing for the wrong reason.
describe("the tests' raw signer", () => {
  it("overTheSdksSignedBytesGivesTheSdksSignatureAndOverOtherBytesAnother", () => {
    const { publicKey, privateKey } = generateKeyPair();
    const own = sign(privateKey, DOMAIN, M);
    const raw = rawSign(privateKey, signedBytes(DOMAIN, ED25519, M));
    expect(encode(raw)).toBe(encode(own));
    expect(verify(publicKey, DOMAIN, M, raw)).toBe(true);
    for (const other of [signedBytes(DOMAIN, "mldsa44", M), concat(utf8(DOMAIN), M)]) {
      const sig = rawSign(privateKey, other);
      expect(encode(sig)).not.toBe(encode(own));
      expect(verify(publicKey, DOMAIN, M, sig)).toBe(false);
    }
  });
});

describe("crypto", () => {
  it("sha256OfAbc", () => {
    expect(Buffer.from(sha256(utf8("abc"))).toString("hex")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
  it("generatedKeysAreKeyTextInTheSuiteEd25519", () => {
    const kp = generateKeyPair();
    expect(kp.publicKey.startsWith("ed25519.MCowBQYDK2VwAyEA")).toBe(true);
    expect(kp.privateKey.startsWith("ed25519.MC4CAQAwBQYDK2VwBCIEI")).toBe(true);
    expect(bytesOf(kp.publicKey).length).toBe(44);
    expect(bytesOf(kp.privateKey).length).toBe(48);
    expect([suiteOf(kp.publicKey), suiteOf(kp.privateKey)]).toEqual([ED25519, ED25519]);
    expect(isUsablePublicKey(kp.publicKey)).toBe(true);
  });
  it("signVerifyRoundTrip", () => {
    const kp = generateKeyPair();
    const sig = sign(kp.privateKey, DOMAIN, M);
    expect(verify(kp.publicKey, DOMAIN, M, sig)).toBe(true);
    expect(verify(kp.publicKey, DOMAIN, utf8("n"), sig)).toBe(false);
    expect(verify(kp.publicKey, "paztport-other\n", M, sig)).toBe(false);
  });
  it("signedBytesAreTheDomainTheSuiteALineFeedAndTheBody", () => {
    expect(Buffer.from(signedBytes("paztport-stamp\n", "ed25519", utf8("{}"))).toString("utf8")).toBe("paztport-stamp\ned25519\n{}");
    expect(Buffer.from(signedBytes("d\n", "a-b", new Uint8Array([0, 255]))).toString("hex")).toBe("640a612d620a00ff");
  });
  it("aSignatureIsOverTheSignedBytesAndNothingElse", () => {
    const kp = generateKeyPair();
    const sig = sign(kp.privateKey, DOMAIN, M);
    const spki = kp.publicKey.slice("ed25519.".length);
    expect(verifyStrict(decode(spki), signedBytes(DOMAIN, ED25519, M), sig)).toBe(true);
    // version 4's bytes, the prefix then the body with no suite line
    expect(verifyStrict(decode(spki), concat(utf8(DOMAIN), M), sig)).toBe(false);
  });
  it("verifyFalseOnWrongKey", () => {
    const a = generateKeyPair();
    const b = generateKeyPair();
    expect(verify(b.publicKey, DOMAIN, M, sign(a.privateKey, DOMAIN, M))).toBe(false);
  });
  it("verifyIsFalseNeverThrowsForAKeyItCannotUse", () => {
    const kp = generateKeyPair();
    const sig = sign(kp.privateKey, DOMAIN, M);
    const bare = kp.publicKey.slice("ed25519.".length);
    for (const key of ["not-a-key", "", bare, `mldsa44.${bare}`, `ed25519-mldsa44.${bare}`, "ed25519.AAAA", 7, null, undefined]) {
      expect(verify(key as string, DOMAIN, M, sig), String(key)).toBe(false);
    }
  });
  it("verifyIsFalseForAnEmptySignature", () => {
    const pair = generateKeyPair();
    expect(verify(pair.publicKey, DOMAIN, M, new Uint8Array())).toBe(false);
  });
  it("strictEncodingsConstantsAreTheVectors", () => {
    const vectors = JSON.parse(readFileSync(new URL("../../../../spec/vectors/ed25519.json", import.meta.url), "utf8"));
    expect(SMALL_ORDER_Y.map((y) => Buffer.from(y).toString("hex"))).toEqual(vectors.smallOrderY);
  });
  it("ed25519IsDeterministic", () => {
    const kp = generateKeyPair();
    expect(sign(kp.privateKey, DOMAIN, M)).toEqual(sign(kp.privateKey, DOMAIN, M));
  });
  it("signRefusesAKeyItCannotUseAndNeverQuotesIt", () => {
    const kp = generateKeyPair();
    const bare = kp.privateKey.slice("ed25519.".length);
    const short = ed(bytesOf(kp.privateKey).subarray(0, 47));
    for (const key of [bare, "not/a/key", `mldsa44.${bare}`, short, kp.publicKey, "ed25519.AAAA"]) {
      let message = "";
      try {
        sign(key, DOMAIN, M);
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message, key).not.toBe("");
      for (const needle of ["MC4CAQAw", "MCow", bare, key]) expect(message.includes(needle), key).toBe(false);
    }
  });
  // wire.md, Suites: a process's own private key it cannot use is an error at start-up. The reason is one of three,
  // and quotes nothing.
  it("privateKeyProblemSaysWhyAKeyCannotSignAndNothingOfTheKey", () => {
    const kp = generateKeyPair();
    const bare = kp.privateKey.slice("ed25519.".length);
    expect(privateKeyProblem(kp.privateKey)).toBeNull();
    const cases: [unknown, string][] = [
      [bare, "the private key is not a key text: it names no signature suite"],
      ["", "the private key is not a key text: it names no signature suite"],
      [7, "the private key is not a key text: it names no signature suite"],
      [undefined, "the private key is not a key text: it names no signature suite"],
      [`mldsa44.${bare}`, "the private key is in a signature suite this SDK does not implement"],
      [`ed25519-mldsa44.${bare}`, "the private key is in a signature suite this SDK does not implement"],
      ["ed25519.AAAA", "the private key is not an ed25519 private key"],
      [ed(bytesOf(kp.privateKey).subarray(0, 47)), "the private key is not an ed25519 private key"],
      [ed(Buffer.concat([bytesOf(kp.privateKey), Buffer.from([0])])), "the private key is not an ed25519 private key"],
      [kp.publicKey, "the private key is not an ed25519 private key"],
    ];
    for (const [key, why] of cases) {
      expect(privateKeyProblem(key), String(key)).toBe(why);
      // sign refuses the same keys with the same words
      if (typeof key === "string") expect(() => sign(key, DOMAIN, M), key).toThrow(new Error(why));
    }
  });
  it("keyPairMatchesOnlyItsOwnPair", () => {
    const a = generateKeyPair();
    const b = generateKeyPair();
    expect(keyPairMatches(a.privateKey, a.publicKey)).toBe(true);
    expect(keyPairMatches(a.privateKey, b.publicKey)).toBe(false);
  });
  it("keyPairMatchesFalseOnUnusableKeys", () => {
    const a = generateKeyPair();
    expect(keyPairMatches("not-a-key", a.publicKey)).toBe(false);
    expect(keyPairMatches(a.privateKey, "not-a-key")).toBe(false);
    expect(keyPairMatches(a.publicKey, a.publicKey)).toBe(false);
    // the same bytes under another suite name are another key
    expect(keyPairMatches(a.privateKey, `mldsa44.${a.publicKey.slice("ed25519.".length)}`)).toBe(false);
  });
  it("isKeyTextIsTheGrammarAlone", () => {
    const name32 = "a".repeat(32);
    for (const text of [generateKeyPair().publicKey, "mldsa44.AAAA", "ed25519-mldsa44.AAAA", `${name32}.AAAA`, "ed25519.AA", "0.AA", "a-0-b.AA"]) {
      expect(isKeyText(text), text).toBe(true);
    }
    const bare = generateKeyPair().publicKey.slice("ed25519.".length);
    for (const text of [
      bare, "", ".AAAA", "ed25519.", "Ed25519.AAAA", "ed25519..AAAA", "ed25519.AAAA.AAAA", "ed25519 .AAAA", "-ed.AAAA",
      "ed--x.AAAA", "ed25519-.AAAA", `${name32}a.AAAA`, "ed25519.AB", "ed25519.AA==", "ed25519.A", "ed25519.AA\n", "ed_25519.AA",
      7, null, undefined, {},
    ]) {
      expect(isKeyText(text), String(text)).toBe(false);
    }
  });
  it("suiteOfNamesTheSuiteAndThrowsOnMalformedTextWithoutQuotingIt", () => {
    expect(suiteOf("ed25519-mldsa44.AAAA")).toBe("ed25519-mldsa44");
    let message = "";
    try {
      suiteOf("MCowBQYDK2VwAyEA");
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).not.toBe("");
    expect(message.includes("MCow")).toBe(false);
  });
  it("isUsablePublicKeyAcceptsOnlyAnEd25519SpkiInTheSuiteEd25519", () => {
    const spki = (key: KeyObject): Uint8Array => key.export({ format: "der", type: "spki" });
    const x25519 = ed(spki(generateKeyPairSync("x25519").publicKey));
    const p256 = ed(spki(generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey));
    const own = generateKeyPair().publicKey;
    expect(isUsablePublicKey(own)).toBe(true);
    expect(isUsablePublicKey(own.slice("ed25519.".length))).toBe(false);
    expect(isUsablePublicKey(`mldsa44.${own.slice("ed25519.".length)}`)).toBe(false);
    expect(isUsablePublicKey(x25519)).toBe(false);
    expect(isUsablePublicKey(p256)).toBe(false);
    expect(isUsablePublicKey(42)).toBe(false);
    expect(isUsablePublicKey(undefined)).toBe(false);
    expect(isUsablePublicKey("")).toBe(false);
    expect(isUsablePublicKey("not base64url!")).toBe(false);
  });
  it("isUsablePublicKeyRefusesOtherBytesThatHoldAnEd25519Key", () => {
    // node:crypto decodes all three to the same Ed25519 key, but none is the 44-byte SPKI the signature rule accepts
    const spki = bytesOf(generateKeyPair().publicKey);
    const longForm = Buffer.concat([Buffer.from([0x30, 0x81, 0x2a]), spki.subarray(2)]);
    const trailingByte = Buffer.concat([spki, Buffer.from([0])]);
    const unusedBit = Buffer.from(spki);
    unusedBit[11] = 0x01;
    for (const key of [longForm, trailingByte, unusedBit]) {
      expect(isKeyText(ed(key))).toBe(true);
      expect(isUsablePublicKey(ed(key))).toBe(false);
      expect(verify(ed(key), DOMAIN, M, new Uint8Array(64))).toBe(false);
    }
  });
});
