// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { generateKeyPair, utf8 } from "../../src/crypto/crypto.ts";
import { encode } from "../../src/encoding/b64url.ts";
import { canonicalize, writeToken } from "../../src/encoding/jcs.ts";
import { printFile } from "../../src/encoding/json-file.ts";
import { MalformedJson } from "../../src/encoding/json-rules.ts";
import type { JsonValue } from "../../src/encoding/json.ts";
import * as core from "../../src/index.ts";
import {
  keyringSigningBytes, readKeyring, readKeyringFile, signKeyring, verifyKeyring, type SignedKeyring,
} from "../../src/policy/keyring.ts";
import { signRoot, verifyRoot } from "../../src/policy/root.ts";
import { isCurrent } from "../../src/policy/validity.ts";
import { rawSign } from "../helpers/raw-sign.ts";

const POLICY = generateKeyPair();
const OTHER = generateKeyPair();
const NOT_AFTER = 1_798_761_600_000;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const SERVICES = { pi: generateKeyPair().publicKey };

const signed = () => signKeyring(SERVICES, POLICY.publicKey, POLICY.privateKey, NOT_AFTER);
/** A keyring with no notAfter, signed by the policy key over its other fields alone. */
const unwindowed = () => ({
  policy: POLICY.publicKey,
  services: SERVICES,
  sig: encode(rawSign(POLICY.privateKey, utf8("paztport-keyring\ned25519\n" + canonicalize({ policy: POLICY.publicKey, services: SERVICES })))),
}) as unknown as SignedKeyring;
const text = (b: Uint8Array) => Buffer.from(b).toString("utf8");
/** The bytes of a key text, without its suite's name. */
const bare = (keyText: string) => keyText.slice(keyText.indexOf(".") + 1);
/** Texts that are not key text by the grammar (wire.md, Suites). */
const MALFORMED_KEYS = [
  "", bare(POLICY.publicKey), "ed25519", "ed25519.", ".AAAA", "Ed25519.AAAA", "ed_25519.AAAA", "ed--25519.AAAA",
  "-ed25519.AAAA", "ed25519-.AAAA", `${"a".repeat(33)}.AAAA`, "ed25519.AAAA.AAAA", "ed25519.A", "ed25519.AA==",
  "ed25519.AAA A", " ed25519.AAAA",
];
/** Key texts that are well formed and that this SDK cannot use: another suite, and bytes that are not a key. */
const UNUSABLE_KEYS = ["mldsa44.AAAA", "ed25519.AAAA", `mldsa44.${bare(POLICY.publicKey)}`, `${"a".repeat(32)}.AAAA`, "ml-dsa-44.AAAA"];

describe("keyring", () => {
  it("verifies only the signed services under the named policy key", () => {
    const p = generateKeyPair();
    const k = signKeyring({ a: "mldsa44.AAAA" }, p.publicKey, p.privateKey, NOT_AFTER);
    expect(verifyKeyring(k, p.publicKey)).toBe(true);
    expect(verifyKeyring({ ...k, services: { a: "mldsa44.AAAB" } }, p.publicKey)).toBe(false);
    expect(verifyKeyring(k, generateKeyPair().publicKey)).toBe(false);
    expect(verifyKeyring({ ...k, sig: "!" }, p.publicKey)).toBe(false);
  });

  it("verifies only a canonical signature text", () => {
    const k = signed();
    expect(verifyKeyring({ ...k, sig: k.sig + "==" }, POLICY.publicKey)).toBe(false);
  });

  it("signs the window, the policy key and services under a domain prefix and the suite's name", () => {
    expect(text(keyringSigningBytes("P", { a: "K" }, NOT_AFTER, "ed25519"))).toBe('paztport-keyring\ned25519\n{"notAfter":1798761600000,"policy":"P","services":{"a":"K"}}');
    expect(text(keyringSigningBytes("P", {}, MAX_SAFE, "ed25519"))).toBe('paztport-keyring\ned25519\n{"notAfter":9007199254740991,"policy":"P","services":{}}');
    expect(text(keyringSigningBytes("P", {}, 0, "mldsa44"))).toBe('paztport-keyring\nmldsa44\n{"notAfter":0,"policy":"P","services":{}}');
    for (const bad of [-1, MAX_SAFE + 1, 1.5, Number.NaN, undefined]) expect(() => keyringSigningBytes("P", {}, bad as number, "ed25519"), String(bad)).toThrow(TypeError);
  });

  it("the signature is the policy key's over those bytes, and no other bytes verify", () => {
    const k = signed();
    const over = (bytes: Uint8Array) => ({ ...k, sig: encode(rawSign(POLICY.privateKey, bytes)) });
    expect(over(keyringSigningBytes(k.policy, k.services, k.notAfter, "ed25519")).sig).toBe(k.sig);
    // the bytes of an earlier wire version, with no suite line, and the bytes under another suite's name
    const body = canonicalize({ notAfter: k.notAfter, policy: k.policy, services: k.services });
    expect(verifyKeyring(over(utf8(`paztport-keyring\n${body}`)), POLICY.publicKey)).toBe(false);
    expect(verifyKeyring(over(keyringSigningBytes(k.policy, k.services, k.notAfter, "mldsa44")), POLICY.publicKey)).toBe(false);
  });

  it("signKeyring refuses a policy key or a service's key that is not a key text, before signing", () => {
    for (const key of MALFORMED_KEYS) {
      expect(() => signKeyring({ pi: key }, POLICY.publicKey, POLICY.privateKey, NOT_AFTER), key).toThrow("a keyring holds key texts only");
      expect(() => signKeyring({ ...SERVICES, other: key }, POLICY.publicKey, POLICY.privateKey, NOT_AFTER), key).toThrow("a keyring holds key texts only");
      expect(() => signKeyring(SERVICES, key, POLICY.privateKey, NOT_AFTER), key).toThrow("a keyring holds key texts only");
    }
    expect(() => signKeyring({ pi: 5 as unknown as string }, POLICY.publicKey, POLICY.privateKey, NOT_AFTER)).toThrow("a keyring holds key texts only");
  });

  it("signKeyring's refusal of a key does not quote it", () => {
    const key = bare(SERVICES.pi);
    for (const attempt of [
      () => signKeyring({ pi: key }, POLICY.publicKey, POLICY.privateKey, NOT_AFTER),
      () => signKeyring(SERVICES, bare(POLICY.publicKey), POLICY.privateKey, NOT_AFTER),
    ]) {
      let message = "";
      try {
        attempt();
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).not.toBe("");
      for (const needle of ["MCow", key, bare(POLICY.publicKey)]) expect(message).not.toContain(needle);
    }
  });

  it("signKeyring signs a key it cannot use: one of another suite, or whose bytes are not a key", () => {
    for (const key of UNUSABLE_KEYS) {
      const k = signKeyring({ ...SERVICES, next: key }, POLICY.publicKey, POLICY.privateKey, NOT_AFTER);
      expect(k.services.next, key).toBe(key);
      expect(verifyKeyring(k, POLICY.publicKey), key).toBe(true);
    }
  });

  it("no keyring verifies under a policy key that cannot be used", () => {
    const k = signed();
    const relabelled = `mldsa44.${bare(POLICY.publicKey)}`;
    // the policy key's own Ed25519 signature over the bytes that name the other suite: trying the bytes as an
    // Ed25519 key would verify it
    const forged = { ...k, policy: relabelled, sig: "" };
    forged.sig = encode(rawSign(POLICY.privateKey, keyringSigningBytes(relabelled, k.services, k.notAfter, "mldsa44")));
    expect(verifyKeyring(forged, relabelled)).toBe(false);
    // and its signature over the bytes that name ed25519: dropping the key's suite name and verifying as ed25519
    // would verify it
    const stripped = { ...forged, sig: encode(rawSign(POLICY.privateKey, keyringSigningBytes(relabelled, k.services, k.notAfter, "ed25519"))) };
    expect(verifyKeyring(stripped, relabelled)).toBe(false);
    // the construction is sound: under the key's own text the same signature verifies
    const genuine = { ...k, sig: encode(rawSign(POLICY.privateKey, keyringSigningBytes(k.policy, k.services, k.notAfter, "ed25519"))) };
    expect(verifyKeyring(genuine, POLICY.publicKey)).toBe(true);
    for (const key of [...UNUSABLE_KEYS, ...MALFORMED_KEYS]) {
      expect(verifyKeyring({ ...k, policy: key }, key), key).toBe(false);
      expect(verifyKeyring(k, key), key).toBe(false);
    }
    // key texts are compared as text: the same bytes with no suite are not the pinned key
    expect(verifyKeyring({ ...k, policy: bare(POLICY.publicKey) }, POLICY.publicKey)).toBe(false);
  });

  // wire.md, Suites: a keyring holding text that is not a key text is one no reader takes, so it verifies for no one,
  // though the policy key signed exactly its bytes under this wire version's rules.
  it("a keyring holding a service key that is not a key text does not verify, though signed over its bytes", () => {
    for (const key of [bare(SERVICES.pi), "", "ed25519."]) {
      const services = { ...SERVICES, old: key };
      const sig = encode(rawSign(POLICY.privateKey, keyringSigningBytes(POLICY.publicKey, services, NOT_AFTER, "ed25519")));
      expect(verifyKeyring({ policy: POLICY.publicKey, services, sig, notAfter: NOT_AFTER }, POLICY.publicKey), key).toBe(false);
    }
    // the control: the same hand signature over key texts verifies, a key the SDK cannot use among them
    const services = { ...SERVICES, next: `mldsa44.${bare(SERVICES.pi)}` };
    const sig = encode(rawSign(POLICY.privateKey, keyringSigningBytes(POLICY.publicKey, services, NOT_AFTER, "ed25519")));
    expect(verifyKeyring({ policy: POLICY.publicKey, services, sig, notAfter: NOT_AFTER }, POLICY.publicKey)).toBe(true);
  });
  it("is exported from the core", () => {
    for (const name of ["signKeyring", "keyringSigningBytes", "verifyKeyring"]) expect(name in core, name).toBe(true);
  });

  it("signKeyring refuses a service name that is not a route node, before signing", () => {
    for (const name of ["", ".", "..", "a/b", "a\\b", "a|b"]) {
      expect(() => signKeyring({ [name]: SERVICES.pi }, POLICY.publicKey, POLICY.privateKey, NOT_AFTER), name).toThrow(/route node/);
    }
  });

  it("signKeyring signs only with a window", () => {
    for (const bad of [undefined, null, 1.5, -1, MAX_SAFE + 1, "1798761600000"]) {
      expect(() => signKeyring(SERVICES, POLICY.publicKey, POLICY.privateKey, bad as unknown as number), String(bad)).toThrow(TypeError);
    }
  });

  it("roundTrip", () => {
    const k = signed();
    expect(Object.keys(k)).toEqual(["policy", "services", "sig", "notAfter"]);
    expect(k).toEqual({ policy: POLICY.publicKey, services: SERVICES, sig: k.sig, notAfter: NOT_AFTER });
    expect(verifyKeyring(k, POLICY.publicKey)).toBe(true);
    expect(verifyKeyring(k, OTHER.publicKey)).toBe(false);
    const parsed = JSON.parse(JSON.stringify(k)) as SignedKeyring;
    expect(verifyKeyring(parsed, POLICY.publicKey)).toBe(true);
  });

  it("tamperedNotAfterFails", () => {
    const k = signed();
    expect(verifyKeyring({ ...k, notAfter: NOT_AFTER + 1 }, POLICY.publicKey)).toBe(false);
    expect(verifyKeyring({ ...k, services: { pi: OTHER.publicKey } }, POLICY.publicKey)).toBe(false);
  });

  it("a window is never lent to a signature that did not cover one", () => {
    expect(verifyKeyring({ ...unwindowed(), notAfter: NOT_AFTER }, POLICY.publicKey)).toBe(false);
  });

  it("a notAfter that is not an integer in range fails", () => {
    for (const base of [signed(), unwindowed()]) {
      for (const bad of [1.5, -1, MAX_SAFE + 1, "1798761600000", null, undefined, true, {}, []]) {
        expect(verifyKeyring({ ...base, notAfter: bad } as unknown as SignedKeyring, POLICY.publicKey), String(bad)).toBe(false);
      }
    }
  });

  it("currentAtNotAfter", () => {
    const k = signed();
    expect(isCurrent(k, NOT_AFTER - 1)).toBe(true);
    expect(isCurrent(k, NOT_AFTER)).toBe(true);
    expect(isCurrent(k, NOT_AFTER + 1)).toBe(false);
  });

  it("crossPrefix", () => {
    const root = signRoot(new Uint8Array(32), "v1", POLICY.privateKey, NOT_AFTER);
    expect(verifyKeyring({ ...signed(), sig: root.sig }, POLICY.publicKey), "a root signature as a keyring's").toBe(false);
    expect(verifyRoot({ ...root, sig: signed().sig }, POLICY.publicKey), "a keyring signature as a root's").toBe(false);
  });

  it("protoNotAfterIgnored", () => {
    // An inherited notAfter is not the keyring's own, so it neither verifies nor makes the keyring current.
    const inheriting = (k: object) => Object.assign(Object.create({ notAfter: NOT_AFTER }) as SignedKeyring, k);
    const { notAfter: _n, ...stripped } = signed();
    for (const k of [inheriting(stripped), inheriting(unwindowed())]) {
      expect(k.notAfter).toBe(NOT_AFTER);
      expect(verifyKeyring(k, POLICY.publicKey)).toBe(false);
      expect(isCurrent(k, 0)).toBe(false);
    }
  });

  it("verify never throws", () => {
    for (const bad of [null, undefined, 1, "x", [], {}, { ...signed(), services: null }, { ...signed(), sig: 1 }]) {
      expect(verifyKeyring(bad as unknown as SignedKeyring, POLICY.publicKey)).toBe(false);
    }
  });
  it("a keyring without notAfter never verifies and is never current, though signed over its other fields", () => {
    const k = unwindowed();
    expect(verifyKeyring(k, POLICY.publicKey)).toBe(false);
    expect(isCurrent(k, 0)).toBe(false);
  });
});

describe("readKeyringFile", () => {
  const malformed = (read: () => unknown) => {
    try {
      read();
    } catch (e) {
      return e as Error;
    }
    throw new Error("read");
  };

  it("a file in any member order and spacing loads", () => {
    const k = signed();
    // JSON.stringify's form, members in the object's order with no newline at the end, and Jackson's pretty form
    const stringified = JSON.stringify(k, null, 2);
    const pretty = [
      "{", '  "services" : {', `    "pi" : "${SERVICES.pi}"`, "  },", `  "policy" : "${k.policy}",`,
      `  "sig" : "${k.sig}",`, `  "notAfter" : ${NOT_AFTER}`, "}",
    ].join("\n");
    for (const text of [stringified, pretty, printFile(k)]) {
      const read = readKeyringFile(utf8(text));
      expect(read).toEqual(k);
      expect(verifyKeyring(read, POLICY.publicKey)).toBe(true);
    }
  });

  it("a notAfter written with a fraction is malformed", () => {
    const text = printFile(signed()).replace(`${NOT_AFTER},`, `${NOT_AFTER}.0,`);
    expect(text).toContain("1798761600000.0");
    const e = malformed(() => readKeyringFile(utf8(text)));
    expect(e).toBeInstanceOf(MalformedJson);
    expect((e as MalformedJson).step).toBe("parse");
  });

  it("an extra member is malformed", () => {
    const text = printFile({ ...signed(), note: "not signed" });
    expect(malformed(() => readKeyringFile(utf8(text))).message).toBe("a member the object does not define");
  });

  it("a service name that is not a route node is malformed, without the name", () => {
    for (const name of ["", ".", "..", "a/b", "a\\b", "a|b"]) {
      const text = printFile({ ...signed(), services: { [name]: SERVICES.pi } });
      expect(malformed(() => readKeyringFile(utf8(text))).message, name)
        .toBe("member services holds a name that is not a route node");
    }
  });

  it("refuses each member missing or of another type, naming it", () => {
    const k = signed();
    for (const name of ["notAfter", "policy", "services", "sig"]) {
      const { [name as keyof SignedKeyring]: _gone, ...rest } = k;
      expect(malformed(() => readKeyringFile(utf8(printFile(rest)))).message, name).toBe(`no member ${name}`);
    }
    const read = (v: object) => malformed(() => readKeyringFile(utf8(printFile(v as JsonValue)))).message;
    expect(read({ ...k, sig: 1 })).toBe("member sig is not a string");
    expect(read({ ...k, services: [] })).toBe("member services is not an object");
    expect(read({ ...k, services: { pi: 1 } })).toBe("member services holds a value that is not a string");
    expect(malformed(() => readKeyringFile(utf8(printFile([k])))).message).toBe("not an object");
  });

  it("a keyring that holds a malformed key text does not read, and the refusal names the member alone", () => {
    const k = signed();
    const read = (v: object) => malformed(() => readKeyringFile(utf8(printFile(v as JsonValue)))).message;
    for (const key of MALFORMED_KEYS) {
      expect(read({ ...k, policy: key }), key).toBe("member policy is not a key text");
      expect(read({ ...k, services: { pi: key } }), key).toBe("member services holds a value that is not a key text");
      expect(read({ ...k, services: { ...SERVICES, other: key } }), key).toBe("member services holds a value that is not a key text");
      expect(malformed(() => readKeyring(writeToken({ ...k, policy: key }))).message, key).toBe("member policy is not a key text");
      expect(malformed(() => readKeyring(writeToken({ ...k, services: { pi: key } }))).message, key)
        .toBe("member services holds a value that is not a key text");
    }
  });
  // a caller that names the file tells this refusal from any other by its type, and says what most often causes it
  it("the refusal of a malformed key text is a MalformedKeyText, and no other refusal is", () => {
    const k = signed();
    const read = (v: object) => malformed(() => readKeyringFile(utf8(printFile(v as JsonValue))));
    expect(read({ ...k, policy: bare(k.policy) })).toBeInstanceOf(core.MalformedKeyText);
    expect(read({ ...k, services: { pi: bare(SERVICES.pi) } })).toBeInstanceOf(core.MalformedKeyText);
    const { sig: _sig, ...unsigned } = k;
    expect(read(unsigned)).not.toBeInstanceOf(core.MalformedKeyText);
    expect(read({ ...k, policy: 7 })).not.toBeInstanceOf(core.MalformedKeyText);
    expect(core.MalformedKeyText.EARLIER_WIRE_VERSION).toBe(
      "a key that names no signature suite was written for an earlier wire version, so make new keys",
    );
  });

  it("a keyring that holds a key the reader cannot use reads, and the key is kept", () => {
    // wire.md, The signed keyring: one in a suite it does not implement, or whose bytes are not a key of its suite,
    // stays in the keyring and verifies nothing
    for (const key of UNUSABLE_KEYS) {
      const k = signKeyring({ ...SERVICES, next: key }, POLICY.publicKey, POLICY.privateKey, NOT_AFTER);
      for (const read of [readKeyringFile(utf8(printFile(k))), readKeyring(writeToken(k))]) {
        expect(read, key).toEqual(k);
        expect(verifyKeyring(read, POLICY.publicKey), key).toBe(true);
      }
      const under = { ...signed(), policy: key };
      expect(readKeyringFile(utf8(printFile(under))), key).toEqual(under);
      expect(verifyKeyring(under, key), key).toBe(false);
    }
  });

  it("readKeyring reads the token of the object keyring.json holds, and no other spelling of it", () => {
    const k = signed();
    expect(readKeyring(writeToken(k))).toEqual(k);
    const e = malformed(() => readKeyring(encode(utf8(printFile(k)))));
    expect((e as MalformedJson).step).toBe("canonical");
  });

  it("are exported from the core", () => {
    for (const name of ["readKeyringFile", "readKeyring"]) expect(name in core, name).toBe(true);
  });
});
