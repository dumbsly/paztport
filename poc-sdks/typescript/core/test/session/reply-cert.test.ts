// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { generateKeyPair, utf8 } from "../../src/crypto/crypto.ts";
import { encode } from "../../src/encoding/b64url.ts";
import { canonicalize } from "../../src/encoding/jcs.ts";
import type { JsonValue } from "../../src/encoding/json.ts";
import { printFile } from "../../src/encoding/json-file.ts";
import { MalformedJson } from "../../src/encoding/json-rules.ts";
import {
  readReplyCertFile, signReplyCert, replyCertSigningBytes, verifyReplyCert,
} from "../../src/session/reply-cert.ts";
import * as core from "../../src/index.ts";
import { rawSign } from "../helpers/raw-sign.ts";

const POLICY = generateKeyPair();
const OTHER = generateKeyPair();
const ENTRY = generateKeyPair();
const NOT_AFTER = 1_798_761_600_000;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;

const issued = () => signReplyCert(POLICY.publicKey, "mcp-entry", ENTRY.publicKey, NOT_AFTER, POLICY.privateKey);
/** The bytes of a key text, without its suite's name. */
const bare = (keyText: string) => keyText.slice(keyText.indexOf(".") + 1);
/** Texts that are not key text by the grammar (wire.md, Suites). */
const MALFORMED_KEYS = ["", bare(ENTRY.publicKey), "ed25519.", ".AAAA", "Ed25519.AAAA", `${"a".repeat(33)}.AAAA`, "ed25519.A", "ed25519.AAAA.AAAA"];
/** Key texts that are well formed and that this SDK cannot use. */
const UNUSABLE_KEYS = ["mldsa44.AAAA", "ed25519.AAAA", `mldsa44.${bare(POLICY.publicKey)}`];

describe("reply certificate", () => {
  it("signs the four fields under a domain prefix and the suite's name", () => {
    expect(Buffer.from(replyCertSigningBytes("P", "s", "K", NOT_AFTER, "ed25519")).toString("utf8")).toBe(
      'paztport-reply-cert\ned25519\n{"key":"K","notAfter":1798761600000,"policy":"P","svc":"s"}',
    );
    expect(Buffer.from(replyCertSigningBytes("P", "s", "K", MAX_SAFE, "ed25519")).toString("utf8")).toBe(
      'paztport-reply-cert\ned25519\n{"key":"K","notAfter":9007199254740991,"policy":"P","svc":"s"}',
    );
    expect(Buffer.from(replyCertSigningBytes("P", "s", "K", 0, "mldsa44")).toString("utf8")).toBe(
      'paztport-reply-cert\nmldsa44\n{"key":"K","notAfter":0,"policy":"P","svc":"s"}',
    );
  });

  it("the signature is the policy key's over those bytes, and no other bytes verify", () => {
    const c = issued();
    const over = (bytes: Uint8Array) => ({ ...c, sig: encode(rawSign(POLICY.privateKey, bytes)) });
    expect(over(replyCertSigningBytes(c.policy, c.svc, c.key, c.notAfter, "ed25519")).sig).toBe(c.sig);
    // the bytes of an earlier wire version, with no suite line, and the bytes under another suite's name
    const body = canonicalize({ key: c.key, notAfter: c.notAfter, policy: c.policy, svc: c.svc });
    expect(verifyReplyCert(over(utf8(`paztport-reply-cert\n${body}`)), POLICY.publicKey)).toBe(false);
    expect(verifyReplyCert(over(replyCertSigningBytes(c.policy, c.svc, c.key, c.notAfter, "mldsa44")), POLICY.publicKey)).toBe(false);
  });

  it("issuing refuses a policy key or a key that is not a key text, without quoting it", () => {
    for (const key of MALFORMED_KEYS) {
      expect(() => signReplyCert(POLICY.publicKey, "mcp-entry", key, NOT_AFTER, POLICY.privateKey), key)
        .toThrow(new Error("a reply certificate holds key texts only: a key here names no signature suite"));
      expect(() => signReplyCert(key, "mcp-entry", ENTRY.publicKey, NOT_AFTER, POLICY.privateKey), key)
        .toThrow(new Error("a reply certificate holds key texts only: a key here names no signature suite"));
    }
  });

  it("issuing signs for a key it cannot use: one of another suite, or whose bytes are not a key", () => {
    for (const key of UNUSABLE_KEYS) {
      const c = signReplyCert(POLICY.publicKey, "mcp-entry", key, NOT_AFTER, POLICY.privateKey);
      expect(c.key, key).toBe(key);
      expect(verifyReplyCert(c, POLICY.publicKey), key).toBe(true);
    }
  });

  it("no certificate verifies under a policy key that cannot be used", () => {
    const c = issued();
    const relabelled = `mldsa44.${bare(POLICY.publicKey)}`;
    // the policy key's own Ed25519 signature over the bytes that name the other suite: trying the bytes as an
    // Ed25519 key would verify it
    const forged = {
      ...c, policy: relabelled,
      sig: encode(rawSign(POLICY.privateKey, replyCertSigningBytes(relabelled, c.svc, c.key, c.notAfter, "mldsa44"))),
    };
    expect(verifyReplyCert(forged, relabelled)).toBe(false);
    // and its signature over the bytes that name ed25519: dropping the key's suite name and verifying as ed25519
    // would verify it
    const stripped = {
      ...forged, sig: encode(rawSign(POLICY.privateKey, replyCertSigningBytes(relabelled, c.svc, c.key, c.notAfter, "ed25519"))),
    };
    expect(verifyReplyCert(stripped, relabelled)).toBe(false);
    const genuine = { ...c, sig: encode(rawSign(POLICY.privateKey, replyCertSigningBytes(c.policy, c.svc, c.key, c.notAfter, "ed25519"))) };
    expect(verifyReplyCert(genuine, POLICY.publicKey)).toBe(true);
    for (const key of [...UNUSABLE_KEYS, ...MALFORMED_KEYS]) {
      expect(verifyReplyCert({ ...c, policy: key }, key), key).toBe(false);
      expect(verifyReplyCert(c, key), key).toBe(false);
    }
    // key texts are compared as text: the same bytes with no suite are not the pinned key
    expect(verifyReplyCert({ ...c, policy: bare(POLICY.publicKey) }, POLICY.publicKey)).toBe(false);
  });

  it("is exported from the core", () => {
    for (const name of ["signReplyCert", "replyCertSigningBytes", "verifyReplyCert"]) {
      expect(name in core, name).toBe(true);
    }
  });

  it("an issued certificate verifies under its policy key", () => {
    const c = issued();
    expect(c).toEqual({ policy: POLICY.publicKey, svc: "mcp-entry", key: ENTRY.publicKey, notAfter: NOT_AFTER, sig: c.sig });
    expect(verifyReplyCert(c, POLICY.publicKey)).toBe(true);
  });

  it("a tampered notAfter, svc or key fails", () => {
    const c = issued();
    expect(verifyReplyCert({ ...c, notAfter: c.notAfter + 1 }, POLICY.publicKey)).toBe(false);
    expect(verifyReplyCert({ ...c, svc: "github-tools" }, POLICY.publicKey)).toBe(false);
    expect(verifyReplyCert({ ...c, key: OTHER.publicKey }, POLICY.publicKey)).toBe(false);
  });

  it("one signed by another policy key fails", () => {
    const forged = signReplyCert(POLICY.publicKey, "mcp-entry", ENTRY.publicKey, NOT_AFTER, OTHER.privateKey);
    expect(verifyReplyCert(forged, POLICY.publicKey)).toBe(false);
  });

  it("one whose policy is not the pin fails", () => {
    const other = signReplyCert(OTHER.publicKey, "mcp-entry", ENTRY.publicKey, NOT_AFTER, OTHER.privateKey);
    expect(verifyReplyCert(other, OTHER.publicKey)).toBe(true);
    expect(verifyReplyCert(other, POLICY.publicKey)).toBe(false);
  });

  // wire.md, Suites: a certificate for text that is not a key text is one no reader takes, so it verifies for no
  // one, though the policy key signed exactly its bytes under this wire version's rules.
  it("a certificate for a key that is not a key text does not verify, though signed over its bytes", () => {
    const over = (key: string) => {
      const sig = encode(rawSign(POLICY.privateKey, replyCertSigningBytes(POLICY.publicKey, "mcp-entry", key, NOT_AFTER, "ed25519")));
      return { policy: POLICY.publicKey, svc: "mcp-entry", key, notAfter: NOT_AFTER, sig };
    };
    for (const key of MALFORMED_KEYS) expect(verifyReplyCert(over(key), POLICY.publicKey), key).toBe(false);
    // the control: the same hand signature for a key text verifies, whether or not the SDK can use the key
    for (const key of [ENTRY.publicKey, ...UNUSABLE_KEYS]) expect(verifyReplyCert(over(key), POLICY.publicKey), key).toBe(true);
  });

  it("other fields are ignored and unsigned", () => {
    const c = { ...issued(), note: "not signed" };
    expect(verifyReplyCert(c, POLICY.publicKey)).toBe(true);
  });

  it("malformed input never throws", () => {
    const c = issued();
    for (const bad of [
      { ...c, sig: "!" },
      { ...c, sig: undefined },
      { ...c, notAfter: -1 },
      { ...c, notAfter: MAX_SAFE + 1 },
      { ...c, notAfter: 1.5 },
      { ...c, notAfter: String(c.notAfter) },
      { ...c, svc: "x\ud800" },
      null,
      undefined,
      "cert",
      [],
    ]) {
      expect(verifyReplyCert(bad as never, POLICY.publicKey)).toBe(false);
    }
    expect(verifyReplyCert(c, "!")).toBe(false);
    expect(verifyReplyCert(c, undefined as never)).toBe(false);
  });

  it("issuing refuses an out-of-range notAfter", () => {
    for (const bad of [-1, MAX_SAFE + 1, 1.5, Number.NaN]) {
      expect(() => signReplyCert(POLICY.publicKey, "mcp-entry", ENTRY.publicKey, bad, POLICY.privateKey)).toThrow();
      expect(() => replyCertSigningBytes("P", "s", "K", bad, "ed25519")).toThrow();
    }
  });
});

describe("readReplyCertFile", () => {
  const malformed = (read: () => unknown) => {
    try {
      read();
    } catch (e) {
      return e as Error;
    }
    throw new Error("read");
  };

  it("a file in any member order and spacing loads", () => {
    const c = issued();
    for (const text of [JSON.stringify(c, null, 2), printFile(c)]) {
      const read = readReplyCertFile(utf8(text));
      expect(read).toEqual(c);
      expect(verifyReplyCert(read, POLICY.publicKey)).toBe(true);
    }
  });

  it("a notAfter written with a fraction is malformed", () => {
    const text = printFile(issued()).replace(`${NOT_AFTER},`, `${NOT_AFTER}.0,`);
    expect(text).toContain("1798761600000.0");
    const e = malformed(() => readReplyCertFile(utf8(text)));
    expect(e).toBeInstanceOf(MalformedJson);
    expect((e as MalformedJson).step).toBe("parse");
  });

  it("an extra member is malformed", () => {
    const text = printFile({ ...issued(), note: "not signed" });
    expect(malformed(() => readReplyCertFile(utf8(text))).message).toBe("a member the object does not define");
  });

  it("refuses each member missing, naming it", () => {
    const c = issued();
    for (const name of ["key", "notAfter", "policy", "sig", "svc"]) {
      const { [name as keyof typeof c]: _gone, ...rest } = c;
      expect(malformed(() => readReplyCertFile(utf8(printFile(rest)))).message, name).toBe(`no member ${name}`);
    }
  });

  it("a certificate whose key or policy is a malformed key text does not read, and the refusal names the member alone", () => {
    const c = issued();
    const read = (v: object) => malformed(() => readReplyCertFile(utf8(printFile(v as JsonValue)))).message;
    for (const key of MALFORMED_KEYS) {
      expect(read({ ...c, key }), key).toBe("member key is not a key text");
      expect(read({ ...c, policy: key }), key).toBe("member policy is not a key text");
    }
    expect(read({ ...c, key: 1 })).toBe("member key is not a string");
    expect(read({ ...c, policy: null })).toBe("member policy is not a string");
  });

  it("the refusal of a malformed key text is a MalformedKeyText, and no other refusal is", () => {
    const c = issued();
    const refusal = (v: object): unknown => {
      try {
        readReplyCertFile(utf8(printFile(v as JsonValue)));
      } catch (e) {
        return e;
      }
      throw new Error("read");
    };
    expect(refusal({ ...c, key: bare(c.key) })).toBeInstanceOf(core.MalformedKeyText);
    expect(refusal({ ...c, policy: bare(c.policy) })).toBeInstanceOf(core.MalformedKeyText);
    expect(refusal({ ...c, note: "x" })).not.toBeInstanceOf(core.MalformedKeyText);
    expect(refusal({ ...c, key: 7 })).not.toBeInstanceOf(core.MalformedKeyText);
  });

  it("a certificate for a key the reader cannot use, or under one, reads", () => {
    for (const key of UNUSABLE_KEYS) {
      const c = signReplyCert(POLICY.publicKey, "mcp-entry", key, NOT_AFTER, POLICY.privateKey);
      const read = readReplyCertFile(utf8(printFile(c)));
      expect(read, key).toEqual(c);
      expect(verifyReplyCert(read, POLICY.publicKey), key).toBe(true);
      const under = { ...issued(), policy: key };
      expect(readReplyCertFile(utf8(printFile(under))), key).toEqual(under);
      expect(verifyReplyCert(under, key), key).toBe(false);
    }
  });

  it("is exported from the core", () => expect("readReplyCertFile" in core).toBe(true));
});
