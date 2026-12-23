// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { decode, encode } from "../../src/encoding/b64url.ts";
import { rawSign } from "../helpers/raw-sign.ts";
import { rootSigningBytes } from "../../src/policy/root.ts";
import { generateKeyPair, sign, utf8 } from "../../src/crypto/crypto.ts";
import { writeToken, writeWire } from "../../src/encoding/jcs.ts";
import type { JsonValue } from "../../src/encoding/json.ts";
import { signKeyring } from "../../src/policy/keyring.ts";
import { buildPolicy } from "../../src/policy/policy.ts";
import { signReplyCert } from "../../src/session/reply-cert.ts";
import {
  deriveSessionId, newNonce, readSessionReply, sessionReplySigningBytes, signSessionReply, type SessionReply, type SessionRequest,
} from "../../src/session/session.ts";
import { checkSessionReply, serverPolicyNotAfter } from "../../src/session/reply-check.ts";

/** An entry-key-form reply whose root window is 20 and keyring window 10. */
function reply(): SessionReply {
  const policy = generateKeyPair();
  const entry = generateKeyPair();
  const { signedRoot } = buildPolicy([["mcp-entry", "github-tools"]], 8, policy.privateKey, 20);
  const ring = signKeyring({ "mcp-entry": entry.publicKey }, policy.publicKey, policy.privateKey, 10);
  return signSessionReply(
    {
      serverRoot: signedRoot,
      serverPolicyKey: policy.publicKey,
      serverKeyring: ring.services,
      serverKeyringSig: ring.sig,
      serverKeyringNotAfter: 10,
      serverReplyCert: signReplyCert(policy.publicKey, "mcp-entry", entry.publicKey, 30, policy.privateKey),
      nonce: "n",
      sess: "s",
      status: "attested",
      disabled: [],
      extensions: [],
    },
    entry.privateKey,
  );
}

describe("serverPolicyNotAfter", () => {
  it("countsTheKeyringOnlyInTheEntryKeyForm", () => {
    const r = reply();
    expect(Object.hasOwn(r, "serverKeyringSig")).toBe(true);
    expect(serverPolicyNotAfter(r)).toBe(10);
    expect(serverPolicyNotAfter({ ...r, serverKeyringNotAfter: 30 })).toBe(20);
    // a reply the client's check refuses for a missing window fails every response check closed
    const { serverKeyringNotAfter: _k, ...noRingWindow } = r;
    expect(serverPolicyNotAfter(noRingWindow)).toBeNaN();
    // The policy-key form: its keyring is signed through the reply by the online policy key, so only the root is judged.
    const { serverKeyringSig: _s, serverReplyCert: _c, ...policyKeyForm } = r;
    expect(serverPolicyNotAfter(policyKeyForm)).toBe(20);
    expect(serverPolicyNotAfter({ ...policyKeyForm, serverRoot: null })).toBeNaN();
  });
});

describe("checkSessionReply", () => {
  const T = 5;
  /** A request and the attested, entry-key-form reply that answers it. */
  function handshake(status: "attested" | "unsafe" = "attested", extensions: string[] = [], services: Record<string, string> = {}) {
    const policy = generateKeyPair();
    const client = generateKeyPair();
    const entry = generateKeyPair();
    const { signedRoot } = buildPolicy([["mcp-entry", "github-tools"]], 8, policy.privateKey, 20);
    const clientRoot = buildPolicy([["pi", "mcp:github.t"]], 8, client.privateKey, 20).signedRoot;
    const ring = signKeyring({ "mcp-entry": entry.publicKey, ...services }, policy.publicKey, policy.privateKey, 10);
    const req: SessionRequest = {
      clientRoot,
      clientPolicyKey: client.publicKey,
      clientKeyring: {},
      clientKeyringSig: "x",
      clientKeyringNotAfter: 20,
      nonce: newNonce(),
    };
    const serverNonce = newNonce();
    const sess = deriveSessionId(clientRoot.sig, signedRoot.sig, req.nonce, serverNonce, req);
    const reply = signSessionReply(
      {
        serverRoot: signedRoot,
        serverPolicyKey: policy.publicKey,
        serverKeyring: ring.services,
        serverKeyringSig: ring.sig,
        serverKeyringNotAfter: 10,
        serverReplyCert: signReplyCert(policy.publicKey, "mcp-entry", entry.publicKey, 30, policy.privateKey),
        nonce: serverNonce,
        sess,
        status,
        disabled: [],
        extensions,
      },
      entry.privateKey,
    );
    return { req, reply, pin: policy.publicKey, entry: entry.privateKey, policy: policy.privateKey };
  }
  /** The reply's token, as the SDK writes it, with its members changed by `edit`. */
  const token = (r: object, edit: Record<string, unknown> = {}): string => writeToken({ ...r, ...edit } as JsonValue);
  /** `r` with `edit` applied and signed again by `key`, over every member it then has. */
  const resigned = (r: SessionReply, key: string, edit: Record<string, unknown>): string => {
    const { sig: _sig, ...body } = { ...r, ...edit };
    return token(body, { sig: encode(sign(key, "paztport-session-reply\n", writeWire(body as JsonValue))) });
  };
  it("namesEachOutcome", () => {
    const h = handshake();
    expect(checkSessionReply(token(h.reply), h.req, h.pin, "mcp-entry", T)).toBe("ATTESTED");
    const u = handshake("unsafe");
    expect(checkSessionReply(token(u.reply), u.req, u.pin, "mcp-entry", T)).toBe("UNSAFE");
    expect(checkSessionReply(token(h.reply, { disabled: "x" }), h.req, h.pin, "mcp-entry", T)).toBe("MALFORMED_REPLY");
    expect(checkSessionReply(token(h.reply, { serverKeyring: { "a/b": "mldsa44.AAAA" } }), h.req, h.pin, "mcp-entry", T)).toBe("MALFORMED_REPLY");
    expect(() => readSessionReply(token(h.reply, { serverKeyring: { "a/b": "mldsa44.AAAA" } }))).toThrow("member serverKeyring holds a name that is not a route node");
    expect(checkSessionReply(writeToken(null), h.req, h.pin, "mcp-entry", T)).toBe("MALFORMED_REPLY");
    expect(checkSessionReply(token(h.reply), h.req, generateKeyPair().publicKey, "mcp-entry", T)).toBe("PIN_MISMATCH");
    expect(checkSessionReply(token(h.reply), h.req, h.pin, "github-tools", T)).toBe("BAD_SIGNATURE");
    expect(checkSessionReply(token(h.reply, { sess: "other" }), h.req, h.pin, "mcp-entry", T)).toBe("BAD_SIGNATURE");
  });
  it("checksTheRequiredExtensionsOfAnAttestedReplyLast", () => {
    const listing = handshake("attested", ["influence"]);
    const bare = handshake();
    const check = (h: ReturnType<typeof handshake>, requires?: string[], pin = h.pin) =>
      checkSessionReply(token(h.reply), h.req, pin, "mcp-entry", T, requires);
    expect(check(listing, ["influence"])).toBe("ATTESTED");
    expect(check(bare, ["influence"])).toBe("EXTENSION_REQUIRED");
    expect(check(listing, ["influence", "other"])).toBe("EXTENSION_REQUIRED");
    expect(check(bare)).toBe("ATTESTED");
    expect(check(bare, [])).toBe("ATTESTED");
    // step 4 comes first, and an unsound reply is never EXTENSION_REQUIRED
    const unsafe = handshake("unsafe");
    expect(check(unsafe, ["influence"])).toBe("UNSAFE");
    expect(check(bare, ["influence"], generateKeyPair().publicKey)).toBe("PIN_MISMATCH");
    expect(checkSessionReply(token(bare.reply), bare.req, bare.pin, "github-tools", T, ["influence"])).toBe("BAD_SIGNATURE");
  });
  it("judgesTheWindowsAtTheClientsClock", () => {
    const h = handshake();
    expect(checkSessionReply(token(h.reply), h.req, h.pin, "mcp-entry", 10)).toBe("ATTESTED");
    expect(checkSessionReply(token(h.reply), h.req, h.pin, "mcp-entry", 11)).toBe("BAD_SIGNATURE");
  });
  it("aReplyInWireMemberOrderIsMalformed", () => {
    const h = handshake();
    const text = new TextDecoder().decode(decode(token(h.reply)));
    const at = text.lastIndexOf(',"status":');
    const statusFirst = `{${text.slice(at + 1, -1)},${text.slice(1, at)}}`;
    expect(checkSessionReply(encode(utf8(text)), h.req, h.pin, "mcp-entry", T)).toBe("ATTESTED");
    expect(checkSessionReply(encode(utf8(statusFirst)), h.req, h.pin, "mcp-entry", T)).toBe("MALFORMED_REPLY");
    expect(checkSessionReply(encode(utf8(`${text}\n`)), h.req, h.pin, "mcp-entry", T)).toBe("MALFORMED_REPLY");
  });
  it("aReplyWithAnExtraMemberIsMalformed", () => {
    const h = handshake();
    const check = (edit: Record<string, unknown>) =>
      checkSessionReply(resigned(h.reply, h.entry, edit), h.req, h.pin, "mcp-entry", T);
    expect(check({})).toBe("ATTESTED");
    expect(check({ serverEntry: "mcp-entry" })).toBe("MALFORMED_REPLY");
    expect(check({ serverReplyCert: { ...h.reply.serverReplyCert!, note: "added" } })).toBe("MALFORMED_REPLY");
    expect(check({ serverRoot: { ...h.reply.serverRoot!, note: "added" } })).toBe("MALFORMED_REPLY");
  });
  // sessions.md, The reply: nor does a reply read "whose serverPolicyKey, or a value of whose serverKeyring, is a
  // malformed key text"; its certificate is read as a reply certificate, whose key and policy are key texts
  it("aReplyHoldingAMalformedKeyTextIsMalformed", () => {
    const h = handshake();
    const check = (edit: Record<string, unknown>, pin = h.pin) =>
      checkSessionReply(resigned(h.reply, h.entry, edit), h.req, pin, "mcp-entry", T);
    const bare = h.pin.slice("ed25519.".length);
    for (const key of ["", "k", bare, "ed25519.", ".AAAA", "Ed25519.AAAA", `${"a".repeat(33)}.AAAA`, "ed25519.A"]) {
      // the pin is given as the same text, so step 2 would pass: the reply is refused at step 1
      expect(check({ serverPolicyKey: key }, key), key).toBe("MALFORMED_REPLY");
      expect(check({ serverKeyring: { ...h.reply.serverKeyring, other: key } }), key).toBe("MALFORMED_REPLY");
      expect(check({ serverReplyCert: { ...h.reply.serverReplyCert!, key } }), key).toBe("MALFORMED_REPLY");
      expect(check({ serverReplyCert: { ...h.reply.serverReplyCert!, policy: key } }), key).toBe("MALFORMED_REPLY");
    }
    expect(() => readSessionReply(resigned(h.reply, h.entry, { serverPolicyKey: bare }))).toThrow(new Error("member serverPolicyKey is not a key text"));
    expect(() => readSessionReply(resigned(h.reply, h.entry, { serverKeyring: { "mcp-entry": bare } })))
      .toThrow(new Error("member serverKeyring holds a value that is not a key text"));
  });
  it("aReplyWhoseKeyringHoldsAKeyTheClientCannotUseReadsAndIsChecked", () => {
    for (const key of ["mldsa44.AAAA", "ed25519.AAAA"]) {
      const h = handshake("attested", [], { next: key });
      expect(readSessionReply(token(h.reply)).serverKeyring.next).toBe(key);
      expect(checkSessionReply(token(h.reply), h.req, h.pin, "mcp-entry", T), key).toBe("ATTESTED");
    }
  });
  it("nothingVerifiesUnderAPinTheClientCannotUse", () => {
    // The pin holds the server policy key's own bytes under another suite's name. The reply is in the policy-key
    // form and names the pin text for text, so step 2 passes; its root and its own signature are the policy key's,
    // over the bytes that name `suite`. Nothing else is wrong with it, so only the pin's suite refuses it: under
    // the genuine key the same construction is attested.
    const h = handshake();
    const relabelled = `mldsa44.${h.pin.slice("ed25519.".length)}`;
    const underPin = (pin: string, suite: string): string => {
      const root = { ...h.reply.serverRoot! };
      root.sig = encode(rawSign(h.policy, rootSigningBytes(root.rootId, root.root, root.notAfter, suite)));
      const { sig: _sig, serverKeyringSig: _ringSig, serverKeyringNotAfter: _window, serverReplyCert: _cert, ...rest } = h.reply;
      const body = {
        ...rest, serverRoot: root, serverPolicyKey: pin,
        sess: deriveSessionId(h.req.clientRoot!.sig, root.sig, h.req.nonce, rest.nonce, h.req),
      };
      return token(body, { sig: encode(rawSign(h.policy, sessionReplySigningBytes(body, suite))) });
    };
    expect(checkSessionReply(underPin(h.pin, "ed25519"), h.req, h.pin, "mcp-entry", T)).toBe("ATTESTED");
    // signed over the bytes naming the pin's suite: a verifier that tried the pin's bytes as an Ed25519 key under
    // its own suite line would accept it
    expect(checkSessionReply(underPin(relabelled, "mldsa44"), h.req, relabelled, "mcp-entry", T)).toBe("BAD_SIGNATURE");
    // signed over the ed25519 bytes: a verifier that dropped the pin's suite name and verified as ed25519 would
    expect(checkSessionReply(underPin(relabelled, "ed25519"), h.req, relabelled, "mcp-entry", T)).toBe("BAD_SIGNATURE");
    for (const pin of ["mldsa44.AAAA", "ed25519.AAAA"]) {
      const reply = resigned(h.reply, h.entry, { serverPolicyKey: pin });
      expect(checkSessionReply(reply, h.req, pin, "mcp-entry", T), pin).toBe("BAD_SIGNATURE");
    }
    // the same bytes under two suite names are two keys
    expect(checkSessionReply(token(h.reply), h.req, relabelled, "mcp-entry", T)).toBe("PIN_MISMATCH");
  });
  it("neverThrowsOnWhatTheWireCarries", () => {
    const h = handshake();
    const shapes = [token({ serverRoot: 5 }), token(h.reply, { serverRoot: { rootId: 1 } })];
    for (const raw of [undefined, 1, "x", "not*base64url", writeToken([]), ...shapes]) {
      expect(checkSessionReply(raw as string, h.req, h.pin, "mcp-entry", T), String(raw)).toBe("MALFORMED_REPLY");
    }
  });
});
