// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { decode, encode } from "../../src/encoding/b64url.ts";
import { createHash } from "node:crypto";
import { generateKeyPair, randomBytes, utf8 } from "../../src/crypto/crypto.ts";
import { verifyStrict } from "../../src/crypto/ed25519-strict.ts";
import { canonicalize } from "../../src/encoding/jcs.ts";
import { keyringSigningBytes, signKeyring } from "../../src/policy/keyring.ts";
import { signReplyCert } from "../../src/session/reply-cert.ts";
import { rootSigningBytes, signRoot, verifyRoot, type SignedRoot } from "../../src/policy/root.ts";
import { isCurrent } from "../../src/policy/validity.ts";
import { checkSessionReply } from "../../src/session/reply-check.ts";
import {
  deriveSessionId,
  isAttestedSession,
  newNonce,
  opensSession,
  readSessionReply,
  sessionReplySigningBytes,
  sessionStatus,
  signSessionReply,
  verifySessionReply,
  type SessionReply,
  type SessionRequest,
} from "../../src/session/session.ts";
import { rawSign } from "../helpers/raw-sign.ts";

const ENTRY = "mcp-entry";
const NOW = 1_767_225_600_000;
/** Every live root and keyring here is valid until 2100-01-01. */
const NOT_AFTER = 4_102_444_800_000;

/** A root with no notAfter, signed by `key` over `id|root`: what a reader that took a missing window for none would accept. */
function unwindowedRoot(bytes: Uint8Array, id: string, key: string): SignedRoot {
  return { rootId: id, root: encode(bytes), sig: encode(rawSign(key, utf8(`${id}|${encode(bytes)}`))) } as unknown as SignedRoot;
}

/** Whether `sig` is the Ed25519 signature of `publicKey`'s key over a reply's signed bytes: the prefix, the suite, then the body's JCS. */
function signedTheReply(publicKey: string, body: object, sig: string): boolean {
  const bytes = utf8("paztport-session-reply\ned25519\n" + canonicalize(body));
  return verifyStrict(decode(publicKey.slice("ed25519.".length)), bytes, decode(sig));
}

/** A reply as the token a client receives: its value's JCS bytes, whatever the value holds. */
function token(reply: object): string {
  return encode(utf8(canonicalize(reply)));
}

/** Roots and a keyring on both sides, valid until NOT_AFTER. */
function world() {
  const clientPolicy = generateKeyPair();
  const serverPolicy = generateKeyPair();
  const clientRootBytes = randomBytes(32);
  const serverRootBytes = randomBytes(32);
  const clientRoot = signRoot(clientRootBytes, "v1", clientPolicy.privateKey, NOT_AFTER);
  const serverRoot = signRoot(serverRootBytes, "v2", serverPolicy.privateKey, NOT_AFTER);
  // the services' keys verify nothing here, so each is a well-formed key text of a suite no SDK builds
  const ring = signKeyring({ session: "mldsa44.AAAA" }, clientPolicy.publicKey, clientPolicy.privateKey, NOT_AFTER);
  const req: SessionRequest = {
    clientRoot,
    clientPolicyKey: clientPolicy.publicKey,
    clientKeyring: ring.services,
    clientKeyringSig: ring.sig,
    clientKeyringNotAfter: NOT_AFTER,
    nonce: newNonce(),
  };
  const body = (): Omit<SessionReply, "sig"> => {
    const serverNonce = newNonce();
    return {
      serverRoot,
      serverPolicyKey: serverPolicy.publicKey,
      serverKeyring: { "mcp-entry": "mldsa44.AAAB" },
      nonce: serverNonce,
      sess: deriveSessionId(req.clientRoot?.sig ?? null, serverRoot.sig, req.nonce, serverNonce, req),
      status: "attested",
      disabled: [],
      extensions: [],
    };
  };
  const pinned = [clientPolicy.publicKey];
  return { clientPolicy, serverPolicy, clientRootBytes, serverRootBytes, clientRoot, serverRoot, req, body, pinned };
}

describe("sessionStatus", () => {
  type World = ReturnType<typeof world>;
  /** sessionStatus at `now` (NOW) against the server's own root and keyring window (NOT_AFTER unless given). */
  const status = (
    w: World,
    req: SessionRequest = w.req,
    o: { serverRoot?: SignedRoot | null; serverKeyringNotAfter?: number; pinned?: string[]; now?: number } = {},
  ) =>
    sessionStatus(
      req,
      Object.hasOwn(o, "serverRoot") ? o.serverRoot! : w.serverRoot,
      Object.hasOwn(o, "serverKeyringNotAfter") ? o.serverKeyringNotAfter! : NOT_AFTER,
      w.serverPolicy.publicKey,
      o.pinned ?? w.pinned,
      o.now ?? NOW,
    );
  /** The request with the client's root re-signed until `notAfter`. */
  const withClientRoot = (w: World, notAfter: number): SessionRequest => ({ ...w.req, clientRoot: signRoot(w.clientRootBytes, "v1", w.clientPolicy.privateKey, notAfter) });
  /** The request with the client's keyring re-signed until `notAfter`, the window beside it. */
  const withClientKeyring = (w: World, notAfter: number): SessionRequest => {
    const ring = signKeyring(w.req.clientKeyring, w.clientPolicy.publicKey, w.clientPolicy.privateKey, notAfter);
    return { ...w.req, clientKeyringSig: ring.sig, clientKeyringNotAfter: notAfter };
  };

  it("bothRootsAttested", () => {
    expect(status(world())).toBe("attested");
  });
  it("missingClientRootUnsafe", () => {
    const w = world();
    expect(status(w, { ...w.req, clientRoot: null })).toBe("unsafe");
  });
  it("clientRootBadSigUnsafe", () => {
    const w = world();
    expect(status(w, { ...w.req, clientRoot: { ...w.clientRoot, sig: encode(randomBytes(64)) } })).toBe("unsafe");
  });
  it("missingServerRootUnsafe", () => {
    const w = world();
    expect(status(w, w.req, { serverRoot: null })).toBe("unsafe");
  });
  it("aClientPolicyKeyThatIsNotPinnedIsUnsafe", () => {
    const w = world();
    expect(status(w, w.req, { pinned: [generateKeyPair().publicKey] })).toBe("unsafe");
  });
  it("noPinnedClientKeysIsUnsafe", () => {
    const w = world();
    expect(status(w, w.req, { pinned: [] })).toBe("unsafe");
  });
  it("aKeyringAlteredSinceSigningIsUnsafe", () => {
    const w = world();
    expect(status(w, { ...w.req, clientKeyring: { session: "mldsa44.EVIL" } })).toBe("unsafe");
  });
  it("anEmptyPinNeverMatches", () => {
    const w = world();
    expect(status(w, w.req, { pinned: [""] })).toBe("unsafe");
    expect(status(w, { ...w.req, clientPolicyKey: "" }, { pinned: [""] })).toBe("unsafe");
  });
  it("anEmptyKeyringSignatureIsUnsafe", () => {
    const w = world();
    expect(status(w, { ...w.req, clientKeyringSig: "" })).toBe("unsafe");
  });
  it("clientKeyringNotAfterIsCoveredByTheKeyringSignature", () => {
    const w = world();
    expect(w.req.clientKeyringNotAfter).toBe(NOT_AFTER);
    expect(status(w)).toBe("attested");
    // moved or dropped in transit, the keyring signature fails (a request without one is malformed, so no server
    // reaches this; readSessionRequest refuses it)
    expect(status(w, { ...w.req, clientKeyringNotAfter: NOT_AFTER + 1 })).toBe("unsafe");
    const { clientKeyringNotAfter: _window, ...dropped } = w.req;
    expect(status(w, dropped as SessionRequest)).toBe("unsafe");
    for (const bad of [1.5, -1, 2 ** 53, "x", null, true, {}, []]) {
      expect(status(w, { ...w.req, clientKeyringNotAfter: bad } as unknown as SessionRequest), String(bad)).toBe("unsafe");
    }
  });
  it("anExpiredClientRootOrKeyringIsUnsafe", () => {
    const w = world();
    // each is current up to and including its notAfter, and not a millisecond after
    expect(status(w, withClientRoot(w, NOW))).toBe("attested");
    expect(status(w, withClientRoot(w, NOW), { now: NOW + 1 })).toBe("unsafe");
    expect(status(w, withClientKeyring(w, NOW))).toBe("attested");
    expect(status(w, withClientKeyring(w, NOW), { now: NOW + 1 })).toBe("unsafe");
    // a clock that is not a number never makes either current
    expect(status(w, w.req, { now: Number.NaN })).toBe("unsafe");
  });
  it("aClientRootOrKeyringWithoutAWindowIsUnsafe", () => {
    // each signed over its other fields alone, so only the missing window refuses it
    const w = world();
    expect(status(w, { ...w.req, clientRoot: unwindowedRoot(w.clientRootBytes, "v1", w.clientPolicy.privateKey) })).toBe("unsafe");
    const { clientKeyringNotAfter: _window, ...rest } = w.req;
    const ringSig = encode(rawSign(w.clientPolicy.privateKey, utf8("paztport-keyring\ned25519\n" + canonicalize({ policy: w.clientPolicy.publicKey, services: w.req.clientKeyring }))));
    expect(status(w, { ...rest, clientKeyringSig: ringSig } as SessionRequest)).toBe("unsafe");
  });
  it("aClientRootWhoseWindowWasMovedIsUnsafeByItsOwnSignature", () => {
    // an expired root with its window moved on: current by the moved value, so only the root's signature stops it
    const w = world();
    const expired = withClientRoot(w, NOW - 1).clientRoot!;
    const moved: SignedRoot = { ...expired, notAfter: NOT_AFTER };
    expect(isCurrent(moved, NOW)).toBe(true);
    expect(verifyRoot(moved, w.clientPolicy.publicKey)).toBe(false);
    expect(status(w, { ...w.req, clientRoot: moved })).toBe("unsafe");
  });
  it("aServerWhoseOwnRootOrKeyringIsNotCurrentOpensEverySessionUnsafe", () => {
    const w = world();
    const serverRootUntil = (notAfter: number) => signRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey, notAfter);
    expect(status(w, w.req, { serverRoot: serverRootUntil(NOW) })).toBe("attested");
    expect(status(w, w.req, { serverRoot: serverRootUntil(NOW), now: NOW + 1 })).toBe("unsafe");
    expect(status(w, w.req, { serverKeyringNotAfter: NOW })).toBe("attested");
    expect(status(w, w.req, { serverKeyringNotAfter: NOW, now: NOW + 1 })).toBe("unsafe");
    // a root with no window, and a keyring with none
    expect(status(w, w.req, { serverRoot: unwindowedRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey) })).toBe("unsafe");
    for (const bad of [undefined, 1.5, -1, 2 ** 53, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(status(w, w.req, { serverKeyringNotAfter: bad as number }), String(bad)).toBe("unsafe");
    }
  });
  // sessions.md, The session id, A root signature of the wrong length: "a client root whose sig is not the length its
  // key's suite gives is simply a root whose signature does not verify, and by Status the session is unsafe"
  it("aClientRootSignatureOfTheWrongLengthIsUnsafeNotARefusal", () => {
    const w = world();
    for (const n of [0, 1, 63, 65, 2420]) {
      const req = { ...w.req, clientRoot: { ...w.clientRoot, sig: encode(randomBytes(n)) } };
      expect(status(w, req), String(n)).toBe("unsafe");
    }
    const truncated = { ...w.req, clientRoot: { ...w.clientRoot, sig: encode(decode(w.clientRoot.sig).subarray(0, 63)) } };
    expect(status(w, truncated)).toBe("unsafe");
  });
  // sessions.md, Status: "a pinned client key the server cannot use opens that client's sessions unsafe"
  it("aPinnedClientKeyTheServerCannotUseOpensItsSessionsUnsafe", () => {
    const w = world();
    // the client's own key bytes under a suite no SDK builds, its root and keyring signed by that key over the
    // signed bytes that name the suite: trying the bytes as an Ed25519 key would verify both
    const relabelled = `mldsa44.${w.clientPolicy.publicKey.slice("ed25519.".length)}`;
    const root = { ...w.clientRoot };
    root.sig = encode(rawSign(w.clientPolicy.privateKey, rootSigningBytes(root.rootId, root.root, root.notAfter, "mldsa44")));
    const ringSig = encode(rawSign(
      w.clientPolicy.privateKey, keyringSigningBytes(relabelled, w.req.clientKeyring, NOT_AFTER, "mldsa44"),
    ));
    const req = { ...w.req, clientRoot: root, clientPolicyKey: relabelled, clientKeyringSig: ringSig };
    expect(status(w, req, { pinned: [relabelled] })).toBe("unsafe");
    // the genuine root, and the keyring signed over the bytes that name ed25519: dropping the pinned key's suite
    // name and verifying as ed25519 would verify both
    const strippedSig = encode(rawSign(
      w.clientPolicy.privateKey, keyringSigningBytes(relabelled, w.req.clientKeyring, NOT_AFTER, "ed25519"),
    ));
    const stripped = { ...w.req, clientPolicyKey: relabelled, clientKeyringSig: strippedSig };
    expect(status(w, stripped, { pinned: [relabelled] })).toBe("unsafe");
    // the construction is sound: the same request under the key's own text is attested
    const genuineSig = encode(rawSign(
      w.clientPolicy.privateKey, keyringSigningBytes(w.clientPolicy.publicKey, w.req.clientKeyring, NOT_AFTER, "ed25519"),
    ));
    expect(status(w, { ...w.req, clientKeyringSig: genuineSig })).toBe("attested");
    for (const key of ["mldsa44.AAAA", "ed25519.AAAA"]) {
      expect(status(w, { ...w.req, clientPolicyKey: key }, { pinned: [key] }), key).toBe("unsafe");
    }
    // pins are compared as text: the same bytes under another suite's name, or under none, are not the pinned key
    expect(status(w, w.req, { pinned: [relabelled] })).toBe("unsafe");
    expect(status(w, w.req, { pinned: [w.clientPolicy.publicKey.slice("ed25519.".length)] })).toBe("unsafe");
  });
  it("anInheritedClientKeyringNotAfterNeverCounts", () => {
    const w = world();
    const { clientKeyringNotAfter: _window, ...dropped } = w.req;
    const inheriting = (req: object) => Object.assign(Object.create({ clientKeyringNotAfter: NOT_AFTER }), req) as SessionRequest;
    expect(status(w, inheriting(dropped))).toBe("unsafe");
    // offline, the own-member rule stops it before any window is judged: an inherited window would make the keyring
    // signature verify
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(isAttestedSession(w.req, token(reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
    expect(isAttestedSession(inheriting(dropped), token(reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
});

describe("deriveSessionId", () => {
  const a = encode(randomBytes(64));
  const b = encode(randomBytes(64));
  const n1 = newNonce();
  const n2 = newNonce();
  const keys = { clientPolicyKey: "pk", clientKeyring: { session: "k" } };
  it("sessionIdDeterministic", () => {
    expect(deriveSessionId(a, b, n1, n2, keys)).toBe(deriveSessionId(a, b, n1, n2, keys));
  });
  it("sessionIdChangesWithEitherNonce", () => {
    const base = deriveSessionId(a, b, n1, n2, keys);
    expect(deriveSessionId(a, b, newNonce(), n2, keys)).not.toBe(base);
    expect(deriveSessionId(a, b, n1, newNonce(), keys)).not.toBe(base);
  });
  it("sessionIdChangesWithClientKeys", () => {
    const base = deriveSessionId(a, b, n1, n2, keys);
    expect(deriveSessionId(a, b, n1, n2, { ...keys, clientPolicyKey: "other" })).not.toBe(base);
    expect(deriveSessionId(a, b, n1, n2, { ...keys, clientKeyring: { session: "x" } })).not.toBe(base);
  });
  it("nullRootsNotInterchangeable", () => {
    expect(deriveSessionId(null, a, n1, n2, keys)).not.toBe(deriveSessionId(a, null, n1, n2, keys));
  });
  // sessions.md, The session id: "Each nonce MUST decode to exactly 16 bytes, and each root's sig that is present MUST
  // be canonical base64url, or there is no session id. A root's sig may decode to any number of bytes"
  it("aNonceThatIsNot16BytesThrows", () => {
    for (const n of [0, 15, 17, 32]) {
      expect(() => deriveSessionId(a, b, encode(randomBytes(n)), n2, keys), String(n)).toThrow();
      expect(() => deriveSessionId(a, b, n1, encode(randomBytes(n)), keys), String(n)).toThrow();
    }
    expect(() => deriveSessionId(a, b, `${n1}=`, n2, keys)).toThrow();
    expect(() => deriveSessionId(a, b, n1, "not base64url!", keys)).toThrow();
  });
  it("aRootSignatureThatIsNotCanonicalBase64urlThrows", () => {
    // a 64-byte signature's last character carries 4 unused bits, all zero: one with a bit set is not canonical
    const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const loose = a.slice(0, -1) + alpha[alpha.indexOf(a[a.length - 1]!) | 1];
    for (const bad of [`${a}=`, "!!", a.slice(0, -1), loose]) {
      expect(() => deriveSessionId(bad, b, n1, n2, keys), bad).toThrow();
      expect(() => deriveSessionId(a, bad, n1, n2, keys), bad).toThrow();
    }
  });
  it("aRootSignatureOfAnyLengthHasASessionId", () => {
    const ids = new Set([deriveSessionId(a, b, n1, n2, keys)]);
    for (const n of [0, 1, 63, 65, 2420]) {
      const sig = encode(randomBytes(n));
      ids.add(deriveSessionId(sig, b, n1, n2, keys));
      ids.add(deriveSessionId(a, sig, n1, n2, keys));
    }
    // each is 32 bytes, and each differs: the id binds the signature whatever its length
    for (const id of ids) expect(decode(id)).toHaveLength(32);
    expect(ids.size).toBe(11);
  });
  it("theIdIsTheSpecsLayoutOverTheHashOfEachRootSignature", () => {
    // sess = b64url(H(0x02 ‖ flags ‖ H(clientRootSig) ‖ H(serverRootSig) ‖ clientNonce ‖ serverNonce ‖ keysHash))
    const h = (...parts: Uint8Array[]) => createHash("sha256").update(Buffer.concat(parts)).digest();
    const keysHash = h(utf8(canonicalize({ clientKeyring: keys.clientKeyring, clientPolicyKey: keys.clientPolicyKey })));
    const short = encode(randomBytes(63));
    const id = (flags: number, ...roots: Uint8Array[]) =>
      h(Uint8Array.from([0x02, flags]), ...roots, decode(n1), decode(n2), keysHash).toString("base64url");
    expect(deriveSessionId(a, b, n1, n2, keys)).toBe(id(0x03, h(decode(a)), h(decode(b))));
    expect(deriveSessionId(short, b, n1, n2, keys)).toBe(id(0x03, h(decode(short)), h(decode(b))));
    expect(deriveSessionId(a, null, n1, n2, keys)).toBe(id(0x01, h(decode(a))));
    expect(deriveSessionId(null, b, n1, n2, keys)).toBe(id(0x02, h(decode(b))));
    expect(deriveSessionId(null, null, n1, n2, keys)).toBe(id(0x00));
  });
  it("theKeyringWindowIsNotInTheSessionId", () => {
    const w = world();
    const { clientKeyringNotAfter: _window, ...keys } = w.req;
    const sess = (req: SessionRequest | typeof keys) => deriveSessionId(w.clientRoot.sig, w.serverRoot.sig, n1, n2, req);
    expect(sess(w.req)).toBe(sess(keys));
    expect(sess({ ...w.req, clientKeyringNotAfter: NOT_AFTER + 1 })).toBe(sess(keys));
  });
  it("nonceIs16Bytes", () => {
    expect(newNonce().length).toBe(22);
  });
});

// sessions.md, The request: a server "MUST also open none when the nonce is not 16 bytes or the client root's sig is
// not canonical base64url … The length of a root's sig is not checked here"
describe("opensSession", () => {
  it("aRequestWithA16ByteNonceOpensOneWithOrWithoutARoot", () => {
    const w = world();
    expect(opensSession(w.req)).toBe(true);
    expect(opensSession({ ...w.req, clientRoot: null })).toBe(true);
  });
  it("aNonceThatIsNot16BytesOpensNone", () => {
    const w = world();
    for (const n of [0, 15, 17, 32]) {
      expect(opensSession({ ...w.req, nonce: encode(randomBytes(n)) }), String(n)).toBe(false);
      expect(opensSession({ ...w.req, clientRoot: null, nonce: encode(randomBytes(n)) }), String(n)).toBe(false);
    }
    for (const nonce of [`${w.req.nonce}=`, "not base64url!", w.req.nonce.slice(0, -1)]) {
      expect(opensSession({ ...w.req, nonce }), nonce).toBe(false);
    }
  });
  it("aClientRootSigThatIsNotCanonicalBase64urlOpensNone", () => {
    const w = world();
    for (const sig of [`${w.clientRoot.sig}=`, "!!", w.clientRoot.sig.slice(0, -1), "not base64url!"]) {
      expect(opensSession({ ...w.req, clientRoot: { ...w.clientRoot, sig } }), sig).toBe(false);
    }
  });
  it("aClientRootSigOfAnyLengthOpensOne", () => {
    const w = world();
    for (const n of [0, 1, 63, 65, 2420]) {
      const req = { ...w.req, clientRoot: { ...w.clientRoot, sig: encode(randomBytes(n)) } };
      expect(opensSession(req), String(n)).toBe(true);
      // and its session id exists
      expect(() => deriveSessionId(req.clientRoot.sig, w.serverRoot.sig, req.nonce, newNonce(), req)).not.toThrow();
    }
  });
  it("saysWhetherTheSessionIdExists", () => {
    const w = world();
    const serverNonce = newNonce();
    const requests: SessionRequest[] = [
      w.req,
      { ...w.req, clientRoot: null },
      { ...w.req, nonce: encode(randomBytes(15)) },
      { ...w.req, clientRoot: { ...w.clientRoot, sig: "!!" } },
      { ...w.req, clientRoot: { ...w.clientRoot, sig: encode(randomBytes(63)) } },
    ];
    for (const req of requests) {
      let derives = true;
      try {
        deriveSessionId(req.clientRoot?.sig ?? null, w.serverRoot.sig, req.nonce, serverNonce, req);
      } catch {
        derives = false;
      }
      expect(opensSession(req)).toBe(derives);
    }
  });
  it("neverThrows", () => {
    const w = world();
    for (const nonce of [undefined, null, 5, {}]) {
      expect(opensSession({ ...w.req, nonce } as unknown as SessionRequest), String(nonce)).toBe(false);
    }
    expect(opensSession({ ...w.req, clientRoot: { ...w.clientRoot, sig: 5 } } as unknown as SessionRequest)).toBe(false);
  });
});

describe("session reply", () => {
  it("replyVerifies", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
  });
  it("replyTamperedStatusFails", () => {
    const w = world();
    const reply = signSessionReply({ ...w.body(), status: "unsafe" }, w.serverPolicy.privateKey);
    expect(verifySessionReply({ ...reply, status: "attested" }, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("replyWrongPinnedKeyFails", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, w.req, generateKeyPair().publicKey, ENTRY, NOW)).toBe(false);
  });
  it("replySessMismatchFails", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, { ...w.req, nonce: newNonce() }, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("clientKeyringSwapFails", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, { ...w.req, clientKeyring: { session: "mldsa44.EVIL" } }, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    expect(verifySessionReply(reply, { ...w.req, clientPolicyKey: generateKeyPair().publicKey }, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("attestedWithNullRootRejected", () => {
    const w = world();
    const noServer = signSessionReply({ ...w.body(), serverRoot: null, sess: deriveSessionId(w.clientRoot.sig, null, w.req.nonce, w.body().nonce, w.req) }, w.serverPolicy.privateKey);
    expect(verifySessionReply(noServer, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    const body = w.body();
    const noClientReq = { ...w.req, clientRoot: null };
    const sess = deriveSessionId(null, w.serverRoot.sig, noClientReq.nonce, body.nonce, noClientReq);
    const reply = signSessionReply({ ...body, sess }, w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, noClientReq, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("nullServerRootReplyVerifies", () => {
    const w = world();
    const body = w.body();
    const sess = deriveSessionId(w.clientRoot.sig, null, w.req.nonce, body.nonce, w.req);
    const reply = signSessionReply({ ...body, serverRoot: null, sess, status: "unsafe" }, w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
  });
  it("replyTamperedKeyringOrDisabledFails", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(verifySessionReply({ ...reply, serverKeyring: { "mcp-entry": "mldsa44.EVIL" } }, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    expect(verifySessionReply({ ...reply, disabled: ["x"] }, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("replyBadServerRootFails", () => {
    const w = world();
    const bad = { ...w.serverRoot, sig: encode(randomBytes(64)) };
    const reply = signSessionReply({ ...w.body(), serverRoot: bad }, w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("replySignatureIsDomainSeparated", () => {
    const w = world();
    const body = w.body();
    const reply = signSessionReply(body, w.serverPolicy.privateKey);
    expect(signedTheReply(w.serverPolicy.publicKey, body, reply.sig)).toBe(true);
    // a signature over the bare canonical body (no domain prefix) is not accepted
    const bare = encode(rawSign(w.serverPolicy.privateKey, utf8(canonicalize(body))));
    expect(verifySessionReply({ ...reply, sig: bare }, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    // nor is one over the prefix and the body with no suite line between them, as an earlier wire version signed,
    // or over the suite line with no prefix
    for (const text of [`paztport-session-reply\n${canonicalize(body)}`, `ed25519\n${canonicalize(body)}`]) {
      const sig = encode(rawSign(w.serverPolicy.privateKey, utf8(text)));
      expect(verifySessionReply({ ...reply, sig }, w.req, w.serverPolicy.publicKey, ENTRY, NOW), text.slice(0, 12)).toBe(false);
    }
  });
  it("theSignedBytesAreThePrefixTheSuiteAndTheReplyWithoutItsSig", () => {
    const w = world();
    const body = w.body();
    const reply = signSessionReply(body, w.serverPolicy.privateKey);
    const text = (bytes: Uint8Array) => Buffer.from(bytes).toString("utf8");
    expect(text(sessionReplySigningBytes(body, "ed25519"))).toBe(`paztport-session-reply\ned25519\n${canonicalize(body)}`);
    expect(text(sessionReplySigningBytes(body, "mldsa44"))).toBe(`paztport-session-reply\nmldsa44\n${canonicalize(body)}`);
    // a sig among the reply's members is left out
    expect(sessionReplySigningBytes(reply, "ed25519")).toEqual(sessionReplySigningBytes(body, "ed25519"));
    expect(reply.sig).toBe(encode(rawSign(w.serverPolicy.privateKey, sessionReplySigningBytes(body, "ed25519"))));
  });
  it("aReplyUnderAPinTheClientCannotUseDoesNotVerify", () => {
    const w = world();
    const relabelled = `mldsa44.${w.serverPolicy.publicKey.slice("ed25519.".length)}`;
    // the server's root and reply, each signed by its policy key over the signed bytes that name the other suite
    const root = { ...w.serverRoot };
    root.sig = encode(rawSign(w.serverPolicy.privateKey, rootSigningBytes(root.rootId, root.root, root.notAfter, "mldsa44")));
    const base = w.body();
    const body = {
      ...base, serverRoot: root, serverPolicyKey: relabelled,
      sess: deriveSessionId(w.clientRoot.sig, root.sig, w.req.nonce, base.nonce, w.req),
    };
    const reply = { ...body, sig: encode(rawSign(w.serverPolicy.privateKey, sessionReplySigningBytes(body, "mldsa44"))) };
    expect(verifySessionReply(reply, w.req, relabelled, ENTRY, NOW)).toBe(false);
    expect(checkSessionReply(token(reply), w.req, relabelled, ENTRY, NOW)).toBe("BAD_SIGNATURE");
    expect(isAttestedSession(w.req, token(reply), relabelled, ENTRY, NOW)).toBe(false);
    // the genuine root, and the reply signed over the bytes that name ed25519: dropping the pin's suite name and
    // verifying as ed25519 would verify both
    const strippedBody = {
      ...base, serverPolicyKey: relabelled,
      sess: deriveSessionId(w.clientRoot.sig, w.serverRoot.sig, w.req.nonce, base.nonce, w.req),
    };
    const stripped = { ...strippedBody, sig: encode(rawSign(w.serverPolicy.privateKey, sessionReplySigningBytes(strippedBody, "ed25519"))) };
    expect(checkSessionReply(token(stripped), w.req, relabelled, ENTRY, NOW)).toBe("BAD_SIGNATURE");
  });
  it("aServerRootSignatureOfTheWrongLengthFailsTheSignatureAndDoesNotThrow", () => {
    // sessions.md, the client's check, step 3: "The length of that sig is not checked on its own: one of the wrong
    // length does not verify."
    const w = world();
    const base = w.body();
    const root = { ...w.serverRoot, sig: encode(randomBytes(63)) };
    const body = { ...base, serverRoot: root, sess: deriveSessionId(w.clientRoot.sig, root.sig, w.req.nonce, base.nonce, w.req) };
    const reply = signSessionReply(body, w.serverPolicy.privateKey);
    expect(checkSessionReply(token(reply), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("BAD_SIGNATURE");
    // one that is not canonical base64url gives no session id, and fails there too
    const loose = signSessionReply({ ...base, serverRoot: { ...w.serverRoot, sig: `${w.serverRoot.sig}=` } }, w.serverPolicy.privateKey);
    expect(checkSessionReply(token(loose), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("BAD_SIGNATURE");
  });
  it("signSessionReplyIgnoresStraySig", () => {
    const w = world();
    const body = w.body();
    const clean = signSessionReply(body, w.serverPolicy.privateKey);
    const stray = signSessionReply({ ...body, sig: "stray" } as Omit<SessionReply, "sig">, w.serverPolicy.privateKey);
    expect(stray.sig).not.toBe("stray");
    expect(stray).toEqual(clean); // Ed25519 is deterministic: same body, same signature
    expect(verifySessionReply(stray, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
  });
  it("aServerRootThatIsNotCurrentFailsLiveInThePolicyKeyForm", () => {
    const w = world();
    const at = (root: SignedRoot) => {
      const body = { ...w.body(), serverRoot: root };
      const sess = deriveSessionId(w.clientRoot.sig, root.sig, w.req.nonce, body.nonce, w.req);
      return signSessionReply({ ...body, sess }, w.serverPolicy.privateKey);
    };
    const untilNow = at(signRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey, NOW));
    expect(verifySessionReply(untilNow, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
    expect(verifySessionReply(untilNow, w.req, w.serverPolicy.publicKey, ENTRY, NOW + 1)).toBe(false);
    expect(verifySessionReply(untilNow, w.req, w.serverPolicy.publicKey, ENTRY, Number.NaN)).toBe(false);
    const unwindowed = at(unwindowedRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey));
    expect(checkSessionReply(token(unwindowed), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("MALFORMED_REPLY");
    expect(verifySessionReply(unwindowed, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    // offline the lifetime is judged at the record's time, and a root without one is never attested
    expect(isAttestedSession(w.req, token(untilNow), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
    expect(isAttestedSession(w.req, token(untilNow), w.serverPolicy.publicKey, ENTRY, NOW + 1)).toBe(false);
    expect(isAttestedSession(w.req, token(unwindowed), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("anUnsafeReplyIsJudgedTheSame", () => {
    // a degraded server says "unsafe" over its expired root; the client takes its replacement path either way
    const w = world();
    const root = signRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey, NOW);
    const body = { ...w.body(), serverRoot: root, status: "unsafe" as const, disabled: ["x"] };
    const reply = signSessionReply({ ...body, sess: deriveSessionId(w.clientRoot.sig, root.sig, w.req.nonce, body.nonce, w.req) }, w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW + 1)).toBe(false);
  });
  it("aServerKeyringNotAfterInThePolicyKeyFormFails", () => {
    // a keyring window with no keyring signature beside it, live and offline, like either form field without the other
    const w = world();
    const reply = signSessionReply({ ...w.body(), serverKeyringNotAfter: NOT_AFTER }, w.serverPolicy.privateKey);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    expect(isAttestedSession(w.req, token(reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
});

describe("isAttestedSession", () => {
  it("anAttestedReplyWithBothRootsIsAttested", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(isAttestedSession(w.req, token(reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
  });
  it("anyFlawIsNotAttested", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    // another pin, a tampered reply, an unsafe one
    expect(isAttestedSession(w.req, token(reply), generateKeyPair().publicKey, ENTRY, NOW)).toBe(false);
    const tampered = token({ ...reply, sess: "AAAA" });
    expect(isAttestedSession(w.req, tampered, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    const unsafe = signSessionReply({ ...w.body(), status: "unsafe" }, w.serverPolicy.privateKey);
    expect(isAttestedSession(w.req, token(unsafe), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    // the reply binds the client root's signature, not its contents: those must verify against the client policy key
    const swapped = { ...w.req, clientRoot: { ...w.clientRoot, root: encode(randomBytes(32)) } };
    expect(isAttestedSession(swapped, token(reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    // no client root
    const noClient = { ...w.req, clientRoot: null };
    const body = w.body();
    const sess = deriveSessionId(null, w.serverRoot.sig, noClient.nonce, body.nonce, noClient);
    const noClientReply = token(signSessionReply({ ...body, sess, status: "unsafe" }, w.serverPolicy.privateKey));
    expect(isAttestedSession(noClient, noClientReply, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    // what a recorded file may hold instead of a reply
    expect(isAttestedSession(w.req, token({} as SessionReply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  // "attested only when … the reply passes the client's check": its shape check included, so a reply the server
  // signed that the live client answers MALFORMED_REPLY is never attested offline either.
  it.each([
    ["no extensions member", undefined],
    ["null", null],
    ["an object", {}],
    ["unsorted names", ["b", "a"]],
    ["a name twice", ["a", "a"]],
    ["a name that is not an extension name", ["A"]],
    ["a number", [1]],
  ])("aReplyWithExtensions%sDoesNotRead", (_what, extensions) => {
    const w = world();
    const { extensions: _x, ...rest } = w.body();
    const body = extensions === undefined ? rest : { ...rest, extensions };
    const reply = signSessionReply(body as Omit<SessionReply, "sig">, w.serverPolicy.privateKey);
    expect(() => readSessionReply(token(reply))).toThrow();
    expect(checkSessionReply(token(reply), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("MALFORMED_REPLY");
  });
  it.each([["attested"], ["unsafe"]] as const)("readsTheExtensionsOfAn%sReply", (status) => {
    const w = world();
    for (const extensions of [[], ["example", "influence"]]) {
      const reply = signSessionReply({ ...w.body(), status, extensions }, w.serverPolicy.privateKey);
      expect(readSessionReply(token(reply)).extensions).toEqual(extensions);
    }
  });
  it("theReplysSignatureCoversItsExtensions", () => {
    const w = world();
    const reply = signSessionReply({ ...w.body(), extensions: ["influence"] }, w.serverPolicy.privateKey);
    expect(checkSessionReply(token(reply), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("ATTESTED");
    expect(checkSessionReply(token({ ...reply, extensions: [] }), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("BAD_SIGNATURE");
  });
  it("aSignedReplyThatFailsTheClientsShapeCheckIsNotAttested", () => {
    const w = world();
    const { disabled: _d, ...noDisabled } = w.body();
    for (const body of [noDisabled, { ...w.body(), disabled: [7] }, { ...w.body(), serverKeyring: { ...w.body().serverKeyring, extra: 1 } }]) {
      const reply = signSessionReply(body as Omit<SessionReply, "sig">, w.serverPolicy.privateKey);
      expect(checkSessionReply(token(reply), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("MALFORMED_REPLY");
      expect(isAttestedSession(w.req, token(reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    }
  });
  it("aRequestWhoseKeyringSignatureFailsIsNotAttested", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    // the session id binds the keyring but not its signature, so only the keyring check catches this
    const forged = signKeyring(w.req.clientKeyring, w.clientPolicy.publicKey, generateKeyPair().privateKey, NOT_AFTER).sig;
    const attested = (req: SessionRequest) =>
      isAttestedSession(req, token(reply), w.serverPolicy.publicKey, ENTRY, NOW);
    expect(attested({ ...w.req, clientKeyringSig: forged })).toBe(false);
    expect(attested({ ...w.req, clientKeyringSig: "" })).toBe(false);
  });
  it("aTamperedClientKeyringNotAfterIsNotAttested", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    const attested = (req: SessionRequest) =>
      isAttestedSession(req, token(reply), w.serverPolicy.publicKey, ENTRY, NOW);
    expect(attested(w.req)).toBe(true);
    // the session id does not bind the window, so only the keyring signature catches it
    expect(attested({ ...w.req, clientKeyringNotAfter: NOT_AFTER + 1 })).toBe(false);
    const { clientKeyringNotAfter: _window, ...dropped } = w.req;
    expect(attested(dropped as SessionRequest)).toBe(false);
  });
  it("aKeyringSignatureThatIsNotAStringIsNotAttested", () => {
    const w = world();
    const reply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    for (const sig of [null, 1]) {
      const req = { ...w.req, clientKeyringSig: sig } as unknown as SessionRequest;
      expect(isAttestedSession(req, token(reply), w.serverPolicy.publicKey, ENTRY, NOW), String(sig)).toBe(false);
    }
  });
});

/** A reply signed over whatever it holds, as a hostile server could sign one; signSessionReply refuses what no reader reads. */
function signAnything(body: object, privateKey: string): SessionReply {
  return { ...body, sig: encode(rawSign(privateKey, utf8("paztport-session-reply\ned25519\n" + canonicalize(body)))) } as SessionReply;
}

describe("the entry key form", () => {
  /**
   * A reply signed by mcp-entry's key, with the server keyring's signature and window (until `keyringNotAfter`,
   * NOT_AFTER by default) and a certificate valid until NOW + 1000.
   */
  function entryWorld(o: { keyringNotAfter?: number } = {}) {
    const w = world();
    const ringNotAfter = o.keyringNotAfter ?? NOT_AFTER;
    const entry = generateKeyPair();
    const services = { "mcp-entry": entry.publicKey, "github-tools": generateKeyPair().publicKey };
    const ring = signKeyring(services, w.serverPolicy.publicKey, w.serverPolicy.privateKey, ringNotAfter);
    const cert = signReplyCert(w.serverPolicy.publicKey, ENTRY, entry.publicKey, NOW + 1000, w.serverPolicy.privateKey);
    const body: Omit<SessionReply, "sig"> = {
      ...w.body(), serverKeyring: services, serverKeyringSig: ring.sig, serverKeyringNotAfter: ringNotAfter, serverReplyCert: cert,
    };
    return { ...w, entry, body, reply: signSessionReply(body, entry.privateKey) };
  }
  it("replySignedByTheCertifiedEntryKeyVerifies", () => {
    const w = entryWorld();
    expect(verifySessionReply(w.reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
  });
  it("serverKeyringNotAfterIsCoveredByTheKeyringSignature", () => {
    const w = entryWorld();
    const verifies = (body: Omit<SessionReply, "sig">) => verifySessionReply(signAnything(body, w.entry.privateKey), w.req, w.serverPolicy.publicKey, ENTRY, NOW);
    expect(w.reply.serverKeyringNotAfter).toBe(NOT_AFTER);
    expect(verifies(w.body)).toBe(true);
    // the entry key signs the reply whatever window it names; only the policy key's keyring signature binds it
    expect(verifies({ ...w.body, serverKeyringNotAfter: NOT_AFTER + 1 })).toBe(false);
    // dropped, the reply is malformed: a keyring signature always travels with its window
    const { serverKeyringNotAfter: _window, ...dropped } = w.body;
    expect(verifies(dropped)).toBe(false);
    const unwindowed = token(signAnything(dropped, w.entry.privateKey));
    expect(checkSessionReply(unwindowed, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe("MALFORMED_REPLY");
    for (const bad of [1.5, -1, 2 ** 53, "x", null]) {
      expect(verifies({ ...w.body, serverKeyringNotAfter: bad } as unknown as Omit<SessionReply, "sig">), String(bad)).toBe(false);
    }
    const moved = token(signSessionReply({ ...w.body, serverKeyringNotAfter: NOT_AFTER + 1 }, w.entry.privateKey));
    expect(isAttestedSession(w.req, moved, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("anInheritedServerKeyringNotAfterNeverCounts", () => {
    const w = entryWorld();
    // the window dropped and the reply signed again by the entry key, so the reply's own signature holds and only
    // the keyring signature, read over own members, can refuse it
    const { serverKeyringNotAfter: _window, ...dropped } = w.body;
    const resigned = signSessionReply(dropped, w.entry.privateKey);
    const inheriting = Object.assign(Object.create({ serverKeyringNotAfter: NOT_AFTER }), resigned) as SessionReply;
    const { sig, ...signedBody } = inheriting;
    expect(signedTheReply(w.entry.publicKey, signedBody, sig)).toBe(true);
    expect(verifySessionReply(inheriting, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    // offline the reply is its bytes, which hold no window, so it does not read
    expect(isAttestedSession(w.req, token(resigned), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
    expect(isAttestedSession(w.req, token(w.reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
  });
  it("anExpiredServerKeyringFailsLive", () => {
    const w = entryWorld({ keyringNotAfter: NOW });
    expect(verifySessionReply(w.reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
    expect(verifySessionReply(w.reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW + 1)).toBe(false);
    // offline the same window is judged at the record's time
    expect(isAttestedSession(w.req, token(w.reply), w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
    expect(isAttestedSession(w.req, token(w.reply), w.serverPolicy.publicKey, ENTRY, NOW + 1)).toBe(false);
  });
  it("anExpiredServerRootFailsLive", () => {
    const w = entryWorld();
    const root = signRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey, NOW);
    const body = { ...w.body, serverRoot: root, sess: deriveSessionId(w.clientRoot.sig, root.sig, w.req.nonce, w.body.nonce, w.req) };
    const reply = signSessionReply(body, w.entry.privateKey);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(true);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW + 1)).toBe(false);
  });
  it("anExpiredServerRootWithItsWindowExtendedFailsByTheRootsOwnSignature", () => {
    // the entry key signs the reply over the extended window, so the reply's signature holds; the root's does not
    const w = entryWorld();
    const expired = signRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey, NOW - 1);
    const extended: SignedRoot = { ...expired, notAfter: NOT_AFTER };
    const body = { ...w.body, serverRoot: extended, sess: deriveSessionId(w.clientRoot.sig, extended.sig, w.req.nonce, w.body.nonce, w.req) };
    const reply = signSessionReply(body, w.entry.privateKey);
    expect(signedTheReply(w.entry.publicKey, body, reply.sig)).toBe(true);
    expect(isCurrent(extended, NOW)).toBe(true);
    expect(verifyRoot(extended, w.serverPolicy.publicKey)).toBe(false);
    expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("theSameReplySignedByThePolicyKeyFails", () => {
    // the form is decided by the fields present, so the pin is never tried for an entry-key reply
    const w = entryWorld();
    expect(verifySessionReply(signSessionReply(w.body, w.serverPolicy.privateKey), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("anEntryKeyReplyStrippedToThePolicyKeyFormFails", () => {
    const w = entryWorld();
    const { serverKeyringSig: _s, serverKeyringNotAfter: _w, serverReplyCert: _c, ...stripped } = w.body;
    expect(verifySessionReply(signSessionReply(stripped, w.entry.privateKey), w.req, w.serverPolicy.publicKey, ENTRY, NOW)).toBe(false);
  });
  it("anotherConfiguredEntryFails", () => {
    const w = entryWorld();
    expect(verifySessionReply(w.reply, w.req, w.serverPolicy.publicKey, "github-tools", NOW)).toBe(false);
  });
  it("offlineOneSessionIsAttestedForCallsUpToNotAfterOnly", () => {
    const w = entryWorld();
    expect(isAttestedSession(w.req, token(w.reply), w.serverPolicy.publicKey, ENTRY, NOW + 1000)).toBe(true);
    expect(isAttestedSession(w.req, token(w.reply), w.serverPolicy.publicKey, ENTRY, NOW + 1001)).toBe(false);
    expect(isAttestedSession(w.req, token(w.reply), w.serverPolicy.publicKey, ENTRY, Number.NaN)).toBe(false);
  });
  it("aPolicyKeyReplyIsAttestedUpToTheEarliestWindow", () => {
    // the policy-key form has no certificate: its roots and keyrings are its only limits
    const w = world();
    const newReply = signSessionReply(w.body(), w.serverPolicy.privateKey);
    expect(isAttestedSession(w.req, token(newReply), w.serverPolicy.publicKey, ENTRY, NOT_AFTER)).toBe(true);
    expect(isAttestedSession(w.req, token(newReply), w.serverPolicy.publicKey, ENTRY, NOT_AFTER + 1)).toBe(false);
  });
  it("offlineJudgesEachWindowAtTheRecordsTime", () => {
    // one window at T, before the certificate's NOW + 1000 and the rest far off: the record at T counts, 1 ms after it
    // does not; each side's root and keyring
    const T = NOW + 500;
    const cases: [string, (w: ReturnType<typeof entryWorld>) => { req: SessionRequest; reply: SessionReply }][] = [
      ["client root", (w) => {
        const clientRoot = signRoot(w.clientRootBytes, "v1", w.clientPolicy.privateKey, T);
        const req = { ...w.req, clientRoot };
        const body = { ...w.body, sess: deriveSessionId(clientRoot.sig, w.serverRoot.sig, req.nonce, w.body.nonce, req) };
        return { req, reply: signSessionReply(body, w.entry.privateKey) };
      }],
      ["client keyring", (w) => {
        const ring = signKeyring(w.req.clientKeyring, w.clientPolicy.publicKey, w.clientPolicy.privateKey, T);
        return { req: { ...w.req, clientKeyringSig: ring.sig, clientKeyringNotAfter: T }, reply: w.reply };
      }],
      ["server root", (w) => {
        const serverRoot = signRoot(w.serverRootBytes, "v2", w.serverPolicy.privateKey, T);
        const body = { ...w.body, serverRoot, sess: deriveSessionId(w.clientRoot.sig, serverRoot.sig, w.req.nonce, w.body.nonce, w.req) };
        return { req: w.req, reply: signSessionReply(body, w.entry.privateKey) };
      }],
      ["server keyring", (w) => {
        const ring = signKeyring(w.body.serverKeyring, w.serverPolicy.publicKey, w.serverPolicy.privateKey, T);
        return { req: w.req, reply: signSessionReply({ ...w.body, serverKeyringSig: ring.sig, serverKeyringNotAfter: T }, w.entry.privateKey) };
      }],
    ];
    for (const [what, make] of cases) {
      const w = entryWorld();
      const { req, reply } = make(w);
      expect(isAttestedSession(req, token(reply), w.serverPolicy.publicKey, ENTRY, T), what).toBe(true);
      expect(isAttestedSession(req, token(reply), w.serverPolicy.publicKey, ENTRY, T + 1), what).toBe(false);
      expect(isAttestedSession(req, token(reply), w.serverPolicy.publicKey, ENTRY, Number.NaN), what).toBe(false);
    }
  });
  it("malformedNewFieldsFailWithoutThrowing", () => {
    const w = entryWorld();
    for (const bad of [{ serverKeyringSig: null }, { serverKeyringSig: 7 }, { serverReplyCert: null }, { serverReplyCert: { ...w.body.serverReplyCert, notAfter: 1.5 } }]) {
      const reply = signAnything({ ...w.body, ...bad }, w.entry.privateKey);
      expect(verifySessionReply(reply, w.req, w.serverPolicy.publicKey, ENTRY, NOW), JSON.stringify(bad)).toBe(false);
    }
  });
});
