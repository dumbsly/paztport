// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// One test per sentence of sessions.md §Recorded handshakes, and of verification.md §Offline
// verification's recorded call, response and handshake.

import { describe, expect, it } from "vitest";
import { generateKeyPair, isKeyText, randomBytes, utf8, verify } from "../../src/crypto/crypto.ts";
import { keyringSigningBytes, signKeyring, verifyKeyring, type SignedKeyring } from "../../src/policy/keyring.ts";
import { buildTree, commitProof } from "../../src/policy/merkle.ts";
import { rootSigningBytes, signRoot, type SignedRoot } from "../../src/policy/root.ts";
import { bindResponse, verifyResponse } from "../../src/session/attestation.ts";
import { signReplyCert } from "../../src/session/reply-cert.ts";
import { deriveSessionId, newNonce, signSessionReply, type SessionReply, type SessionRequest } from "../../src/session/session.ts";
import { bindPrompt, bindResult } from "../../src/stamp/binding.ts";
import { commitBlock, EMPTY_BLOCK } from "../../src/stamp/block.ts";
import { prevOf, signingBytes, signStamp, type Stamp } from "../../src/stamp/stamp.ts";
import { nonceKey } from "../../src/verify/nonce.ts";
import { NO_EXTENSIONS, recordExtensionSettings } from "../../src/verify/extensions.ts";
import { canonicalize, writeToken } from "../../src/encoding/jcs.ts";
import { decode, encode } from "../../src/encoding/b64url.ts";
import type { JsonValue } from "../../src/encoding/json.ts";
import { verifyChainOffline } from "../../src/offline/verify-offline.ts";
import { callInSession, newRecordSet, recordedSession, type RecordedHandshake } from "../../src/offline/records.ts";
import { rawSign } from "../helpers/raw-sign.ts";

const ENTRY = "mcp-entry";
const NOW = 1_767_225_600_000;
/** Far past every time judged here. */
const FAR = 4_102_444_800_000;

/** Each window's `notAfter`. */
type Windows = { cert: number; clientRoot: number; clientKeyring: number; serverRoot: number; serverKeyring: number };

/**
 * A recorded handshake: an attested reply in the entry-key form (signed by the entry's certified key, carrying the
 * server keyring's signature and the certificate) or the policy-key form, every window FAR unless given.
 */
function handshake(o: {
  form?: "entry-key" | "policy-key"; windows?: Partial<Windows>; status?: "attested" | "unsafe";
  /**
   * Services the client keyring signs beside session and pi. A key that is not a key text is one `signKeyring`
   * refuses: the keyring is then signed by hand, over the same bytes.
   */
  services?: Record<string, string>;
  /** The client root's text in place of the tree's, signed as it stands. */
  clientRootText?: string;
} = {}) {
  const w: Windows = { cert: FAR, clientRoot: FAR, clientKeyring: FAR, serverRoot: FAR, serverKeyring: FAR, ...o.windows };
  const form = o.form ?? "entry-key";
  const clientPolicy = generateKeyPair();
  const serverPolicy = generateKeyPair();
  const entry = generateKeyPair();
  const session = generateKeyPair();
  const pi = generateKeyPair();
  const clientTree = buildTree([{ salt: randomBytes(16), path: "session/pi/orders" }], 4, "c1");
  const serverTree = buildTree([{ salt: randomBytes(16), path: "mcp-entry/tools" }], 4, "s1");
  const clientRoot: SignedRoot = o.clientRootText === undefined
    ? signRoot(clientTree.root, "c1", clientPolicy.privateKey, w.clientRoot)
    : {
        rootId: "c1", root: o.clientRootText, notAfter: w.clientRoot,
        sig: encode(rawSign(clientPolicy.privateKey, rootSigningBytes("c1", o.clientRootText, w.clientRoot, "ed25519"))),
      };
  const clientServices = { session: session.publicKey, pi: pi.publicKey, ...o.services };
  const clientRing: SignedKeyring = Object.values(clientServices).every(isKeyText)
    ? signKeyring(clientServices, clientPolicy.publicKey, clientPolicy.privateKey, w.clientKeyring)
    : {
        policy: clientPolicy.publicKey, services: clientServices, notAfter: w.clientKeyring,
        sig: encode(rawSign(
          clientPolicy.privateKey, keyringSigningBytes(clientPolicy.publicKey, clientServices, w.clientKeyring, "ed25519"),
        )),
      };
  const request: SessionRequest = {
    clientRoot,
    clientPolicyKey: clientPolicy.publicKey,
    clientKeyring: clientRing.services,
    clientKeyringSig: clientRing.sig,
    clientKeyringNotAfter: clientRing.notAfter,
    nonce: newNonce(),
  };
  const serverRoot = signRoot(serverTree.root, "s1", serverPolicy.privateKey, w.serverRoot);
  const serverServices = { [ENTRY]: entry.publicKey, tools: entry.publicKey };
  const serverRing = signKeyring(serverServices, serverPolicy.publicKey, serverPolicy.privateKey, w.serverKeyring);
  const serverNonce = newNonce();
  const entryKeyFields =
    form === "entry-key"
      ? {
          serverKeyringSig: serverRing.sig,
          serverKeyringNotAfter: serverRing.notAfter,
          serverReplyCert: signReplyCert(serverPolicy.publicKey, ENTRY, entry.publicKey, w.cert, serverPolicy.privateKey),
        }
      : {};
  const reply = signSessionReply(
    {
      serverRoot,
      serverPolicyKey: serverPolicy.publicKey,
      serverKeyring: serverRing.services,
      ...entryKeyFields,
      nonce: serverNonce,
      sess: deriveSessionId(clientRoot.sig, serverRoot.sig, request.nonce, serverNonce, request),
      status: o.status ?? "attested",
      disabled: [],
      extensions: [],
    },
    form === "entry-key" ? entry.privateKey : serverPolicy.privateKey,
  );
  const recorded: RecordedHandshake = {
    request: token(request), reply: token(reply), pin: serverPolicy.publicKey, serverEntry: ENTRY,
  };
  return { recorded, request, reply, clientPolicy, serverPolicy, entry, session, pi, clientTree, serverTree };
}

/** A message as the token a record holds: its value's JCS bytes, whatever the value holds. */
function token(message: object): string {
  return encode(utf8(canonicalize(message)));
}

/** The handshake with `reply` replaced by one re-signed by the entry key over `over`. */
function resigned(h: ReturnType<typeof handshake>, over: Partial<SessionReply>): RecordedHandshake {
  const { sig: _sig, ...body } = h.reply;
  return { ...h.recorded, reply: token(signSessionReply({ ...body, ...over }, h.entry.privateKey)) };
}

describe("recordedSession: what a recorded handshake opened", () => {
  it("aRecordedReplyWithoutExtensionsOpenedNoAttestedSession", () => {
    const h = handshake();
    expect(recordedSession(h.recorded).attested).toBe(true);
    const { extensions: _e, sig: _s, ...noExtensions } = h.reply;
    const reply = token(signSessionReply(noExtensions as Omit<SessionReply, "sig">, h.entry.privateKey));
    expect(recordedSession({ ...h.recorded, reply }).attested).toBe(false);
  });
  // "Offline, a recorded handshake opened an attested session only when the reply's status is "attested", the reply
  // passes the client's check against the recorded pin and the server's entry service from the verifier's own
  // configuration, both roots verify against their sides' policy keys, and the keyring signature verifies."
  it("attestedOnlyWhenEveryCheckHolds", () => {
    const h = handshake();
    expect(recordedSession(h.recorded)).toMatchObject({ attested: true });
    expect(recordedSession(handshake({ status: "unsafe" }).recorded).attested).toBe(false);
    expect(recordedSession({ ...h.recorded, pin: generateKeyPair().publicKey }).attested).toBe(false);
    expect(recordedSession({ ...h.recorded, serverEntry: "tools" }).attested).toBe(false);
    const badClientRoot = { ...h.request, clientRoot: { ...h.request.clientRoot!, sig: signRoot(h.clientTree.root, "c1", generateKeyPair().privateKey, FAR).sig } };
    expect(recordedSession({ ...h.recorded, request: token(badClientRoot) }).attested).toBe(false);
    const badRing = { ...h.request, clientKeyringSig: signKeyring(h.request.clientKeyring, h.request.clientPolicyKey, generateKeyPair().privateKey, FAR).sig };
    expect(recordedSession({ ...h.recorded, request: token(badRing) }).attested).toBe(false);
  });

  it("theEntryIsTheVerifiersNeverTheRecords", () => {
    const h = handshake();
    expect(recordedSession(resigned(h, {})).attested).toBe(true);
    expect(recordedSession({ ...resigned(h, {}), serverEntry: "tools" }).attested).toBe(false);
    // a reply has no member naming an entry: one signed with it is not a reply, and opened no attested session
    expect(recordedSession(resigned(h, { serverEntry: ENTRY } as Partial<SessionReply>)).attested).toBe(false);
  });

  it("aRequestWithNoKeyringSignatureIsNotAttested", () => {
    const h = handshake();
    const { clientKeyringSig: _sig, ...unsigned } = h.request;
    expect(recordedSession({ ...h.recorded, request: token(unsigned) }).attested).toBe(false);
  });

  // "The handshake record carries no signed time, so it is judged at each call's recorded time … One session can
  // therefore be attested for the calls recorded up to its limits and not for those after them."
  // "Its limits are the certificate's notAfter (entry-key form) and the notAfter of each root and keyring in the new
  // form, the client's and the server's."
  it.each(["cert", "clientRoot", "clientKeyring", "serverRoot", "serverKeyring"] as const)("attestedUpToThe%sWindow", (which) => {
    const s = recordedSession(handshake({ windows: { [which]: NOW } }).recorded);
    expect(s.attestedAt(NOW - 1)).toBe(true);
    expect(s.attestedAt(NOW)).toBe(true);
    expect(s.attestedAt(NOW + 1)).toBe(false);
    expect(s.attested).toBe(true);
  });

  // "A verifier asking whether the session was attested at all judges it at the earliest of those, since each is an
  // upper bound."
  it("attestedAtAllIsJudgedAtTheEarliestLimit", () => {
    const s = recordedSession(handshake({ windows: { cert: NOW + 5, clientRoot: NOW + 3, serverKeyring: NOW + 4 } }).recorded);
    expect(s.attested).toBe(true);
    expect(s.attestedAt(NOW + 3)).toBe(true);
    expect(s.attestedAt(NOW + 4)).toBe(false);
    // a window moved earlier in the record fails its signature at the earliest limit, so the session is attested at no time
    const h = handshake();
    const moved = token({ ...h.request, clientKeyringNotAfter: 0 });
    expect(recordedSession({ ...h.recorded, request: moved }).attested).toBe(false);
  });

  // "A recorded response is limited only by the server's root window and, in the entry-key form, the server
  // keyring's: the client's windows and the certificate do not limit it."
  it("aResponseIsLimitedOnlyByTheServersRootAndEntryKeyKeyring", () => {
    expect(recordedSession(handshake({ windows: { serverRoot: NOW + 2, serverKeyring: NOW + 1 } }).recorded).responseNotAfter).toBe(NOW + 1);
    expect(recordedSession(handshake({ windows: { serverRoot: NOW + 1, serverKeyring: NOW + 2 } }).recorded).responseNotAfter).toBe(NOW + 1);
    expect(recordedSession(handshake({ windows: { cert: NOW, clientRoot: NOW, clientKeyring: NOW } }).recorded).responseNotAfter).toBe(FAR);
    // the policy-key form carries no keyring signature, so no keyring window
    expect(recordedSession(handshake({ form: "policy-key", windows: { serverRoot: NOW + 2 } }).recorded).responseNotAfter).toBe(NOW + 2);
  });

  // "Those windows count only once the signatures covering them verify, whatever the time: the reply against the pin,
  // and the server's root and, in the entry-key form, its keyring under the server's policy key. A reply without them
  // gives no policyNotAfter."
  it("theResponseLimitCountsOnlyOnceTheServersSignaturesVerify", () => {
    const h = handshake({ windows: { serverKeyring: NOW + 1 } });
    const limit = (recorded: RecordedHandshake) => recordedSession(recorded).responseNotAfter;
    const other = generateKeyPair();
    expect(limit(resigned(h, { serverRoot: null }))).toBeUndefined();
    const p = handshake({ form: "policy-key" });
    const { sig: _policySig, ...policyBody } = p.reply;
    const rootless = signSessionReply({ ...policyBody, serverRoot: null }, p.serverPolicy.privateKey);
    expect(limit({ ...p.recorded, reply: token(rootless) })).toBeUndefined();
    expect(limit(resigned(h, { serverRoot: signRoot(h.serverTree.root, "s1", other.privateKey, FAR) }))).toBeUndefined();
    const otherRing = signKeyring(h.reply.serverKeyring, h.serverPolicy.publicKey, other.privateKey, NOW + 1);
    expect(limit(resigned(h, { serverKeyringSig: otherRing.sig }))).toBeUndefined();
    expect(limit({ ...h.recorded, pin: other.publicKey })).toBeUndefined();
    expect(limit({ ...h.recorded, serverEntry: "orders" })).toBeUndefined();
    // a window moved in the record, or a reply edited and not signed again
    expect(limit({ ...h.recorded, reply: token({ ...h.reply, serverKeyringNotAfter: FAR }) })).toBeUndefined();
    expect(limit(resigned(h, { serverKeyringNotAfter: FAR }))).toBeUndefined();
    // a reply the client's shape check refuses, though the server signed it
    const { disabled: _disabled, ...shapeless } = h.reply;
    const { sig: _sig, ...body } = shapeless;
    expect(limit({ ...h.recorded, reply: token(signSessionReply(body as Omit<SessionReply, "sig">, h.entry.privateKey)) })).toBeUndefined();
    // a reply without extensions is no reply either, though the server signed it
    const { extensions: _extensions, sig: _sig2, ...noExtensions } = h.reply;
    expect(limit({ ...h.recorded, reply: token(signSessionReply(noExtensions as Omit<SessionReply, "sig">, h.entry.privateKey)) })).toBeUndefined();
    // judged at no time: an expired certificate and the expired windows themselves still give the limit
    expect(limit(handshake({ windows: { cert: 0, serverRoot: 1, serverKeyring: 2 } }).recorded)).toBe(1);
  });

  // "… whether or not the session is attested": the client's side, the session id and the status do not decide it.
  it("theResponseLimitIsTheServersWhateverTheClientsSide", () => {
    const h = handshake({ windows: { serverRoot: NOW + 1 } });
    const limit = (recorded: RecordedHandshake) => recordedSession(recorded).responseNotAfter;
    const badRing = { ...h.request, clientKeyringSig: signKeyring(h.request.clientKeyring, h.request.clientPolicyKey, generateKeyPair().privateKey, FAR).sig };
    const unreadable = { ...h.request, clientKeyringSig: null };
    for (const request of [badRing, unreadable]) {
      const s = recordedSession({ ...h.recorded, request: token(request) });
      expect(s.attested).toBe(false);
      expect(s.responseNotAfter).toBe(NOW + 1);
    }
    expect(limit(resigned(h, { sess: h.reply.nonce }))).toBe(NOW + 1);
    const unsafe = handshake({ status: "unsafe", windows: { serverRoot: NOW + 1 } });
    expect(limit(unsafe.recorded)).toBe(NOW + 1);
    expect(recordedSession(unsafe.recorded).attested).toBe(false);
  });

  // "There is no client pin offline. The server's signed "attested" reply … is its statement that it pinned them."
  it("thereIsNoClientPinOffline", () => {
    // nothing here names the client policy key: the reply alone vouches for it
    const h = handshake();
    expect(Object.keys(h.recorded).sort()).toEqual(["pin", "reply", "request", "serverEntry"]);
    expect(recordedSession(h.recorded).attested).toBe(true);
  });

  // "A root or keyring is judged at the record's time, on both sides, as above, but only after its own signature has
  // verified … so one moved in the record fails its signature offline too, and an inherited one never counts. One
  // dropped from the record leaves a root or keyring without a window, which a reader refuses, so the handshake opened
  // no attested session."
  it("aMovedWindowFailsItsSignatureAndADroppedOneIsRefused", () => {
    const h = handshake({ windows: { clientRoot: NOW } });
    const withRoot = (clientRoot: object) => ({ ...h.recorded, request: token({ ...h.request, clientRoot }) });
    expect(recordedSession(withRoot({ ...h.request.clientRoot!, notAfter: FAR })).attested).toBe(false);
    const { notAfter: _w, ...dropped } = h.request.clientRoot!;
    expect(recordedSession(withRoot(dropped)).attested).toBe(false);
    expect(recordedSession(resigned(handshake(), { serverKeyringNotAfter: FAR + 1 })).attested).toBe(false);
    const { clientKeyringNotAfter: _k, ...noWindow } = h.request;
    expect(recordedSession({ ...h.recorded, request: token(noWindow) }).attested).toBe(false);
  });

  // "A recorded request that is not a well-formed request … opened no attested session": a request is read from its
  // token, so the same request in another member order is not one.
  it("aRequestInWireMemberOrderIsNotAttested", () => {
    const h = handshake();
    const text = canonicalize(h.request);
    const at = text.lastIndexOf(',"nonce":');
    const nonceFirst = `{${text.slice(at + 1, -1)},${text.slice(1, at)}}`;
    expect(recordedSession({ ...h.recorded, request: encode(utf8(text)) }).attested).toBe(true);
    expect(recordedSession({ ...h.recorded, request: encode(utf8(nonceFirst)) }).attested).toBe(false);
  });

  it("neverThrows", () => {
    const h = handshake();
    const broken = { ...h.recorded, reply: null } as unknown as RecordedHandshake;
    expect(recordedSession(broken)).toMatchObject({ attested: false });
    expect(recordedSession(broken).attestedAt(NOW)).toBe(false);
    expect(recordedSession(broken).responseNotAfter).toBeUndefined();
  });
});

/**
 * A two-stamp call chain in `sess`, its last stamp at `ts`, signed by the handshake's client keys: the origin by
 * session, the hop by `by`, signed with pi's key whoever it names. The hop commits to the proof `checkCall` sends.
 */
function call(h: ReturnType<typeof handshake>, ts: number, sess = h.reply.sess, by = "pi") {
  const origin = signStamp({ svc: "session", inst: "pi-1", rid: "rid-1", ts: ts - 1, sess, rcv: by, bind: bindPrompt("p"), ext: "", proof: "", prev: "" }, h.session.privateKey);
  const hop = signStamp(
    {
      svc: by, inst: "pi-1", rid: "rid-1", ts, sess, rcv: "orders", bind: "call-bind", ext: "",
      proof: commitProof(h.clientTree.proofFor("session/pi/orders")), prev: prevOf(origin.sig),
    },
    h.pi.privateKey,
  );
  return [origin, hop];
}

/** The offline check of a call recorded in `h`'s session, with the config the session gives its calls. */
function checkCall(h: ReturnType<typeof handshake>, chain: Stamp[], ts: number, spent: Set<string>) {
  const given = { allowedOrigins: ["session"], seen: spent, extensions: NO_EXTENSIONS };
  const cfg = recordedSession(h.recorded).callConfig(given);
  if (cfg === undefined) throw new Error("the session is not attested");
  return verifyChainOffline(
    {
      chain: writeToken(chain), expectedBind: "call-bind", blocks: null,
      proof: writeToken(h.clientTree.proofFor("session/pi/orders")), receiver: "orders", receiverInRoute: true,
      rid: "rid-1", recordedTs: { last: ts }, prompt: "p",
    },
    { ...cfg, nonceKey: nonceKey(["rid-1", "call-1", "req"]) },
  );
}

describe("callInSession: a recorded call counts in its session only up to the session's limits", () => {
  // "The call counts in its session only up to the session's limits, judged at the last stamp's ts. A call that
  // otherwise verifies, in a session whose recorded handshake is attested, but whose last stamp's ts is past one of the
  // session's limits, is OUTSIDE_SESSION."
  it("aCallPastALimitIsOutsideSession", () => {
    const h = handshake({ windows: { cert: NOW } });
    const s = recordedSession(h.recorded);
    for (const [ts, want] of [[NOW - 1, "OK"], [NOW, "OK"], [NOW + 1, "OUTSIDE_SESSION"]] as const) {
      const v = checkCall(h, call(h, ts), ts, new Set());
      expect(v.reason).toBe("OK");
      expect(callInSession(s, v.reason, ts)).toBe(want);
    }
  });

  it("aCallThatFailsKeepsItsOwnResult", () => {
    const s = recordedSession(handshake({ windows: { cert: NOW } }).recorded);
    expect(callInSession(s, "BAD_SIGNATURE", NOW + 1)).toBe("BAD_SIGNATURE");
    expect(callInSession(s, "PATH_NOT_ALLOWED", NOW + 1)).toBe("PATH_NOT_ALLOWED");
  });

  it("aSessionNotAttestedGivesNoResult", () => {
    const h = handshake({ status: "unsafe" });
    expect(callInSession(recordedSession(h.recorded), "OK", NOW)).toBeUndefined();
  });
});

describe("callConfig: the config a recorded session gives its calls", () => {
  const given = {
    allowedOrigins: ["session"], seen: new Set<string>(), extensions: NO_EXTENSIONS, runMaxAgeMs: 5, callMaxAgeMs: 6,
  };

  // "the client keyring and root of that handshake's request and the session id of its reply", with no window of
  // their own: the session's limits judge them
  it("holdsTheRequestsMaterialAndTheRepliesSessionId", () => {
    const h = handshake();
    const cfg = recordedSession(h.recorded).callConfig(given)!;
    expect(cfg.keyrings).toEqual([{ keys: h.request.clientKeyring, notAfter: Infinity }]);
    expect(cfg.roots).toEqual([{ root: h.clientTree.root, rootId: "c1", notAfter: Infinity }]);
    expect(cfg.sess).toBe(h.reply.sess);
    expect(cfg).toMatchObject({
      allowedOrigins: ["session"], extensions: NO_EXTENSIONS, runMaxAgeMs: 5, callMaxAgeMs: 6,
    });
    // the record set's spent keys are held, so a call's own key is added to them
    expect(cfg.seen).toBe(given.seen);
  });

  // "The client policy key signed their text, so a key there that cannot be used can stand in a signed request: it is
  // kept and verifies nothing, so a stamp under it is BAD_SIGNATURE"
  it.each([
    ["in a suite this SDK does not implement", "mldsa44.AAAA"],
    ["whose bytes are not a key of its suite", "ed25519.AAAA"],
  ])("callConfigKeepsAKey %s, and it verifies nothing", (_name, key) => {
    const h = handshake({ services: { orders: key } });
    const s = recordedSession(h.recorded);
    // the request reads, and the policy key signed the keyring's text, so the session is attested
    expect(s.attested).toBe(true);
    expect(s.callConfig(given)!.keyrings).toEqual([{ keys: { ...h.request.clientKeyring, orders: key }, notAfter: Infinity }]);
    // a call by pi verifies, and one under orders's key is BAD_SIGNATURE
    expect(checkCall(h, call(h, NOW), NOW, new Set()).reason).toBe("OK");
    expect(checkCall(h, call(h, NOW, h.reply.sess, "orders"), NOW, new Set()).reason).toBe("BAD_SIGNATURE");
  });

  it("aKeyHoldingAClientKeysBytesUnderAnotherSuiteVerifiesNothing", () => {
    // orders's key text is pi's key bytes under a suite this SDK does not implement, and the stamp is pi's own
    // Ed25519 signature over the signed bytes that name that suite: trying the bytes as an Ed25519 key would verify it
    const h = handshake();
    const relabelled = `mldsa44.${h.pi.publicKey.slice("ed25519.".length)}`;
    const cfg = recordedSession(h.recorded).callConfig(given)!;
    const ringWith = (orders: string) => [{ keys: { ...h.request.clientKeyring, orders }, notAfter: Infinity }];
    const [origin, hop] = call(h, NOW, h.reply.sess, "orders") as [Stamp, Stamp];
    const { sig: _sig, ...fields } = hop;
    const forged = { ...fields, sig: encode(rawSign(h.pi.privateKey, signingBytes(fields, "mldsa44"))) };
    const check = (chain: Stamp[], keyrings: ReturnType<typeof ringWith>) => verifyChainOffline(
      {
        chain: writeToken(chain), expectedBind: "call-bind", blocks: null,
        proof: writeToken(h.clientTree.proofFor("session/pi/orders")), receiver: "orders", receiverInRoute: true,
        rid: "rid-1", recordedTs: { last: NOW }, prompt: "p",
      },
      { ...cfg, seen: new Set<string>(), keyrings, nonceKey: nonceKey(["rid-1", "call-1", "req"]) },
    ).reason;
    expect(check([origin, forged], ringWith(relabelled))).toBe("BAD_SIGNATURE");
    expect(check([origin, hop], ringWith(relabelled))).toBe("BAD_SIGNATURE");
    // under the key text that names ed25519 the hop's stamp is signed, and only its route is not the policy's
    expect(check([origin, hop], ringWith(h.pi.publicKey))).toBe("PATH_NOT_ALLOWED");
    expect(check([origin, forged], ringWith(h.pi.publicKey))).toBe("BAD_SIGNATURE");
  });

  // "A malformed key is another matter: the request that holds one does not read, so the session it opened is not
  // attested, and a call made in it has no result here, as in any session that is not attested."
  it.each([
    ["text that names no suite", "not-a-key"],
    ["a key as an earlier wire version wrote it", generateKeyPair().publicKey.slice("ed25519.".length)],
    ["a suite and no bytes", "ed25519."],
  ])("aRequestHoldingAMalformedKey, %s, DoesNotReadSoItsSessionIsNotAttested", (_name, key) => {
    const h = handshake({ services: { orders: key } });
    // the client policy key did sign this keyring, and the reply binds it: only its reading fails
    const ring = {
      policy: h.request.clientPolicyKey, services: h.request.clientKeyring, sig: h.request.clientKeyringSig,
      notAfter: h.request.clientKeyringNotAfter,
    };
    expect(ring.services.orders).toBe(key);
    const body = utf8(canonicalize({ notAfter: ring.notAfter, policy: ring.policy, services: ring.services }));
    expect(verify(h.clientPolicy.publicKey, "paztport-keyring\n", body, decode(ring.sig))).toBe(true);
    expect(verifyKeyring(ring, h.clientPolicy.publicKey)).toBe(false);
    const s = recordedSession(h.recorded);
    expect(s.attested).toBe(false);
    expect(s.attestedAt(NOW)).toBe(false);
    expect(s.callConfig(given)).toBeUndefined();
    expect(callInSession(s, "OK", NOW)).toBeUndefined();
    // the server's side is judged on its own, so a response's limit stands
    expect(s.responseNotAfter).toBe(FAR);
  });

  it("aRequestWhoseClientPolicyKeyIsMalformedDoesNotReadSoItsSessionIsNotAttested", () => {
    const h = handshake();
    expect(recordedSession(h.recorded).callConfig(given)).toBeDefined();
    const bare = h.request.clientPolicyKey.slice("ed25519.".length);
    const s = recordedSession({ ...h.recorded, request: token({ ...h.request, clientPolicyKey: bare }) });
    expect(s.attested).toBe(false);
    expect(s.callConfig(given)).toBeUndefined();
  });

  it("aRootThatDoesNotDecodeProvesNoRoute", () => {
    const h = handshake({ clientRootText: "not base64url!" });
    expect(recordedSession(h.recorded).attested).toBe(true);
    expect(recordedSession(h.recorded).callConfig(given)!.roots[0]!.root).toEqual(new Uint8Array(0));
    expect(checkCall(h, call(h, NOW), NOW, new Set()).reason).toBe("PATH_NOT_ALLOWED");
  });

  it("isUndefinedForASessionNotAttested", () => {
    expect(recordedSession(handshake({ status: "unsafe" }).recorded).callConfig(given)).toBeUndefined();
    const h = handshake();
    expect(recordedSession({ ...h.recorded, pin: generateKeyPair().publicKey }).callConfig(given)).toBeUndefined();
  });
});

describe("newRecordSet: replay across a record set", () => {
  // "The nonce key has not been spent anywhere in the record set (REPLAY)."
  it("callsAndLocalStepsShareOneSetOfSpentKeys", () => {
    const h = handshake();
    const records = newRecordSet();
    expect(checkCall(h, call(h, NOW), NOW, records.spent).reason).toBe("OK");
    expect(records.spent.has(nonceKey(["rid-1", "call-1", "req"]))).toBe(true);
    // a copy recorded much later is still a replay: the set never forgets
    expect(checkCall(h, call(h, FAR), FAR, records.spent).reason).toBe("REPLAY");
  });

  it("aRepeatedSessionRecordResetsNeitherCache", () => {
    const h = handshake();
    const records = newRecordSet();
    const first = recordedSession(h.recorded);
    expect(callInSession(first, checkCall(h, call(h, NOW), NOW, records.spent).reason, NOW)).toBe("OK");
    const respond = response(h);
    const cfg = responseConfig(h, records, first.responseNotAfter);
    expect(verifyResponse(respond.att, respond.body, RESPONSE_CALL, cfg).reason).toBe("OK");
    // the same handshake recorded again
    const again = recordedSession(h.recorded);
    expect(again.attested).toBe(true);
    expect(callInSession(again, checkCall(h, call(h, NOW), NOW, records.spent).reason, NOW)).toBe("REPLAY");
    expect(verifyResponse(respond.att, respond.body, RESPONSE_CALL, responseConfig(h, records, again.responseNotAfter)).reason).toBe("REPLAY");
  });

  // "A recorded response: … one nonce cache that never forgets across the record set."
  it("theResponseCacheNeverForgets", () => {
    const h = handshake();
    const records = newRecordSet();
    const respond = response(h);
    const cfg = responseConfig(h, records, recordedSession(h.recorded).responseNotAfter);
    expect(verifyResponse(respond.att, respond.body, RESPONSE_CALL, cfg).reason).toBe("OK");
    expect(verifyResponse(respond.att, respond.body, RESPONSE_CALL, cfg).reason).toBe("REPLAY");
    // a live cache forgets a key after its TTL; this one still holds it at the end of time
    expect(records.responseNonces.seenBefore(nonceKey(["rid-1", "call-1", "resp"]), Number.MAX_SAFE_INTEGER)).toBe(true);
  });

  // "Check 0 runs at that time, with the policyNotAfter the client used … So a response recorded after the server's
  // material expired is POLICY_EXPIRED."
  it("aResponsePastTheServersMaterialIsPolicyExpired", () => {
    const h = handshake({ windows: { serverRoot: NOW + 10 } });
    const s = recordedSession(h.recorded);
    const respond = response(h);
    const cfg = responseConfig(h, newRecordSet(), s.responseNotAfter);
    expect(verifyResponse(respond.att, respond.body, RESPONSE_CALL, { ...cfg, now: NOW + 11 }).reason).toBe("POLICY_EXPIRED");
    expect(verifyResponse(respond.att, respond.body, RESPONSE_CALL, cfg).reason).toBe("OK");
  });

  // "A reply without them gives no policyNotAfter, and a response relying on it fails check 0 (POLICY_EXPIRED)."
  it("aResponseRelyingOnAReplyWithoutThemIsPolicyExpired", () => {
    const h = handshake();
    const s = recordedSession({ ...h.recorded, pin: generateKeyPair().publicKey });
    expect(s.responseNotAfter).toBeUndefined();
    const respond = response(h);
    const cfg = responseConfig(h, newRecordSet(), s.responseNotAfter);
    expect(verifyResponse(respond.att, respond.body, RESPONSE_CALL, cfg).reason).toBe("POLICY_EXPIRED");
  });
});

const RESPONSE_CALL = { rid: "rid-1", callId: "call-1", receiver: "pi" };

/** The server's signed response to call-1 in `h`'s session, stamped at NOW. */
function response(h: ReturnType<typeof handshake>) {
  const body: Record<string, unknown> = { content: [{ type: "text", text: "done" }] };
  const resultHash = bindResult(body);
  const s0 = signStamp({ svc: ENTRY, inst: "e-1", rid: "rid-1", ts: NOW, sess: h.reply.sess, rcv: "tools", bind: "b0", ext: commitBlock(EMPTY_BLOCK), proof: commitProof(h.serverTree.proofFor("mcp-entry/tools")), prev: "" }, h.entry.privateKey);
  const s1 = signStamp({ svc: "tools", inst: "t-1", rid: "rid-1", ts: NOW, sess: h.reply.sess, rcv: "pi", bind: bindResponse(resultHash, "call-1"), ext: commitBlock(EMPTY_BLOCK), proof: "", prev: prevOf(s0.sig) }, h.entry.privateKey);
  const proof = h.serverTree.proofFor("mcp-entry/tools");
  return { body, att: writeToken({ blocks: [EMPTY_BLOCK, EMPTY_BLOCK], chain: [s0, s1], proof, resultHash } as unknown as JsonValue) };
}

/** The live check's config for a response recorded in `h`'s session, against the record set's response cache. */
function responseConfig(h: ReturnType<typeof handshake>, records: ReturnType<typeof newRecordSet>, policyNotAfter: number | undefined) {
  const notAfter = policyNotAfter ?? Number.NaN;
  return {
    keyrings: [{ keys: h.reply.serverKeyring, notAfter }], roots: [{ root: h.serverTree.root, rootId: "s1", notAfter }],
    allowedOrigins: [ENTRY], sess: h.reply.sess, nonces: records.responseNonces, now: NOW, policyNotAfter, extensions: recordExtensionSettings([]),
  };
}
