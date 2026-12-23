// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { decode, encode } from "../encoding/b64url.ts";
import { sha256, sign, signedBytes, concat, utf8, verify } from "../crypto/crypto.ts";
import { writeWire } from "../encoding/jcs.ts";
import { readToken, type JsonValue } from "../encoding/json.ts";
import { isProtocolText } from "../encoding/json-rules.ts";
import { array, exactly, int, object, str } from "../internal/fields.ts";

/** The stamp version this SDK signs and reads (spec wire.md, Stamps): the one place the number is written. */
export const STAMP_VERSION = 5;

/** A stamp (spec wire.md, Stamps): one hop's signature over what it sent, linked to the stamp before it. */
export type Stamp = {
  v: 5;
  /** The signing service, whose key the verifier looks up by this name. */
  svc: string;
  /** The signer's instance, as the signer reports it: signed, but only the signer vouches for it. */
  inst: string;
  /** The request id, minted at the origin and carried unchanged by every stamp. */
  rid: string;
  /** When this stamp was signed, in ms since the Unix epoch. */
  ts: number;
  /** The session id, or "" for a chain with no session. */
  sess: string;
  /**
   * The receiver this stamp was signed for: the next stamp's svc, or for the last stamp the chain's receiver. Over
   * HTTP it may name the operation invoked there, as `<service>#<operation>`.
   */
  rcv: string;
  /** The binding of what this hop sent (spec wire.md, Bindings). */
  bind: string;
  /** The commitment to this stamp's block, the claims its signer attaches (`commitBlock`); "" for the empty block. */
  ext: string;
  /**
   * The commitment to the route proof its signer sends with it (`commitProof`); "" when it sends none, as on every
   * response stamp.
   */
  proof: string;
  /** "" at the origin, otherwise the hash of the sig of the stamp before it (`prevOf`). */
  prev: string;
  /** The base64url signature, by svc's key and that key's suite, over the signed bytes (signingBytes). */
  sig: string;
};

const STRING_FIELDS = ["svc", "inst", "rid", "sess", "rcv", "bind", "ext", "proof", "prev"] as const;

/** The stamp's domain prefix (spec wire.md, Encodings), so no other signed message reads as a stamp. */
const STAMP_DOMAIN = "paztport-stamp\n";

/** What names the thing hashed in a `prev` (spec wire.md, Chains). */
const PREV_PREFIX = utf8("paztport-prev\n");

/**
 * The `prev` of the stamp that follows one signed `sig` (spec wire.md, Chains, Links): the base64url of the hash of
 * `"paztport-prev\n"` and the bytes `sig` decodes to. Throws on a `sig` that is not canonical base64url, which no
 * stamp that reads holds.
 */
export function prevOf(sig: string): string {
  return encode(sha256(concat(PREV_PREFIX, decode(sig))));
}

/**
 * The canonical bytes of a stamp's eleven members other than `sig`, the body its signature covers after the prefix
 * and the suite. Throws naming the field that holds a lone surrogate or a noncharacter, which no reader takes, and
 * MalformedJson for a `ts` that is not a protocol integer.
 */
function stampBody(s: Omit<Stamp, "sig">): Uint8Array {
  for (const f of STRING_FIELDS) {
    if (typeof s[f] !== "string") throw new Error(`stamp field ${f} must be a string`);
    if (!isProtocolText(s[f])) {
      throw new Error(`stamp field ${f} must not contain a lone surrogate or a noncharacter`);
    }
  }
  return writeWire({
    v: s.v, svc: s.svc, inst: s.inst, rid: s.rid, ts: s.ts, sess: s.sess, rcv: s.rcv, bind: s.bind, ext: s.ext,
    proof: s.proof, prev: s.prev,
  });
}

/**
 * The exact bytes covered by a stamp's signature under a key of `suite`: its domain prefix, the suite's name and a
 * line feed, then the canonical bytes of its eleven members other than `sig` (spec wire.md, Fields and signed bytes).
 * A `sig` among `s`'s members is left out. Throws as the body does: naming the field that holds a lone surrogate or a
 * noncharacter, and MalformedJson for a `ts` that is not a protocol integer.
 */
export function signingBytes(s: Omit<Stamp, "sig">, suite: string): Uint8Array {
  return signedBytes(STAMP_DOMAIN, suite, stampBody(s));
}

const MEMBERS = ["v", "svc", "inst", "rid", "ts", "sess", "rcv", "bind", "ext", "proof", "prev", "sig"];

/**
 * Whether `stamp`'s `sig` is the signature of its signed bytes (`signingBytes`) under `publicKey`, a key text, by
 * that key's suite. False (never throws) for anything else: a value that is not an object of exactly a stamp's
 * twelve members, each of its type and `v` the STAMP_VERSION; a `sig` that is not canonical base64url; a key text
 * that is malformed, in a suite this SDK does not implement, or not a public key of its suite.
 *
 * It checks one signature and nothing more: not that `publicKey` is the key a signed keyring gives `svc`, nor the
 * chain's links, receivers, times, binding, blocks, proof or route. It is not a verification of a request, which is
 * `verifyChain`'s; it is for the holder of a stamp and the key that should have signed it, as a client that mints an
 * origin is. The chain verifiers' check 3 calls it for each stamp.
 */
export function verifyStamp(stamp: unknown, publicKey: string): boolean {
  try {
    if (typeof stamp !== "object" || stamp === null || Array.isArray(stamp)) return false;
    const s = stamp as Stamp;
    const names = Object.keys(s);
    if (names.length !== MEMBERS.length || !MEMBERS.every((m) => Object.hasOwn(s, m))) return false;
    if (s.v !== STAMP_VERSION || !Number.isSafeInteger(s.ts) || s.ts < 0 || typeof s.sig !== "string") return false;
    return verify(publicKey, STAMP_DOMAIN, stampBody(s), decode(s.sig));
  } catch {
    return false;
  }
}

/**
 * Signs a stamp, the one every live producer makes, by the suite of `privateKey`. `fields.proof` is the commitment to
 * the proof its signer sends with it, `commitProof` of that proof, and `fields.prev` is `prevOf` the stamp before it,
 * or "". Throws if a field holds a lone surrogate or a noncharacter, `ts` is outside [0, 2^53 − 1], or the key is one
 * `sign` refuses.
 */
export function signStamp(fields: Omit<Stamp, "sig" | "v">, privateKey: string): Stamp {
  if (!Number.isSafeInteger(fields.ts) || fields.ts < 0) {
    throw new Error("stamp ts must be an integer in [0, 2^53 - 1]");
  }
  const base: Omit<Stamp, "sig"> = {
    v: STAMP_VERSION,
    svc: fields.svc,
    inst: fields.inst,
    rid: fields.rid,
    ts: fields.ts,
    sess: fields.sess,
    rcv: fields.rcv,
    bind: fields.bind,
    ext: fields.ext,
    proof: fields.proof,
    prev: fields.prev,
  };
  return { ...base, sig: encode(sign(privateKey, STAMP_DOMAIN, stampBody(base))) };
}

/** One stamp by the stamp's schema; throws naming the member it refuses. */
function stampOf(item: JsonValue): Stamp {
  const o = object(item);
  exactly(o, MEMBERS);
  if (int(o, "v") !== STAMP_VERSION) {
    throw new Error(`member v is not ${STAMP_VERSION}`);
  }
  const sig = str(o, "sig");
  try {
    decode(sig);
  } catch {
    throw new Error("member sig is not canonical base64url");
  }
  return {
    v: STAMP_VERSION,
    svc: str(o, "svc"),
    inst: str(o, "inst"),
    rid: str(o, "rid"),
    ts: int(o, "ts"),
    sess: str(o, "sess"),
    rcv: str(o, "rcv"),
    bind: str(o, "bind"),
    ext: str(o, "ext"),
    proof: str(o, "proof"),
    prev: str(o, "prev"),
    sig,
  };
}

/**
 * The stamps of a chain the reader has read: a non-empty array of stamps, each with exactly the stamp's members,
 * `v` the STAMP_VERSION, `ts` a protocol integer, the rest strings and `sig` canonical base64url. The lengths of
 * `sig`, `prev` and `proof` are not checked: a signature's is its suite's to refuse, and the other two are compared
 * as text. Throws an Error naming what it refuses. Internal: index.ts exports readChain.
 */
export function chainOf(value: JsonValue): Stamp[] {
  const items = array(value);
  if (items.length === 0) {
    throw new Error("a chain with no stamps");
  }
  return items.map(stampOf);
}

/**
 * Reads a chain from its token: MalformedJson for bytes that do not read, an Error naming the member for a stamp the
 * schema refuses.
 */
export function readChain(token: string): Stamp[] {
  return chainOf(readToken(token));
}
