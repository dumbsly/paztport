// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import {
  createPrivateKey,
  generateKeyPairSync,
  createHash,
  randomBytes as nodeRandomBytes,
  sign as nodeSign,
} from "node:crypto";
import { decode, encode } from "../encoding/b64url.ts";
import { ed25519PublicKey, verifyStrict } from "./ed25519-strict.ts";

export function sha256(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data).digest());
}

export function randomBytes(n: number): Uint8Array {
  return new Uint8Array(nodeRandomBytes(n));
}

/** False when `text` holds a surrogate that is not half of a valid pair; with the `u` flag a valid pair is one code point. */
export function isWellFormed(text: string): boolean {
  return !/\p{Surrogate}/u.test(text);
}

/** The UTF-8 bytes of `text`. Throws TypeError on a lone surrogate, which has none and would otherwise encode as U+FFFD. */
export function utf8(text: string): Uint8Array {
  if (!isWellFormed(text)) {
    throw new TypeError("not well-formed Unicode");
  }
  return new Uint8Array(Buffer.from(text, "utf8"));
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  return new Uint8Array(Buffer.concat(parts));
}

/** The one signature suite this SDK implements (spec wire.md, The `ed25519` suite). */
export const ED25519 = "ed25519";

/** A suite name (spec wire.md, Suites): lower-case letters and digits in groups joined by single hyphens. */
const SUITE_NAME = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const SUITE_NAME_MAX = 32;

/**
 * The suite name and the bytes of a key text, or null for text that is malformed: anything but a suite name of at
 * most 32 characters, a `.`, and the canonical base64url of at least one byte.
 */
function keyTextParts(text: unknown): { suite: string; bytes: Uint8Array } | null {
  if (typeof text !== "string") return null;
  const dot = text.indexOf(".");
  if (dot < 1 || dot > SUITE_NAME_MAX) return null;
  const suite = text.slice(0, dot);
  if (!SUITE_NAME.test(suite)) return null;
  try {
    const bytes = decode(text.slice(dot + 1));
    return bytes.length === 0 ? null : { suite, bytes };
  } catch {
    return null;
  }
}

/**
 * The refusal of a value that had to be a key text and is not one by its grammar: a reader refuses the object, or the
 * key file, that holds such a value. A caller that names the file tells this refusal from any other by its type, and
 * can say what most often causes it, `EARLIER_WIRE_VERSION`: a key written for an earlier wire version names no
 * suite. The message names the member or the role, never the value.
 */
export class MalformedKeyText extends Error {
  /** What a refusal of a file adds after the member or the file it names. */
  static readonly EARLIER_WIRE_VERSION =
    "a key that names no signature suite was written for an earlier wire version, so make new keys";
}

/**
 * Whether `text` is a key text by its grammar alone (spec wire.md, Suites): a suite name, a `.`, and the canonical
 * base64url of at least one byte. Says nothing of whether this SDK implements the suite or the bytes are a key of it,
 * so every reader agrees on which objects read. Never throws; false for a non-string.
 */
export function isKeyText(text: unknown): text is string {
  return keyTextParts(text) !== null;
}

/** The suite name of a well-formed key text; throws on a malformed one, without quoting it. */
export function suiteOf(keyText: string): string {
  const parts = keyTextParts(keyText);
  if (parts === null) throw new Error("not a key text: it names no signature suite");
  return parts.suite;
}

/**
 * True when this SDK implements the key text's suite and its bytes are a public key of that suite: for `ed25519`,
 * exactly the 44-byte SPKI, rule 1 of the suite's rule and no more. A key of small order passes, though no
 * signature verifies under it (rules 3 and 4). False (never throws) for anything else, malformed text and a
 * non-string included.
 */
export function isUsablePublicKey(keyText: unknown): boolean {
  const parts = keyTextParts(keyText);
  return parts !== null && parts.suite === ED25519 && ed25519PublicKey(parts.bytes) !== null;
}

/**
 * The bytes a signature is over (spec wire.md, Suites): the domain prefix, the suite's name, a line feed, then the
 * message's own bytes. The only place a domain prefix meets a body.
 */
export function signedBytes(domain: string, suite: string, body: Uint8Array): Uint8Array {
  return concat(utf8(domain), utf8(suite), new Uint8Array([0x0a]), body);
}

/** The PKCS#8 DER that wraps a 32-byte Ed25519 seed: the only private key form the suite `ed25519` writes. */
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SEED_BYTES = 32;

/** Public and private key as key text in the suite `ed25519`: the SPKI DER and the PKCS#8 DER, each base64url. */
export function generateKeyPair(): { publicKey: string; privateKey: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey: `${ED25519}.${encode(publicKey.export({ format: "der", type: "spki" }))}`,
    privateKey: `${ED25519}.${encode(privateKey.export({ format: "der", type: "pkcs8" }))}`,
  };
}

/** The PKCS#8 bytes of an `ed25519` private key's text, or why this SDK cannot sign with the text. */
function ed25519PrivateKey(privateKey: unknown): { der: Buffer } | { problem: string } {
  const parts = keyTextParts(privateKey);
  if (parts === null) return { problem: "the private key is not a key text: it names no signature suite" };
  if (parts.suite !== ED25519) return { problem: "the private key is in a signature suite this SDK does not implement" };
  const der = Buffer.from(parts.bytes);
  const prefix = ED25519_PKCS8_PREFIX.length;
  if (der.length !== prefix + ED25519_SEED_BYTES || !der.subarray(0, prefix).equals(ED25519_PKCS8_PREFIX)) {
    return { problem: "the private key is not an ed25519 private key" };
  }
  return { der };
}

/**
 * Why this SDK cannot sign with `privateKey`, or null when it can: the text is malformed, as a key an earlier wire
 * version wrote is, it names a suite this SDK does not implement, or its bytes are not a private key of its suite.
 * A process checks its own private keys with this at start-up (spec wire.md, Suites), and names the file or setting
 * itself: the message quotes nothing. Never throws.
 */
export function privateKeyProblem(privateKey: unknown): string | null {
  const key = ed25519PrivateKey(privateKey);
  return "problem" in key ? key.problem : null;
}

/**
 * Signs `body` as a message of `domain`, by the suite of `privateKey`, over signedBytes. Throws, never quoting the
 * key, with `privateKeyProblem`'s message for a key it cannot use: a malformed key text, a suite this SDK does not
 * implement, or bytes that are not a private key of the suite.
 */
export function sign(privateKey: string, domain: string, body: Uint8Array): Uint8Array {
  const parsed = ed25519PrivateKey(privateKey);
  if ("problem" in parsed) throw new Error(parsed.problem);
  const key = createPrivateKey({ key: parsed.der, format: "der", type: "pkcs8" });
  return new Uint8Array(nodeSign(null, signedBytes(domain, ED25519, body), key));
}

/**
 * Whether `signature` is a valid signature, by the suite of `publicKey`, over signedBytes of `domain` and `body`.
 * False (never throws) on anything that is not a valid signature by a usable key: malformed key text, a suite this
 * SDK does not implement, bytes that are not a key of the suite, or a signature its suite's rule refuses.
 */
export function verify(publicKey: string, domain: string, body: Uint8Array, signature: Uint8Array): boolean {
  try {
    const parts = keyTextParts(publicKey);
    if (parts === null || parts.suite !== ED25519) return false;
    return verifyStrict(parts.bytes, signedBytes(domain, ED25519, body), signature);
  } catch {
    return false;
  }
}

/** A domain no message uses, for keyPairMatches' probe. */
const KEY_PROBE_DOMAIN = "paztport-key-probe\n";
const KEY_PROBE = new Uint8Array(0);

/** True when the private key signs a probe that the public key verifies; false (never throws) for an unusable key. */
export function keyPairMatches(privateKey: string, publicKey: string): boolean {
  try {
    return verify(publicKey, KEY_PROBE_DOMAIN, KEY_PROBE, sign(privateKey, KEY_PROBE_DOMAIN, KEY_PROBE));
  } catch {
    return false;
  }
}
