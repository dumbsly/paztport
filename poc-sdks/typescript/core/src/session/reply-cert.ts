// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { decode, encode } from "../encoding/b64url.ts";
import { isKeyText, sign, signedBytes, verify } from "../crypto/crypto.ts";
import { writeWire } from "../encoding/jcs.ts";
import { readFile, type JsonValue } from "../encoding/json.ts";
import { exactly, int, keyText, object, str } from "../internal/fields.ts";

/** The policy key's statement that `key` is service `svc`'s reply key until `notAfter` (ms since the epoch, inclusive). */
export type ReplyCert = { policy: string; svc: string; key: string; notAfter: number; sig: string };

function validNotAfter(n: unknown): n is number {
  return Number.isSafeInteger(n) && (n as number) >= 0;
}

/** The reply certificate's domain prefix (spec wire.md, Encodings). */
const REPLY_CERT_DOMAIN = "paztport-reply-cert\n";

/** The JCS of key, notAfter, policy and svc, which a certificate signature covers after the prefix and the suite; throws on a notAfter outside [0, 2^53 − 1]. */
function replyCertBody(policy: string, svc: string, key: string, notAfter: number): Uint8Array {
  if (!validNotAfter(notAfter)) throw new TypeError("notAfter must be an integer in [0, 2^53 - 1]");
  return writeWire({ key, notAfter, policy, svc });
}

/**
 * The bytes a certificate signature covers under a policy key of `suite`, the suite `policy` names: the domain
 * prefix, the suite's name and a line feed, then the JCS of key, notAfter, policy and svc. Throws on a notAfter
 * outside [0, 2^53 − 1].
 */
export function replyCertSigningBytes(policy: string, svc: string, key: string, notAfter: number, suite: string): Uint8Array {
  return signedBytes(REPLY_CERT_DOMAIN, suite, replyCertBody(policy, svc, key, notAfter));
}

/**
 * Signs a reply certificate; the caller must have checked `key` is `svc`'s key in its current keyring signed by this
 * policy key. Throws on a policy key or a `key` that is not a key text, which no reader takes.
 */
export function signReplyCert(policyPublicKey: string, svc: string, key: string, notAfter: number, policyPrivateKey: string): ReplyCert {
  if (!isKeyText(policyPublicKey) || !isKeyText(key)) {
    throw new Error("a reply certificate holds key texts only: a key here names no signature suite");
  }
  const sig = encode(sign(policyPrivateKey, REPLY_CERT_DOMAIN, replyCertBody(policyPublicKey, svc, key, notAfter)));
  return { policy: policyPublicKey, svc, key, notAfter, sig };
}

/**
 * True when `v` has own string policy, svc, key and sig and a notAfter that is an in-memory integer in
 * [0, 2^53 − 1]. Members other than these five are not examined.
 */
export function isReplyCert(v: unknown): v is ReplyCert {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const o = v as Record<string, unknown>;
  for (const f of ["policy", "svc", "key", "sig"]) {
    if (!Object.hasOwn(o, f) || typeof o[f] !== "string") return false;
  }
  return Object.hasOwn(o, "notAfter") && validNotAfter(o.notAfter);
}

/**
 * Reads `reply-cert.json` in any member order and spacing: MalformedJson for bytes that do not read, an Error naming
 * the member for a certificate other than exactly `key`, `notAfter`, `policy`, `sig` and `svc`, a `MalformedKeyText`
 * where `key` or `policy` is not a key text, as in a certificate written for an earlier wire version. Checks no
 * signature.
 */
export function readReplyCertFile(bytes: Uint8Array): ReplyCert {
  return replyCertOf(readFile(bytes));
}

/**
 * The certificate's schema: exactly `key`, `notAfter`, `policy`, `sig` and `svc`, with `key` and `policy` each a key
 * text. A session reply's own reader applies it to the certificate it carries.
 */
export function replyCertOf(value: JsonValue): ReplyCert {
  const o = object(value);
  exactly(o, ["key", "notAfter", "policy", "sig", "svc"]);
  const policy = keyText(o, "policy");
  return { policy, svc: str(o, "svc"), key: keyText(o, "key"), notAfter: int(o, "notAfter"), sig: str(o, "sig") };
}

/**
 * True only when the certificate is well formed, names `policyKey` and its signature verifies under it, by that key's
 * suite; false for every certificate under a key that cannot be used, and for one whose `key` is not a key text,
 * which no reader takes. Never throws, and ignores time.
 */
export function verifyReplyCert(cert: ReplyCert, policyKey: string): boolean {
  try {
    return (
      isReplyCert(cert) &&
      typeof policyKey === "string" &&
      cert.policy === policyKey &&
      isKeyText(cert.key) &&
      verify(policyKey, REPLY_CERT_DOMAIN, replyCertBody(cert.policy, cert.svc, cert.key, cert.notAfter), decode(cert.sig))
    );
  } catch {
    return false;
  }
}
