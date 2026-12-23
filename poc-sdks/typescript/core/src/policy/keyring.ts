// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { decode, encode } from "../encoding/b64url.ts";
import { isKeyText, sign, signedBytes, verify } from "../crypto/crypto.ts";
import { writeWire } from "../encoding/jcs.ts";
import { readFile, readToken, type JsonValue } from "../encoding/json.ts";
import { exactly, int, keyText, keyTextMap, object, str } from "../internal/fields.ts";
import { requireRouteNodes } from "../internal/keyring-names.ts";
import { requireValidNode } from "./routes.ts";
import { isNotAfter } from "./validity.ts";

/** A keyring signed offline by its policy key: the policy key and the services' public keys; `notAfter` (ms since the epoch, inclusive) is when the owner stops vouching for them. */
export type SignedKeyring = { policy: string; services: Record<string, string>; sig: string; notAfter: number };

/** The keyring's domain prefix (spec wire.md, Encodings). */
const KEYRING_DOMAIN = "paztport-keyring\n";

/** The JCS of notAfter, the policy key and services, which a keyring signature covers after the prefix and the suite; throws on a notAfter outside [0, 2^53 − 1]. */
function keyringBody(policy: string, services: Record<string, string>, notAfter: number): Uint8Array {
  if (!isNotAfter(notAfter)) throw new TypeError("notAfter must be an integer in [0, 2^53 - 1]");
  return writeWire({ notAfter, policy, services });
}

/**
 * The bytes a keyring signature covers under a policy key of `suite`, the suite `policy` names: the domain prefix,
 * the suite's name and a line feed, then the JCS of notAfter, the policy key and services. Throws on a notAfter
 * outside [0, 2^53 − 1].
 */
export function keyringSigningBytes(policy: string, services: Record<string, string>, notAfter: number, suite: string): Uint8Array {
  return signedBytes(KEYRING_DOMAIN, suite, keyringBody(policy, services, notAfter));
}

/**
 * Signs a keyring with its policy key, vouching for it until `notAfter`. Throws on a `notAfter` outside [0, 2^53 − 1],
 * an absent one included, on a service name requireValidNode refuses, and on a policy key or a service's key that is
 * not a key text, which no reader takes. The caller must have checked that each key is that service's current key.
 */
export function signKeyring(services: Record<string, string>, policyPublicKey: string, policyPrivateKey: string, notAfter: number): SignedKeyring {
  for (const name of Object.keys(services)) requireValidNode(name);
  if (!isKeyText(policyPublicKey) || !Object.values(services).every(isKeyText)) {
    throw new Error("a keyring holds key texts only: a key here names no signature suite");
  }
  const sig = encode(sign(policyPrivateKey, KEYRING_DOMAIN, keyringBody(policyPublicKey, services, notAfter)));
  return { policy: policyPublicKey, services, sig, notAfter };
}

/**
 * True only when the keyring names `policyKey` and its signature verifies under it, by that key's suite, over the
 * keyring's own `notAfter`, which must be in [0, 2^53 − 1]; one that is missing (or inherited) fails, and so does
 * every keyring under a key that cannot be used, and every keyring holding a service's key that is not a key text,
 * which no reader takes. Never throws, and says nothing about time (see isCurrent).
 */
export function verifyKeyring(k: SignedKeyring, policyKey: string): boolean {
  try {
    if (!Object.hasOwn(k, "notAfter") || !isNotAfter(k.notAfter)) return false;
    return (
      k.policy === policyKey &&
      typeof k.sig === "string" &&
      Object.values(k.services).every(isKeyText) &&
      verify(policyKey, KEYRING_DOMAIN, keyringBody(k.policy, k.services, k.notAfter), decode(k.sig))
    );
  } catch {
    return false;
  }
}

/**
 * The keyring's schema: exactly `notAfter`, `policy`, `services` and `sig`, each service named by a route node, and
 * `policy` and each service's key a key text. A key in a suite this SDK does not implement, or whose bytes are not a
 * key of its suite, is kept: it verifies nothing.
 */
function keyringOf(value: JsonValue): SignedKeyring {
  const o = object(value);
  exactly(o, ["notAfter", "policy", "services", "sig"]);
  const services = keyTextMap(o, "services");
  requireRouteNodes(services, "services");
  return { policy: keyText(o, "policy"), services, sig: str(o, "sig"), notAfter: int(o, "notAfter") };
}

/**
 * Reads `keyring.json` in any member order and spacing: MalformedJson for bytes that do not read, an Error naming
 * the member for a keyring the schema refuses, a `MalformedKeyText` where the member holds a key that is not a key
 * text, as a keyring written for an earlier wire version does. Checks no signature.
 */
export function readKeyringFile(bytes: Uint8Array): SignedKeyring {
  return keyringOf(readFile(bytes));
}

/** Reads a keyring from the token of the object `keyring.json` holds, by readKeyringFile's schema. */
export function readKeyring(token: string): SignedKeyring {
  return keyringOf(readToken(token));
}
