// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { createPrivateKey, sign as nodeSign } from "node:crypto";
import { decode } from "../../src/encoding/b64url.ts";

/**
 * An Ed25519 signature over exactly `bytes`, by the private key whose key text is `keyText`. The SDK's `sign` builds
 * the signed bytes itself, prefix and suite line included, so a test that needs a signature over any other bytes, such
 * as an earlier wire version's, makes it here.
 */
export function rawSign(keyText: string, bytes: Uint8Array): Uint8Array {
  const der = Buffer.from(decode(keyText.slice("ed25519.".length)));
  return new Uint8Array(nodeSign(null, bytes, createPrivateKey({ key: der, format: "der", type: "pkcs8" })));
}
