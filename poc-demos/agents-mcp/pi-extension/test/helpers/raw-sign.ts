// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { createPrivateKey, sign as nodeSign } from "node:crypto";
import { decode } from "@paztport/core";

// Mirrors poc-sdks/typescript/core/test/helpers/raw-sign.ts: the demo is a package of its own and imports the SDK only as built.
/**
 * An Ed25519 signature over exactly `bytes`, by the private key whose key text is `keyText`. The SDK's `sign` builds
 * the signed bytes itself, so a test that signs bytes it built (a root or keyring's signing bytes under another key,
 * or an object without its window) makes the signature here.
 */
export function rawSign(keyText: string, bytes: Uint8Array): Uint8Array {
  const der = Buffer.from(decode(keyText.slice("ed25519.".length)));
  return new Uint8Array(nodeSign(null, bytes, createPrivateKey({ key: der, format: "der", type: "pkcs8" })));
}
