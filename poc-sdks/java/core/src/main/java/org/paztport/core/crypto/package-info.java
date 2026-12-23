// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * SHA-256 and the signature suites, straight from the JDK: the two key types every stamp, root, keyring, reply
 * certificate, session reply and event is signed and verified through, each by the suite its key names (one is
 * built, {@code ed25519}), the signed bytes they share, and the reader for the key files keygen writes.
 */
package org.paztport.core.crypto;
