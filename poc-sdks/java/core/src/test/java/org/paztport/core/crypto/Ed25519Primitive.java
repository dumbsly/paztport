// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

/**
 * The suite {@code ed25519}'s raw strict check, for a replay of {@code ed25519.json} outside this package: its cases
 * give a key's bytes and a message whole. The check itself is package-private in the SDK, where a signature is
 * checked only through {@link VerifyKey}, which builds the signed bytes. Shared through core's test jar.
 */
public final class Ed25519Primitive {

    private Ed25519Primitive() {
    }

    /** {@link Crypto#verifyEd25519}: false, never an exception, for anything that does not verify. */
    public static boolean verify(byte[] spki, byte[] message, byte[] signature) {
        return Crypto.verifyEd25519(spki, message, signature);
    }
}
