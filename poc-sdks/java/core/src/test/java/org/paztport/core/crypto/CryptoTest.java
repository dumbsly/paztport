// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class CryptoTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void sha256IsThirtyTwoBytesAndDeterministic() {
        byte[] a = Crypto.sha256(bytes("gateway/orders/payment"));
        byte[] b = Crypto.sha256(bytes("gateway/orders/payment"));
        assertEquals(32, a.length);
        assertArrayEquals(a, b);
    }

    @Test
    void randomBytesHasRequestedLengthAndVaries() {
        byte[] a = Crypto.randomBytes(16);
        byte[] b = Crypto.randomBytes(16);
        assertEquals(16, a.length);
        assertFalse(Arrays.equals(a, b), "two random draws must differ");
    }

    /** wire.md, Suites: the domain prefix, the suite's name and one line feed, then the body, and nothing else. */
    @Test
    void signedBytesAreThePrefixTheSuiteALineFeedAndTheBody() {
        assertEquals("paztport-stamp\ned25519\n{\"v\":5}",
                new String(Crypto.signedBytes("paztport-stamp\n", "ed25519", bytes("{\"v\":5}")),
                        StandardCharsets.UTF_8));
        assertEquals("paztport-root\ned25519-mldsa44\n",
                new String(Crypto.signedBytes("paztport-root\n", "ed25519-mldsa44", new byte[0]),
                        StandardCharsets.UTF_8));
        // the body's bytes are carried as they are, not as text
        byte[] body = {0, (byte) 0xff, 10};
        byte[] signed = Crypto.signedBytes("d\n", "s", body);
        assertArrayEquals(new byte[] {'d', 10, 's', 10, 0, (byte) 0xff, 10}, signed);
    }

    /** The raw check takes the message whole: what verifies over the signed bytes does not over the body alone. */
    @Test
    void theRawCheckAddsNothingToTheMessage() {
        SigningKey key = SigningKey.generate();
        byte[] body = bytes("body");
        byte[] sig = key.sign("paztport-stamp\n", body);
        byte[] spki = org.paztport.core.encoding.Base64Url.decode(key.verifyKey().text().substring(8));
        assertTrue(Crypto.verifyEd25519(spki, Crypto.signedBytes("paztport-stamp\n", "ed25519", body), sig));
        assertFalse(Crypto.verifyEd25519(spki, body, sig));
        assertFalse(Crypto.verifyEd25519(spki, bytes("paztport-stamp\nbody"), sig));
        // each of these is given the message that was signed, so only the argument named is at fault
        byte[] signed = Crypto.signedBytes("paztport-stamp\n", "ed25519", body);
        assertFalse(Crypto.verifyEd25519(null, signed, sig));
        assertFalse(Crypto.verifyEd25519(spki, null, sig));
        assertFalse(Crypto.verifyEd25519(spki, signed, null));
        assertFalse(Crypto.verifyEd25519(Arrays.copyOf(spki, 43), signed, sig));
        assertFalse(Crypto.verifyEd25519(Arrays.copyOf(spki, 45), signed, sig));
    }

    /**
     * The SDK names the JDK's SunEC for Ed25519, so a JDK without it fails closed: verify answers false and the
     * other methods throw, rather than falling back to whatever provider is left.
     */
    @Test
    void withoutSunEcVerifyIsFalseAndTheRestThrow() {
        SigningKey key = SigningKey.generate();
        byte[] msg = bytes("m");
        byte[] sig = key.sign("d\n", msg);
        String privateText = key.text();
        Provider sunEc = Security.getProvider("SunEC");
        int position = Arrays.asList(Security.getProviders()).indexOf(sunEc) + 1;
        Security.removeProvider("SunEC");
        try {
            assertFalse(key.verifyKey().verify("d\n", msg, sig));
            assertThrows(IllegalStateException.class, SigningKey::generate);
            assertThrows(IllegalStateException.class, () -> key.sign("d\n", msg));
            assertThrows(IllegalArgumentException.class, () -> SigningKey.parse(privateText));
        } finally {
            Security.insertProviderAt(sunEc, position);
        }
        assertTrue(key.verifyKey().verify("d\n", msg, sig));
    }
}
