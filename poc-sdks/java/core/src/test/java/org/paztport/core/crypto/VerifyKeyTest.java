// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.encoding.Base64Url;

/** wire.md, Suites: key text, its three outcomes, and a signature checked by the suite of its key. */
class VerifyKeyTest {

    private static final String DOMAIN = "paztport-stamp\n";

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /** The bytes of {@code key}'s public key under another suite's name: the same bytes, another key. */
    private static String relabelled(SigningKey key, String suite) {
        return suite + key.verifyKey().text().substring("ed25519".length());
    }

    @Test
    void aKeyTextIsASuiteNameADotAndCanonicalBase64UrlOfAtLeastOneByte() {
        for (String text : List.of("ed25519.AAAA", "mldsa44.AAAA", "ed25519-mldsa44.AAAA", "a-b-c.AAAA", "0.AA",
                "a".repeat(32) + ".AA", SigningKey.generate().verifyKey().text())) {
            assertTrue(VerifyKey.isKeyText(text), text);
            assertEquals(text, VerifyKey.parse(text).text());
            assertEquals(text.substring(0, text.indexOf('.')), VerifyKey.parse(text).suite());
        }
    }

    @Test
    void anythingElseIsMalformedAndTheRefusalQuotesNothing() {
        String bare = SigningKey.generate().verifyKey().text().substring(8);
        assertTrue(bare.startsWith("MCow"), "a key with no suite, as an earlier wire version wrote it");
        for (String text : List.of(bare, "", ".AAAA", "ed25519.", "ed25519", "Ed25519.AAAA", "ed25519..AAAA",
                "ed25519.AAAA.AAAA", "ed25519 .AAAA", " ed25519.AAAA", "-ed.AAAA", "ed25519-.AAAA", "ed--x.AAAA",
                "ed_25519.AAAA", "a".repeat(33) + ".AA", "ed25519.AB", "ed25519.AA==", "ed25519.A", "ed25519.AAAA\n",
                "\ned25519.AAAA", "\ted25519.AAAA", "éd25519.AAAA", "ed25519." + bare + "=")) {
            assertFalse(VerifyKey.isKeyText(text), text);
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> VerifyKey.parse(text));
            assertEquals("not a key text (<suite>.<base64url>)", e.getMessage());
        }
        assertFalse(VerifyKey.isKeyText(null));
        assertThrows(IllegalArgumentException.class, () -> VerifyKey.parse(null));
    }

    @Test
    void aKeyInASuiteThisSdkDoesNotImplementReadsAndVerifiesNothing() {
        SigningKey key = SigningKey.generate();
        byte[] body = bytes("body");
        VerifyKey other = VerifyKey.parse(relabelled(key, "mldsa44"));
        assertEquals("mldsa44", other.suite());
        assertFalse(other.usable());
        // not under the bytes that name its own suite, which a verifier trying the bytes as an Ed25519 key would
        // accept, nor under those that name ed25519, which one that dropped the suite name would
        byte[] overOwnSuite = RawEd25519.sign(key, Crypto.signedBytes(DOMAIN, "mldsa44", body));
        byte[] overEd25519 = key.sign(DOMAIN, body);
        assertFalse(other.verify(DOMAIN, body, overOwnSuite));
        assertFalse(other.verify(DOMAIN, body, overEd25519));
        // the positive control: the same signature under the key in its own suite
        assertTrue(key.verifyKey().verify(DOMAIN, body, overEd25519));
        assertFalse(key.verifyKey().verify(DOMAIN, body, overOwnSuite));
    }

    @Test
    void ed25519BytesThatAreNotAKeyReadAndVerifyNothing() {
        SigningKey key = SigningKey.generate();
        byte[] spki = RawEd25519.bytes(key.verifyKey().text());
        byte[] sig = key.sign(DOMAIN, bytes("body"));
        byte[] longer = java.util.Arrays.copyOf(spki, 45);
        byte[] x25519 = spki.clone();
        x25519[8] = 0x6e;
        for (byte[] notAKey : List.of(java.util.Arrays.copyOf(spki, 43), longer, x25519,
                RawEd25519.bytes(key.text()), new byte[] {0})) {
            VerifyKey read = VerifyKey.parse("ed25519." + Base64Url.encode(notAKey));
            assertFalse(read.usable());
            assertFalse(read.verify(DOMAIN, bytes("body"), sig));
        }
    }

    /** {@code usable} is rule 1 and no more: a key no signature verifies under is still a key of the suite. */
    @Test
    void usableIsTheSuitesKeyRuleAndNotThatAnySignatureVerifies() {
        byte[] spki = RawEd25519.bytes(SigningKey.generate().verifyKey().text());
        java.util.Arrays.fill(spki, 12, 44, (byte) 0);
        spki[12] = 1; // the point of order 1, which rule 4 refuses in every signature
        VerifyKey smallOrder = VerifyKey.parse("ed25519." + Base64Url.encode(spki));
        assertTrue(smallOrder.usable());
        assertFalse(smallOrder.verify(DOMAIN, bytes("body"), new byte[64]));
    }

    @Test
    void aSignatureIsOverTheDomainTheSuiteAndTheBody() {
        SigningKey key = SigningKey.generate();
        VerifyKey pub = key.verifyKey();
        byte[] body = bytes("body");
        byte[] sig = key.sign(DOMAIN, body);
        assertTrue(pub.verify(DOMAIN, body, sig));
        assertFalse(pub.verify("paztport-root\n", body, sig), "another domain");
        assertFalse(pub.verify(DOMAIN, bytes("other"), sig), "another body");
        assertFalse(SigningKey.generate().verifyKey().verify(DOMAIN, body, sig), "another key");
        // a signature over an earlier wire version's bytes, the same but for the suite line, does not verify
        byte[] version4 = RawEd25519.sign(key, bytes(DOMAIN + "body"));
        assertFalse(pub.verify(DOMAIN, body, version4));
        assertTrue(Crypto.verifyEd25519(RawEd25519.bytes(pub.text()), bytes(DOMAIN + "body"), version4),
                "the control: it is a genuine signature over those bytes");
    }

    /** A signature's length is its suite's to judge: any other length is a signature that does not verify. */
    @Test
    void verifyIsFalseAndNeverThrowsForWhatDoesNotVerify() {
        SigningKey key = SigningKey.generate();
        VerifyKey pub = key.verifyKey();
        byte[] body = bytes("m");
        for (int length : new int[] {0, 1, 63, 65, 2420}) {
            assertFalse(pub.verify(DOMAIN, body, new byte[length]), length + " bytes");
        }
        assertFalse(pub.verify(DOMAIN, body, null));
        assertFalse(pub.verify(DOMAIN, null, key.sign(DOMAIN, body)));
        assertFalse(pub.verify(null, body, key.sign(DOMAIN, body)));
    }

    @Test
    void keysAreComparedAsText() {
        SigningKey key = SigningKey.generate();
        String text = key.verifyKey().text();
        assertEquals(VerifyKey.parse(text), VerifyKey.parse(text));
        assertEquals(VerifyKey.parse(text).hashCode(), VerifyKey.parse(text).hashCode());
        assertNotEquals(VerifyKey.parse(text), VerifyKey.parse(relabelled(key, "mldsa44")));
        assertNotEquals(VerifyKey.parse(text), SigningKey.generate().verifyKey());
    }

    @Test
    void toStringNamesTheSuiteAndNotTheKey() {
        VerifyKey key = SigningKey.generate().verifyKey();
        assertEquals("VerifyKey[ed25519]", key.toString());
    }
}
