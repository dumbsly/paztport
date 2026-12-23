// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.encoding.Base64Url;

/** wire.md, Suites: a process's own private key, which it either can use or refuses at startup. */
class SigningKeyTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void aGeneratedKeyIsEd25519KeyTextOverThePkcs8AndTheSpki() {
        SigningKey key = SigningKey.generate();
        assertEquals("ed25519", key.suite());
        assertTrue(key.text().startsWith("ed25519.MC4CAQAw"), "ed25519. then the 48-byte PKCS#8");
        assertEquals(48, RawEd25519.bytes(key.text()).length);
        assertTrue(key.verifyKey().text().startsWith("ed25519.MCowBQYDK2VwAyEA"), "ed25519. then the 44-byte SPKI");
        assertTrue(key.verifyKey().usable());
        assertNotEquals(key.text(), SigningKey.generate().text());
    }

    @Test
    void aKeyReadFromItsTextSignsAsItDidAndHasTheSamePublicKey() {
        SigningKey key = SigningKey.generate();
        SigningKey read = SigningKey.parse(key.text());
        assertEquals(key.text(), read.text());
        assertEquals(key.verifyKey(), read.verifyKey());
        assertTrue(key.verifyKey().verify("d\n", bytes("m"), read.sign("d\n", bytes("m"))));
    }

    /** The public key is derived from the seed; RFC 8032's first test vector pins the derivation. */
    @Test
    void thePublicKeyIsTheOneTheSeedGives() {
        HexFormat hex = HexFormat.of();
        byte[] pkcs8 = hex.parseHex(RawEd25519.PKCS8_PREFIX
                + "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        SigningKey key = SigningKey.parse("ed25519." + Base64Url.encode(pkcs8));
        assertEquals("302a300506032b6570032100"
                + "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                hex.formatHex(RawEd25519.bytes(key.verifyKey().text())));
    }

    @Test
    void signsTheSignedBytesOfItsSuite() {
        SigningKey key = SigningKey.generate();
        byte[] sig = key.sign("paztport-event\n", bytes("payload"));
        assertEquals(64, sig.length);
        assertTrue(Crypto.verifyEd25519(RawEd25519.bytes(key.verifyKey().text()),
                bytes("paztport-event\ned25519\npayload"), sig));
    }

    @Test
    void aPrivateKeyThisSdkCannotUseIsRefusedAndNeverQuoted() {
        SigningKey key = SigningKey.generate();
        String bare = key.text().substring(8);
        assertTrue(bare.startsWith("MC4CAQAw"));
        byte[] pkcs8 = RawEd25519.bytes(key.text());
        byte[] otherAlgorithm = pkcs8.clone();
        otherAlgorithm[11] = 0x6e; // the X25519 identifier
        String[][] cases = {
            {bare, "the private key is not a key text (<suite>.<base64url>)"},
            {"", "the private key is not a key text (<suite>.<base64url>)"},
            {null, "the private key is not a key text (<suite>.<base64url>)"},
            {"mldsa44." + bare, "the private key is in a signature suite this SDK does not implement"},
            {"ed25519-mldsa44." + bare, "the private key is in a signature suite this SDK does not implement"},
            {"ed25519.AAAA", "the private key is not an ed25519 private key"},
            {"ed25519." + Base64Url.encode(Arrays.copyOf(pkcs8, 47)), "the private key is not an ed25519 private key"},
            {"ed25519." + Base64Url.encode(Arrays.copyOf(pkcs8, 49)), "the private key is not an ed25519 private key"},
            {"ed25519." + Base64Url.encode(otherAlgorithm), "the private key is not an ed25519 private key"},
            {key.verifyKey().text(), "the private key is not an ed25519 private key"},
        };
        for (String[] c : cases) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> SigningKey.parse(c[0]));
            assertEquals(c[1], e.getMessage());
            assertFalse(e.getMessage().contains("MC4CAQAw"));
            assertEquals(null, e.getCause(), "no cause that could carry the key");
        }
    }

    @Test
    void toStringNamesTheSuiteAndNotTheKey() {
        SigningKey key = SigningKey.generate();
        assertEquals("SigningKey[ed25519]", key.toString());
        assertFalse(key.toString().contains("MC4CAQAw"));
    }
}
