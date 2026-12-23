// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.SigningKey;

class KeyringTest {

    @Test
    void fromFileDecodesPublicKeysThatVerifyRealSignatures() {
        SigningKey gateway = SigningKey.generate();
        SigningKey orders = SigningKey.generate();
        SigningKey policy = SigningKey.generate();

        KeyringFile file = new KeyringFile(
                Map.of(
                        "gateway", gateway.verifyKey().text(),
                        "orders", orders.verifyKey().text()),
                policy.verifyKey().text(), null, 1L);

        Keyring keyring = Keyring.fromFile(file);

        byte[] msg = "hop".getBytes(StandardCharsets.UTF_8);
        assertTrue(keyring.keyFor("gateway").verify("d\n", msg, gateway.sign("d\n", msg)));
        assertTrue(keyring.keyFor("orders").verify("d\n", msg, orders.sign("d\n", msg)));
        assertFalse(keyring.keyFor("orders").verify("d\n", msg, gateway.sign("d\n", msg)));
        assertNull(keyring.keyFor("unknown"), "unknown service has no key");
    }

    /**
     * wire.md, Suites: a keyring keeps every well-formed key. One in a suite this SDK does not implement, or whose
     * bytes are not a key of its suite, is still its service's key and verifies nothing; the other services' keys
     * verify as before.
     */
    @Test
    void fromFileKeepsAKeyItCannotUseAndStillVerifiesTheRest() {
        SigningKey gateway = SigningKey.generate();
        String otherSuite = "mldsa44" + gateway.verifyKey().text().substring(7);
        KeyringFile file = new KeyringFile(Map.of("gateway", gateway.verifyKey().text(), "orders", otherSuite,
                "payment", "ed25519.AAAA"), SigningKey.generate().verifyKey().text(), null, 1L);

        Keyring keyring = Keyring.fromFile(file);

        byte[] msg = "hop".getBytes(StandardCharsets.UTF_8);
        assertTrue(keyring.keyFor("gateway").verify("d\n", msg, gateway.sign("d\n", msg)));
        assertEquals(otherSuite, keyring.keyFor("orders").text());
        assertFalse(keyring.keyFor("orders").usable());
        assertFalse(keyring.keyFor("orders").verify("d\n", msg, gateway.sign("d\n", msg)));
        assertFalse(keyring.keyFor("payment").usable());
    }

    /** A value that is not a key text is never in a keyring read from a file; one built in code is refused. */
    @Test
    void fromFileRefusesAValueThatIsNotAKeyText() {
        String bare = SigningKey.generate().verifyKey().text().substring(8);
        KeyringFile file = new KeyringFile(Map.of("gateway", bare), "ed25519.AAAA", null, 1L);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Keyring.fromFile(file));
        assertTrue(bare.startsWith("MCow"));
        assertFalse(RawEd25519.quotes(e.getMessage(), bare), e.getMessage());
    }
}
