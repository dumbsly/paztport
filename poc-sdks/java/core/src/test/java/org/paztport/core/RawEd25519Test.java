// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;

/**
 * The controls for {@link RawEd25519}: the tests that use it expect refusals, so a helper whose prefix or signing had
 * drifted would leave them passing for the wrong reason. Each helper, asked for the bytes the SDK itself signs, gives
 * the SDK's own signature, which verifies; asked for another suite line, it gives another.
 */
class RawEd25519Test {

    private static final SigningKey POLICY = SigningKey.generate();
    private static final String PIN = POLICY.verifyKey().text();
    private static final long NOT_AFTER = 1_798_761_600_000L;
    private static final Map<String, String> SERVICES = Map.of("pi", SigningKey.generate().verifyKey().text());

    @Test
    void signOverTheSdksSignedBytesIsTheSdksSignature() {
        byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
        byte[] own = POLICY.sign("paztport-keyring\n", body);
        assertArrayEquals(own, RawEd25519.sign(POLICY, Crypto.signedBytes("paztport-keyring\n", "ed25519", body)));
        assertTrue(RawEd25519.verify(POLICY.verifyKey(), Crypto.signedBytes("paztport-keyring\n", "ed25519", body),
                own));
        assertTrue(POLICY.verifyKey().verify("paztport-keyring\n", body, own));
    }

    @Test
    void aKeyringOverTheEd25519LineIsTheSdksOwn() {
        KeyringFile own = KeyringFile.sign(SERVICES, PIN, NOT_AFTER, POLICY);
        assertEquals(own, RawEd25519.keyring(SERVICES, PIN, NOT_AFTER, POLICY));
        assertEquals(own, RawEd25519.keyringOverLine(SERVICES, PIN, NOT_AFTER, POLICY, "ed25519"));
        assertTrue(RawEd25519.keyringOverLine(SERVICES, PIN, NOT_AFTER, POLICY, "ed25519").verifies(PIN));
        assertNotEquals(own.sig(), RawEd25519.keyringOverLine(SERVICES, PIN, NOT_AFTER, POLICY, "mldsa44").sig());
        assertNotEquals(own.sig(), RawEd25519.keyringOverLine(SERVICES, PIN, NOT_AFTER, POLICY, null).sig());
    }

    @Test
    void aCertificateOverTheEd25519LineIsTheSdksOwn() {
        String key = SERVICES.get("pi");
        ReplyCert own = ReplyCert.issue(PIN, "pi", key, NOT_AFTER, POLICY);
        assertEquals(own, RawEd25519.cert(PIN, "pi", key, NOT_AFTER, POLICY));
        assertEquals(own, RawEd25519.certOverLine(PIN, "pi", key, NOT_AFTER, POLICY, "ed25519"));
        assertTrue(RawEd25519.certOverLine(PIN, "pi", key, NOT_AFTER, POLICY, "ed25519").verifies(PIN));
        assertNotEquals(own.sig(), RawEd25519.certOverLine(PIN, "pi", key, NOT_AFTER, POLICY, "mldsa44").sig());
        assertNotEquals(own.sig(), RawEd25519.certOverLine(PIN, "pi", key, NOT_AFTER, POLICY, null).sig());
    }

    @Test
    void aRootOverTheEd25519LineIsTheSdksOwn() {
        byte[] root = Crypto.sha256("root".getBytes(StandardCharsets.UTF_8));
        SignedRoot own = SignedRoot.sign(root, "r1", NOT_AFTER, POLICY);
        SignedRoot raw = RawEd25519.rootOverLine("r1", Base64Url.encode(root), NOT_AFTER, POLICY, "ed25519");
        assertEquals(own, raw);
        assertTrue(raw.verify(VerifyKey.parse(PIN)));
        assertNotEquals(own.sig(),
                RawEd25519.rootOverLine("r1", Base64Url.encode(root), NOT_AFTER, POLICY, "mldsa44").sig());
    }

    @Test
    void overLineReplacesTheSuiteLineAlone() {
        byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
        byte[] signed = Crypto.signedBytes("paztport-root\n", "ed25519", body);
        assertArrayEquals(signed, RawEd25519.overLine(signed, "paztport-root\n", "ed25519", "ed25519"));
        assertArrayEquals(Crypto.signedBytes("paztport-root\n", "mldsa44", body),
                RawEd25519.overLine(signed, "paztport-root\n", "ed25519", "mldsa44"));
        assertArrayEquals("paztport-root\n{\"a\":1}".getBytes(StandardCharsets.UTF_8),
                RawEd25519.overLine(signed, "paztport-root\n", "ed25519", null));
    }
}
