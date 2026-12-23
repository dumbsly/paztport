// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.spring.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.policy.SignedRoot;

/**
 * {@link StartupMaterial#require} on a pin it cannot use: the starter reads its pin through the key-file loader,
 * which has refused text that is not a key text already, so that cause is reached only by a caller that passes the
 * pin itself. Each cause is named for what it is, and no message quotes the pin.
 */
class StartupMaterialTest {

    private static final long NOW = 1_767_225_600_000L;
    private static final long NOT_AFTER = 4_102_444_800_000L;
    private static final Path KEYRING = Path.of("keyring.json");
    private static final Path ROOT = Path.of("root.json");

    private final SigningKey policy = SigningKey.generate();
    private final String pin = policy.verifyKey().text();
    private final KeyringFile keyring = KeyringFile.sign(
            Map.of("gateway", SigningKey.generate().verifyKey().text()), pin, NOT_AFTER, policy);
    private final SignedRoot root = PolicyBuilder.build(List.of(List.of("gateway", "orders")), 4, NOT_AFTER, policy)
            .signedRoot();

    private String refusal(String policyPin) {
        return assertThrows(IllegalStateException.class,
                () -> StartupMaterial.require(keyring, KEYRING, root, ROOT, policyPin, NOW)).getMessage();
    }

    @Test
    void soundMaterialPasses() {
        StartupMaterial.require(keyring, KEYRING, root, ROOT, pin, NOW);
    }

    @Test
    void aPinThatIsNotAKeyTextIsRefusedAsOneAnEarlierWireVersionWrote() {
        String bare = pin.substring(pin.indexOf('.') + 1);
        for (String notKeyText : List.of(bare, "some words", "")) {
            String message = refusal(notKeyText);
            assertEquals("paztport.policy-key-path holds a value that is not a key text (<suite>.<base64url>): a key"
                    + " that names no signature suite was written for an earlier wire version, so make new keys",
                    message);
            assertFalse(message.contains(bare));
        }
    }

    @Test
    void aPinInASuiteNotImplementedOrWithBytesThatAreNotAKeyIsRefusedAsUnusable() {
        String bare = pin.substring(pin.indexOf('.') + 1);
        for (String unusable : List.of("mldsa44." + bare, "ed25519.AAAA", policy.text())) {
            String message = refusal(unusable);
            assertEquals("paztport.policy-key-path holds a key that cannot be used: it is in a signature suite this"
                    + " SDK does not implement, or its bytes are not a key of its suite", message);
            assertFalse(message.contains(bare));
        }
    }
}
