// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.session.ReplyCert;

class PolicyOwnerTest {

    private static final long OLD = 1_000L;
    private static final long NEW = 4_102_444_800_000L;

    private final SigningKey policy = SigningKey.generate();
    private final SigningKey other = SigningKey.generate();

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    private static Map<String, String> services() {
        return Map.of("orders", pub(SigningKey.generate()));
    }

    private KeyringFile ring(SigningKey named, SigningKey signer, long notAfter) {
        return RawEd25519.keyring(services(), pub(named), notAfter, signer);
    }

    @Test
    void renewsAKeyringEvenWhenExpired() {
        KeyringFile expired = ring(policy, policy, OLD);

        KeyringFile renewed = PolicyOwner.renewKeyring(expired, NEW, policy);
        assertEquals(NEW, renewed.notAfter());
        assertEquals(expired.services(), renewed.services());
        assertTrue(renewed.verifies(pub(policy)));
    }

    @Test
    void refusesAKeyringThatDoesNotVerifyUnderTheKeyItNames() {
        KeyringFile signed = ring(policy, policy, NEW);
        KeyringFile tampered = new KeyringFile(services(), signed.policy(), signed.sig(), signed.notAfter());
        KeyringFile unsigned = new KeyringFile(signed.services(), signed.policy(), null, signed.notAfter());

        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.renewKeyring(tampered, NEW, policy));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.renewKeyring(unsigned, NEW, policy));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.renewKeyring(ring(other, other, NEW), NEW, policy));
    }

    @Test
    void renewsARootOnlyIfThisKeySignedIt() {
        PolicyBuilder.Result built = PolicyBuilder.build(List.of(List.of("gateway", "orders")), 4, OLD,
                policy);

        SignedRoot renewed = PolicyOwner.renewRoot(built.signedRoot(), pub(policy), NEW, policy);

        assertEquals(built.signedRoot().rootId(), renewed.rootId());
        assertEquals(built.signedRoot().root(), renewed.root());
        assertEquals(NEW, renewed.notAfter());
        assertTrue(renewed.verify(policy.verifyKey()));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.renewRoot(built.signedRoot(), pub(other), NEW, other));
    }

    @Test
    void refusesToRenewARootWithAPrivateKeyThatIsNotThePolicyKeysOwn() {
        SignedRoot root = SignedRoot.sign(new byte[32], "root-1", OLD, policy);

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.renewRoot(root, pub(policy), NEW, other));
        assertEquals("root is not signed by this policy key", e.getMessage());
    }

    @Test
    void refusesToRenewARootAgainstAMalformedPolicyKey() {
        SignedRoot root = SignedRoot.sign(new byte[32], "root-1", OLD, policy);

        for (String key : Arrays.asList(null, "", "not base64url!", Base64Url.encode(new byte[12]))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> PolicyOwner.renewRoot(root, key, NEW, policy));
            assertEquals("root cannot be checked: the policy key is not a key text", e.getMessage());
        }
        // A key text that reads and is no key the SDK can use: the policy key's own bytes under another suite's
        // name, and ed25519 over bytes that decode and are not a key.
        String usable = pub(policy);
        for (String key : List.of("mldsa44" + usable.substring(7), "ed25519." + Base64Url.encode(new byte[12]),
                "ed25519." + usable.substring(8, 8 + 56))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> PolicyOwner.renewRoot(root, key, NEW, policy));
            assertEquals("root cannot be checked: the policy key is in a signature suite this SDK does not"
                    + " implement, or is not a key of its suite", e.getMessage());
            assertFalse(RawEd25519.quotes(e.getMessage(), key));
        }
        assertEquals(NEW, PolicyOwner.renewRoot(root, usable, NEW, policy).notAfter(), "the control");
    }

    @Test
    void issuesAReplyCertOnlyForTheKeyTheKeyringHolds() {
        KeyringFile ring = ring(policy, policy, NEW);

        ReplyCert cert = PolicyOwner.issueReplyCert(ring, "orders", NEW, policy);

        assertEquals(ring.services().get("orders"), cert.key());
        assertEquals("orders", cert.svc());
        assertTrue(cert.verifies(pub(policy)));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.issueReplyCert(ring, "payment", NEW, policy));
    }

    @Test
    void refusesACertFromAKeyringThatDoesNotVerifyOrIsAnotherKeys() {
        KeyringFile signed = ring(policy, policy, NEW);
        KeyringFile tampered = new KeyringFile(services(), signed.policy(), signed.sig(), signed.notAfter());

        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.issueReplyCert(tampered, "orders", NEW, policy));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.issueReplyCert(ring(other, other, NEW), "orders", NEW, policy));
    }

    @Test
    void rotateKeyringReplacesOnlyTheNamedServicesKey() {
        String orders = pub(SigningKey.generate());
        String gateway = pub(SigningKey.generate());
        KeyringFile current = KeyringFile.sign(Map.of("orders", orders, "gateway", gateway), pub(policy), OLD,
                policy);
        SigningKey fresh = SigningKey.generate();

        KeyringFile rotated = PolicyOwner.rotateKeyring(current, "orders", fresh.verifyKey(), NEW,
                policy);

        assertEquals(Map.of("orders", pub(fresh), "gateway", gateway), rotated.services());
        assertEquals(pub(policy), rotated.policy());
        assertEquals(NEW, rotated.notAfter());
        assertTrue(rotated.verifies(pub(policy)));
    }

    @Test
    void rotateKeyringRefusesAKeyringTheKeyDidNotSign() {
        VerifyKey fresh = SigningKey.generate().verifyKey();
        KeyringFile signed = ring(policy, policy, NEW);
        KeyringFile tampered = new KeyringFile(services(), signed.policy(), signed.sig(), signed.notAfter());

        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.rotateKeyring(tampered, "orders", fresh, NEW, policy));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.rotateKeyring(ring(other, other, NEW), "orders", fresh, NEW, policy));
        assertThrows(IllegalArgumentException.class, () -> PolicyOwner.rotateKeyring(ring(policy, policy, NEW),
                "orders", fresh, KeyringFile.MAX_NOT_AFTER + 1, policy));
    }

    @Test
    void rotateKeyringRefusesAServiceTheKeyringDoesNotName() {
        VerifyKey fresh = SigningKey.generate().verifyKey();

        assertThrows(IllegalArgumentException.class,
                () -> PolicyOwner.rotateKeyring(ring(policy, policy, NEW), "payment", fresh, NEW,
                        policy));
    }
}
