// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import java.util.LinkedHashMap;
import java.util.Map;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.session.ReplyCert;

/**
 * The checks a policy owner makes before it signs, in one place so that no tool can sign without them. Each
 * method signs only what it first confirmed was signed by this same policy key. Every one throws
 * {@link IllegalArgumentException}, having signed nothing the caller can use, when a check fails. Reading and
 * writing files, and naming them in a message, are the caller's.
 *
 * <p>Every message names the thing refused ("keyring ...", "root ..."), for the caller to put a file name before.
 *
 * <p>What these cannot check is the owner's to ensure: that no listed key has been retired since the keyring was
 * signed, that the keyring given is the current one, and that every route in a renewed tree is still allowed.
 */
public final class PolicyOwner {

    private PolicyOwner() {
    }

    /**
     * The keyring signed again until {@code notAfter}. It must verify, expired or not, under the policy key it
     * names, and that key must be {@code policyKey}'s: otherwise the re-signed keyring would not
     * verify under the key it names. Re-signing vouches that each listed key is still its service's current key; a
     * retired key needs a new keyring, not a renewed one.
     */
    public static KeyringFile renewKeyring(KeyringFile ring, long notAfter, SigningKey policyKey) {
        if (ring.policy() == null || !ring.verifies(ring.policy())) {
            throw new IllegalArgumentException("keyring is not signed by its policy key");
        }
        requireOwn(ring, policyKey);
        KeyringFile renewed = ring.renewed(notAfter, policyKey);
        if (!renewed.verifies(ring.policy())) {
            throw new IllegalArgumentException("keyring is not signed by this policy key");
        }
        return renewed;
    }

    /**
     * The keyring with {@code svc}'s key replaced by {@code newKey}, every other service's key kept exactly, signed
     * until {@code notAfter} by {@code policyKey}. The old keyring must verify, expired or not, under the policy key
     * it names, that key must be {@code policyKey}'s, and it must name {@code svc}: a rotation replaces a key, it
     * does not add a service. A {@code notAfter} that no keyring can carry is refused, as in
     * {@link #renewKeyring}. The result is for a verifier to pin beside the old keyring while the service moves to
     * the new key; vouching that the other keys are still current is the owner's, as for a renewal.
     */
    public static KeyringFile rotateKeyring(KeyringFile current, String svc, VerifyKey newKey, long notAfter,
            SigningKey policyKey) {
        if (current.policy() == null || !current.verifies(current.policy())) {
            throw new IllegalArgumentException("keyring is not signed by its policy key");
        }
        if (!current.services().containsKey(svc)) {
            throw new IllegalArgumentException("keyring has no key for service " + svc);
        }
        requireOwn(current, policyKey);
        Map<String, String> services = new LinkedHashMap<>(current.services());
        services.put(svc, newKey.text());
        KeyringFile rotated = KeyringFile.sign(services, current.policy(), notAfter, policyKey);
        if (!rotated.verifies(current.policy())) {
            throw new IllegalArgumentException("keyring is not signed by this policy key");
        }
        return rotated;
    }

    /**
     * The root signed again until {@code notAfter}, with the same {@code root} and {@code rootId} so existing proof
     * bundles stay valid. It must verify, expired or not, under {@code policyPublicKey}, the
     * key text of the policy key that will sign the renewal (a keyring's {@code policy}, once
     * {@link #renewKeyring} has accepted it), and {@code policyKey} must be that key's private half: otherwise the
     * renewed root would not verify under the key it was checked against. Renewing vouches that every route in the
     * tree is still allowed; a narrowed policy is a new tree, never a renewal.
     */
    public static SignedRoot renewRoot(SignedRoot root, String policyPublicKey, long notAfter, SigningKey policyKey) {
        VerifyKey publicKey = policyPublicKey(policyPublicKey);
        if (!root.verify(publicKey)) {
            throw new IllegalArgumentException("root is not signed by this policy key");
        }
        SignedRoot renewed = root.renewed(notAfter, policyKey);
        if (!renewed.verify(publicKey)) {
            throw new IllegalArgumentException("root is not signed by this policy key");
        }
        return renewed;
    }

    /**
     * A reply certificate for {@code svc}'s key in {@code ring}, valid until {@code notAfter}. The certificate
     * vouches that the key is {@code svc}'s in the keyring, so the keyring must verify under the policy key it
     * names, that key must be {@code policyKey}'s, and the keyring must hold a key for {@code svc}.
     */
    public static ReplyCert issueReplyCert(KeyringFile ring, String svc, long notAfter, SigningKey policyKey) {
        if (ring.policy() == null || !ring.verifies(ring.policy())) {
            throw new IllegalArgumentException("keyring is not signed by its policy key");
        }
        String key = ring.services().get(svc);
        if (key == null) {
            throw new IllegalArgumentException("keyring has no key for service " + svc);
        }
        requireOwn(ring, policyKey);
        ReplyCert cert = ReplyCert.issue(ring.policy(), svc, key, notAfter, policyKey);
        if (!cert.verifies(ring.policy())) {
            throw new IllegalArgumentException("keyring is not signed by this policy key");
        }
        return cert;
    }

    /** Refuses a keyring whose policy key is not {@code policyKey}'s own public key, compared as key text. */
    private static void requireOwn(KeyringFile ring, SigningKey policyKey) {
        if (!ring.policy().equals(policyKey.verifyKey().text())) {
            throw new IllegalArgumentException("keyring is not signed by this policy key");
        }
    }

    /**
     * The key {@link #renewRoot} checks against, from its key text. A missing or malformed one is refused under the
     * root's name, as the other refusals are, since the root is what could not be checked; so is one this SDK cannot
     * use, under which no root verifies. The refusal never quotes the key.
     */
    private static VerifyKey policyPublicKey(String policyPublicKey) {
        if (!VerifyKey.isKeyText(policyPublicKey)) {
            throw new IllegalArgumentException("root cannot be checked: the policy key is not a key text");
        }
        VerifyKey key = VerifyKey.parse(policyPublicKey);
        if (!key.usable()) {
            throw new IllegalArgumentException("root cannot be checked: the policy key is in a signature suite this"
                    + " SDK does not implement, or is not a key of its suite");
        }
        return key;
    }
}
