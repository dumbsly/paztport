// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.keygen;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.policy.KeyringFile;

/**
 * Generates one Ed25519 keypair per service plus a policy keypair, and projects
 * the public half into a {@link KeyringFile} signed by the policy key. Pure logic; file writing lives in
 * {@link KeygenMain}.
 */
public final class KeyGenerator {

    private KeyGenerator() {
    }

    /** All generated keys, each in the suite {@code ed25519}: one per service, keyed by name, plus the policy key. */
    public record Result(Map<String, SigningKey> services, SigningKey policy) {
        public Result {
            services = new LinkedHashMap<>(services);
        }
    }

    public static Result generate(List<String> serviceNames) {
        Map<String, SigningKey> services = new LinkedHashMap<>();
        for (String svc : serviceNames) {
            services.put(svc, SigningKey.generate());
        }
        return new Result(services, SigningKey.generate());
    }

    /** The policy public key, as its key text: the value a verifier pins out of band. */
    public static String policyPublicKey(Result result) {
        return result.policy().verifyKey().text();
    }

    /**
     * The keyring, signed by the policy key so that a verifier holding the pin need not trust the file's origin, and
     * stops trusting it after {@code notAfter} (milliseconds since the epoch, inclusive). What the signature vouches
     * for holds by construction: every listed key is the one just generated for its service.
     */
    public static KeyringFile toKeyring(Result result, long notAfter) {
        Map<String, String> services = new LinkedHashMap<>();
        result.services().forEach((svc, key) -> services.put(svc, key.verifyKey().text()));
        return KeyringFile.sign(services, policyPublicKey(result), notAfter, result.policy());
    }
}
