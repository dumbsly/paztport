// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import java.util.LinkedHashMap;
import java.util.Map;
import org.paztport.core.crypto.VerifyKey;

/**
 * The public keys of every known service, keyed by service name. It holds every key its keyring names, whether or
 * not this SDK can use it (spec wire.md, Suites): a key in a suite it does not implement, or whose bytes are not a
 * key of its suite, is still its service's key, so the service is known and nothing verifies under that key.
 */
public final class Keyring {

    private final Map<String, VerifyKey> keys;

    private Keyring(Map<String, VerifyKey> keys) {
        this.keys = Map.copyOf(keys);
    }

    /** A keyring of {@code keys}, service name to key. */
    public static Keyring of(Map<String, VerifyKey> keys) {
        return new Keyring(keys);
    }

    /**
     * The keys of a {@link KeyringFile}, each read from its key text. Every well-formed key is kept, usable or not.
     *
     * @throws IllegalArgumentException when a value is not a key text, which no keyring read from a file or a
     *     message holds
     */
    public static Keyring fromFile(KeyringFile file) {
        Map<String, VerifyKey> keys = new LinkedHashMap<>();
        file.services().forEach((svc, text) -> keys.put(svc, VerifyKey.parse(text)));
        return new Keyring(keys);
    }

    /** The public key for a service, or null if the service is unknown (fail closed). */
    public VerifyKey keyFor(String svc) {
        return keys.get(svc);
    }
}
