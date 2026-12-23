// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.HexFormat;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;

/**
 * Ed25519 with nothing around it, for tests and vector exporters alone: a signature over bytes the SDK's signer never
 * writes (a message with no suite line, as an earlier wire version signed it, or one naming another suite), the
 * vector files' keys, derived from their names, and a key's bytes. The SDK itself signs and verifies only through
 * {@link SigningKey} and {@link VerifyKey}. Shared with the http module's tests through core's test jar.
 */
public final class RawEd25519 {

    /** The PKCS#8 prefix of an Ed25519 key, in hex: the 32-byte seed follows it. */
    public static final String PKCS8_PREFIX = "302e020100300506032b657004220420";

    private RawEd25519() {
    }

    /** {@code key}'s Ed25519 signature over exactly {@code message}: no domain prefix and no suite line is added. */
    public static byte[] sign(SigningKey key, byte[] message) {
        try {
            Signature s = Signature.getInstance("Ed25519", "SunEC");
            s.initSign(KeyFactory.getInstance("Ed25519", "SunEC").generatePrivate(
                    new PKCS8EncodedKeySpec(bytes(key.text()))));
            s.update(message);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Whether {@code signature} is {@code key}'s Ed25519 signature over exactly {@code message}, by the JDK alone:
     * a control, to show that a signature the SDK refuses is a genuine one over other bytes.
     */
    public static boolean verify(VerifyKey key, byte[] message, byte[] signature) {
        try {
            Signature s = Signature.getInstance("Ed25519", "SunEC");
            s.initVerify(KeyFactory.getInstance("Ed25519", "SunEC").generatePublic(
                    new X509EncodedKeySpec(bytes(key.text()))));
            s.update(message);
            return s.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** The bytes a key text holds: what follows its suite name and the dot, decoded. */
    public static byte[] bytes(String keyText) {
        return Base64Url.decode(keyText.substring(keyText.indexOf('.') + 1));
    }

    /**
     * The key {@code v5.json}'s rule gives {@code name}, in the suite {@code ed25519}: its seed is
     * {@code SHA-256(utf8("paztport-v3-vector-key:" + name))}, and the public key follows from it.
     */
    public static SigningKey derive(String name) {
        byte[] seed = Crypto.sha256(("paztport-v3-vector-key:" + name).getBytes(StandardCharsets.UTF_8));
        return SigningKey.parse(VerifyKey.ED25519 + "."
                + Base64Url.encode(HexFormat.of().parseHex(PKCS8_PREFIX + HexFormat.of().formatHex(seed))));
    }
}
