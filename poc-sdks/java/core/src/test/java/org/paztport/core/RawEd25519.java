// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;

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

    /**
     * {@code signedBytes}, a message's signed bytes under {@code domain} and the suite {@code from}, with the suite
     * line naming {@code to} in its place; null leaves the line out, as an earlier wire version signed.
     */
    public static byte[] overLine(byte[] signedBytes, String domain, String from, String to) {
        int prefix = (domain + from + "\n").getBytes(StandardCharsets.UTF_8).length;
        byte[] head = (to == null ? domain : domain + to + "\n").getBytes(StandardCharsets.UTF_8);
        byte[] out = Arrays.copyOf(head, head.length + signedBytes.length - prefix);
        System.arraycopy(signedBytes, prefix, out, head.length, signedBytes.length - prefix);
        return out;
    }

    /**
     * A keyring naming the policy key {@code policy}, signed by {@code signer}, whoever that is, over the keyring's
     * own signed bytes: what a signer other than the SDK's can make, which {@code KeyringFile.sign} refuses to.
     */
    public static KeyringFile keyring(Map<String, String> services, String policy, long notAfter, SigningKey signer) {
        return new KeyringFile(services, policy,
                Base64Url.encode(sign(signer, KeyringFile.signingBytes(policy, services, notAfter))), notAfter);
    }

    /** As {@link #keyring}, signed over the bytes whose suite line names {@code suite}, or has none when null. */
    public static KeyringFile keyringOverLine(Map<String, String> services, String policy, long notAfter,
            SigningKey signer, String suite) {
        byte[] bytes = overLine(KeyringFile.signingBytes(policy, services, notAfter), "paztport-keyring\n",
                VerifyKey.parse(policy).suite(), suite);
        return new KeyringFile(services, policy, Base64Url.encode(sign(signer, bytes)), notAfter);
    }

    /** A reply certificate naming {@code policy}, signed by {@code signer} over the certificate's own signed bytes. */
    public static ReplyCert cert(String policy, String svc, String key, long notAfter, SigningKey signer) {
        return new ReplyCert(policy, svc, key, notAfter,
                Base64Url.encode(sign(signer, ReplyCert.signingBytes(policy, svc, key, notAfter))));
    }

    /** As {@link #cert}, signed over the bytes whose suite line names {@code suite}, or has none when null. */
    public static ReplyCert certOverLine(String policy, String svc, String key, long notAfter, SigningKey signer,
            String suite) {
        byte[] bytes = overLine(ReplyCert.signingBytes(policy, svc, key, notAfter), "paztport-reply-cert\n",
                VerifyKey.parse(policy).suite(), suite);
        return new ReplyCert(policy, svc, key, notAfter, Base64Url.encode(sign(signer, bytes)));
    }

    /** A root signed by {@code signer} over the bytes whose suite line names {@code suite}, or has none when null. */
    public static SignedRoot rootOverLine(String rootId, String root, long notAfter, SigningKey signer,
            String suite) {
        byte[] bytes = overLine(SignedRoot.signingBytes("x", rootId, root, notAfter), "paztport-root\n", "x", suite);
        return new SignedRoot(rootId, root, Base64Url.encode(sign(signer, bytes)), notAfter);
    }

    /**
     * Whether {@code message} quotes {@code value}, a key text or what stands in for one: the whole value, or the
     * part after its suite name, the bytes an earlier wire version wrote bare. A value too short to tell from
     * ordinary words (under eight characters) cannot be searched for, and is never quoted by that measure.
     */
    public static boolean quotes(String message, String value) {
        String bytes = value.substring(value.indexOf('.') + 1);
        return (value.length() >= 8 && message.contains(value)) || (bytes.length() >= 8 && message.contains(bytes));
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
