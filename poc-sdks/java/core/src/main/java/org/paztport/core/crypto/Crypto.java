// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * SHA-256, random bytes and the signed bytes of every signed message, through the JDK's standard cryptography API,
 * with no library of the SDK's own. No shared secrets; verifiers need only public keys.
 *
 * <p>A signature is made and checked by the suite of its key (spec wire.md, Suites), through {@link SigningKey} and
 * {@link VerifyKey}: nothing else decodes a key or reaches a signature algorithm. This class holds the one suite
 * built, {@code ed25519}, for those two types alone. Ed25519 names the JDK's own provider, SunEC: providers differ
 * on which signatures verify (Bouncy Castle, say, checks the cofactored equation), and every SDK must answer the
 * same. A JDK without SunEC fails closed. SHA-256 comes from whichever provider the application prefers, since its
 * result does not depend on the provider.
 */
public final class Crypto {

    private static final String ED25519 = "Ed25519";
    /** The JDK's provider of Ed25519, which checks the cofactorless equation the signature rule requires. */
    private static final String ED25519_PROVIDER = "SunEC";
    /** The X.509 SPKI prefix of an Ed25519 key: the 32 key bytes follow it. */
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    /** The PKCS#8 prefix of an Ed25519 key: the 32-byte seed follows it. */
    private static final byte[] ED25519_PKCS8_PREFIX = HexFormat.of().parseHex("302e020100300506032b657004220420");
    private static final SecureRandom RANDOM = new SecureRandom();

    private Crypto() {
    }

    /** Cryptographically strong random bytes for salts and nonces. */
    public static byte[] randomBytes(int length) {
        byte[] out = new byte[length];
        RANDOM.nextBytes(out);
        return out;
    }

    /** SHA-256 of {@code data}: the spec's {@code H}. */
    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * The bytes a signature covers (spec wire.md, Suites): {@code utf8(domain) || utf8(suite) || 0x0A || body}, with
     * {@code domain} the message kind's prefix, its line feed included, and {@code suite} the name of the suite of
     * the key that signs or verifies. The one place a domain prefix meets a body: every signer and verifier, and
     * every {@code signingBytes} a message type offers, comes here.
     */
    public static byte[] signedBytes(String domain, String suite, byte[] body) {
        byte[] prefix = (domain + suite + "\n").getBytes(StandardCharsets.UTF_8);
        byte[] out = Arrays.copyOf(prefix, prefix.length + body.length);
        System.arraycopy(body, 0, out, prefix.length, body.length);
        return out;
    }

    /** True for exactly the 44 bytes of an Ed25519 SPKI: the fixed prefix, then the 32 key bytes (rule 1). */
    static boolean isEd25519Spki(byte[] x509) {
        return x509 != null && x509.length == 44 && Arrays.equals(x509, 0, 12, ED25519_SPKI_PREFIX, 0, 12);
    }

    /** True for exactly the 48 bytes of an Ed25519 PKCS#8 key: the fixed prefix, then the 32-byte seed. */
    static boolean isEd25519Pkcs8(byte[] pkcs8) {
        return pkcs8 != null && pkcs8.length == 48 && Arrays.equals(pkcs8, 0, 16, ED25519_PKCS8_PREFIX, 0, 16);
    }

    /**
     * The raw strict Ed25519 check of the suite {@code ed25519} (spec wire.md, The ed25519 suite): {@code spki} is the
     * key's bytes as they arrived and {@code message} the whole message, with nothing added. Returns false, and never
     * throws, for any input that does not verify. The key must be the 44-byte Ed25519 SPKI and the encodings must
     * pass {@link Ed25519Strict} before the JDK's SunEC checks the equation: libraries differ on those bytes, and
     * every SDK refuses the same ones. The bytes are checked as they arrive, since the JDK accepts the SPKI's length
     * written in long form and would re-encode it canonically.
     *
     * <p>It is the suite's primitive, not a way to check a Paztport signature: a message's signature is checked by
     * {@link VerifyKey#verify}, which builds the signed bytes. Only that and the replays of {@code ed25519.json},
     * whose cases give a key's bytes and a message whole, call this; one outside this package reaches it through a
     * helper in the test jar, so no embedder can check bytes with no suite line.
     */
    static boolean verifyEd25519(byte[] spki, byte[] message, byte[] signature) {
        if (message == null || signature == null || !isEd25519Spki(spki)
                || !Ed25519Strict.encodings(Arrays.copyOfRange(spki, 12, 44), signature)) {
            return false;
        }
        try {
            PublicKey key = KeyFactory.getInstance(ED25519, ED25519_PROVIDER)
                    .generatePublic(new X509EncodedKeySpec(spki));
            Signature s = Signature.getInstance(ED25519, ED25519_PROVIDER);
            s.initVerify(key);
            s.update(message);
            return s.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /**
     * An Ed25519 private key from its 48-byte PKCS#8 encoding, for {@link SigningKey} alone.
     *
     * @throws IllegalArgumentException when the bytes are not that encoding; the message quotes none of them
     */
    static PrivateKey ed25519PrivateKey(byte[] pkcs8) {
        if (!isEd25519Pkcs8(pkcs8)) {
            throw new IllegalArgumentException("not the 48-byte Ed25519 PKCS#8 encoding");
        }
        try {
            return KeyFactory.getInstance(ED25519, ED25519_PROVIDER).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("not an Ed25519 private key");
        }
    }

    /** A raw Ed25519 signature over {@code message}, for {@link SigningKey} alone. */
    static byte[] signEd25519(PrivateKey key, byte[] message) {
        try {
            Signature s = Signature.getInstance(ED25519, ED25519_PROVIDER);
            s.initSign(key);
            s.update(message);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    /**
     * The 44-byte SPKI of the public key that belongs to the Ed25519 private key {@code pkcs8}, for
     * {@link SigningKey} alone. The JDK offers no call from a private key to its public key, so the key pair is
     * generated again from the seed: SunEC's generator takes exactly the seed's 32 bytes from its random source. The
     * result is then held to the private key by a signature made with it, so a JDK whose generator worked otherwise
     * fails here, closed, and never gives a public key that is not this key's.
     *
     * @throws IllegalArgumentException when the bytes are not the 48-byte Ed25519 PKCS#8 encoding
     */
    static byte[] ed25519PublicKey(byte[] pkcs8) {
        PrivateKey key = ed25519PrivateKey(pkcs8);
        byte[] seed = Arrays.copyOfRange(pkcs8, 16, 48);
        byte[] spki;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(ED25519, ED25519_PROVIDER);
            generator.initialize(NamedParameterSpec.ED25519, new SeedOnce(seed));
            spki = generator.generateKeyPair().getPublic().getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 unavailable", e);
        }
        byte[] probe = randomBytes(32);
        if (!verifyEd25519(spki, probe, signEd25519(key, probe))) {
            throw new IllegalStateException("the JDK did not derive this Ed25519 key's public key");
        }
        return spki;
    }

    /** A fresh Ed25519 key pair, for {@link SigningKey#generate} alone. */
    static KeyPair generateEd25519KeyPair() {
        try {
            return KeyPairGenerator.getInstance(ED25519, ED25519_PROVIDER).generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 unavailable", e);
        }
    }

    /** A random source that gives one seed, for {@link #ed25519PublicKey}; anything else asked of it fails. */
    private static final class SeedOnce extends SecureRandom {

        private static final long serialVersionUID = 1L;
        private final transient byte[] seed;
        private transient boolean given;

        SeedOnce(byte[] seed) {
            this.seed = seed;
        }

        @Override
        public void nextBytes(byte[] bytes) {
            if (given || bytes.length != seed.length) {
                throw new IllegalStateException("the JDK did not ask for one Ed25519 seed");
            }
            given = true;
            System.arraycopy(seed, 0, bytes, 0, seed.length);
        }
    }
}
