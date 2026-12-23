// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

import java.security.PrivateKey;
import org.paztport.core.encoding.Base64Url;

/**
 * A private signature key as its key text (spec wire.md, Suites): the name of its suite, {@code .}, then the
 * canonical base64url of the key as the suite encodes it; for {@code ed25519}, the 48-byte PKCS#8 encoding. Unlike
 * a {@link VerifyKey}, a signing key exists only in a suite this SDK implements: a process's own private key that it
 * cannot use is an error at startup, so {@link #parse} refuses it.
 *
 * <p>It signs through its suite alone ({@link #sign}), and no message or {@link #toString} holds its text.
 */
public final class SigningKey {

    private final String text;
    private final PrivateKey key;
    private final VerifyKey verifyKey;

    private SigningKey(String text, PrivateKey key, VerifyKey verifyKey) {
        this.text = text;
        this.key = key;
        this.verifyKey = verifyKey;
    }

    /**
     * A fresh key in the suite {@code ed25519}. Each key is made for one suite, and its bytes never serve another.
     * The new key is read back from its own text by {@link #parse}, so a key this returns is one a key file holding
     * it reads again, with the same public key.
     */
    public static SigningKey generate() {
        return parse(textOf(Crypto.generateEd25519KeyPair().getPrivate().getEncoded()));
    }

    /**
     * The key {@code keyText} writes.
     *
     * @throws IllegalArgumentException when the text is malformed, null included (a
     *     {@link MalformedKeyTextException}), names a suite this SDK does not implement, or holds bytes that are not
     *     a private key of its suite. The message says which, and never quotes the text
     */
    public static SigningKey parse(String keyText) {
        byte[] bytes = keyText == null ? null : VerifyKey.bytesOf(keyText);
        if (bytes == null) {
            throw new MalformedKeyTextException("the private key is not a key text (<suite>.<base64url>)");
        }
        if (!keyText.startsWith(VerifyKey.ED25519 + ".")) {
            throw new IllegalArgumentException("the private key is in a signature suite this SDK does not implement");
        }
        if (!Crypto.isEd25519Pkcs8(bytes)) {
            throw new IllegalArgumentException("the private key is not an ed25519 private key");
        }
        PrivateKey key;
        try {
            key = Crypto.ed25519PrivateKey(bytes);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the private key is not an ed25519 private key");
        }
        return new SigningKey(keyText, key, VerifyKey.parse(textOf(Crypto.ed25519PublicKey(bytes))));
    }

    private static String textOf(byte[] encoded) {
        return VerifyKey.ED25519 + "." + Base64Url.encode(encoded);
    }

    /** The key text: what a key file holds. Secret; never put it in a message or a log. */
    public String text() {
        return text;
    }

    /** The name of the key's suite. */
    public String suite() {
        return verifyKey.suite();
    }

    /** The public key that verifies this key's signatures, in the same suite. */
    public VerifyKey verifyKey() {
        return verifyKey;
    }

    /**
     * This key's signature, by its suite, over the signed bytes of {@code body} under {@code domain}
     * ({@link Crypto#signedBytes}): the domain prefix, the suite's name and a line feed, then the body.
     */
    public byte[] sign(String domain, byte[] body) {
        return Crypto.signEd25519(key, Crypto.signedBytes(domain, verifyKey.suite(), body));
    }

    /** The suite alone: the key's text is secret. */
    @Override
    public String toString() {
        return "SigningKey[" + verifyKey.suite() + "]";
    }
}
