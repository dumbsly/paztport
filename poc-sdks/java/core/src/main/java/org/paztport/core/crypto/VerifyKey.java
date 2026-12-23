// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

import org.paztport.core.encoding.Base64Url;

/**
 * A public signature key as its key text (spec wire.md, Suites): the name of its suite, {@code .}, then the
 * canonical base64url of the key as the suite encodes it, for example {@code ed25519.MCowBQYDK2VwAyEA...}. A key
 * belongs to one suite, and a signature is checked by the suite of the key it is checked under.
 *
 * <p>Reading checks the text's grammar and nothing more, so a reader that implements a suite and one that does not
 * agree on which objects read. A key in a suite this SDK does not implement, or whose bytes are not a key of its
 * suite, is still a key: it is kept, it is its service's key, and it verifies nothing ({@link #usable} is false).
 * One suite is built, {@link #ED25519}.
 *
 * <p>Two keys are equal when their texts are: the same bytes under two suite names are two keys.
 */
public final class VerifyKey {

    /** The name of the one suite this SDK implements (spec wire.md, The ed25519 suite). */
    public static final String ED25519 = "ed25519";

    /** A suite name is at most this many characters. */
    private static final int MAX_SUITE = 32;

    private final String text;
    private final String suite;
    /** The key's bytes when it can be used; null when it verifies nothing. */
    private final byte[] ed25519Spki;

    private VerifyKey(String text, String suite, byte[] bytes) {
        this.text = text;
        this.suite = suite;
        this.ed25519Spki = suite.equals(ED25519) && Crypto.isEd25519Spki(bytes) ? bytes : null;
    }

    /**
     * Whether {@code text} is a key text by its grammar alone: a suite name matching
     * {@code [a-z0-9]+(-[a-z0-9]+)*} of at most 32 characters, {@code .}, then canonical base64url of at least one
     * byte. False for null. It says nothing of whether the suite is implemented or the bytes are a key.
     */
    public static boolean isKeyText(String text) {
        return text != null && bytesOf(text) != null;
    }

    /**
     * The key {@code keyText} writes.
     *
     * @throws MalformedKeyTextException when the text is malformed, null included; never for a suite this SDK does
     *     not implement or for bytes that are not a key of their suite. The message does not quote the text
     */
    public static VerifyKey parse(String keyText) {
        byte[] bytes = keyText == null ? null : bytesOf(keyText);
        if (bytes == null) {
            throw new MalformedKeyTextException("not a key text (<suite>.<base64url>)");
        }
        return new VerifyKey(keyText, keyText.substring(0, keyText.indexOf('.')), bytes);
    }

    /** The bytes a well-formed key text holds, or null for a malformed one. */
    static byte[] bytesOf(String text) {
        int dot = text.indexOf('.');
        if (dot < 0 || !isSuiteName(text.substring(0, dot))) {
            return null;
        }
        try {
            byte[] bytes = Base64Url.decode(text.substring(dot + 1));
            return bytes.length == 0 ? null : bytes;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** {@code [a-z0-9]+(-[a-z0-9]+)*}, at most 32 characters, read a character at a time. */
    private static boolean isSuiteName(String name) {
        if (name.isEmpty() || name.length() > MAX_SUITE) {
            return false;
        }
        boolean afterHyphen = true;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '-') {
                if (afterHyphen) {
                    return false;
                }
                afterHyphen = true;
            } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                afterHyphen = false;
            } else {
                return false;
            }
        }
        return !afterHyphen;
    }

    /** The key text, as it was read: what a keyring, a pin or a certificate writes, and what keys are compared by. */
    public String text() {
        return text;
    }

    /** The name of the key's suite: the text before the {@code .}. */
    public String suite() {
        return suite;
    }

    /**
     * Whether this SDK implements the key's suite and the bytes pass that suite's key rule: for {@code ed25519}
     * rule 1, the 44-byte SubjectPublicKeyInfo, and no more. It does not say that any signature verifies under the
     * key. A key that is not usable verifies nothing.
     */
    public boolean usable() {
        return ed25519Spki != null;
    }

    /**
     * Whether {@code signature} is this key's signature, by its suite, over the signed bytes of {@code body} under
     * {@code domain} ({@link Crypto#signedBytes}). False, never an exception, for a key that is not usable, a null
     * argument or anything that does not verify, so callers fail closed on a boolean.
     */
    public boolean verify(String domain, byte[] body, byte[] signature) {
        if (ed25519Spki == null || domain == null || body == null || signature == null) {
            return false;
        }
        return Crypto.verifyEd25519(ed25519Spki, Crypto.signedBytes(domain, suite, body), signature);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof VerifyKey key && key.text.equals(text);
    }

    @Override
    public int hashCode() {
        return text.hashCode();
    }

    /** The suite alone: a key's text is not written into a log by accident. */
    @Override
    public String toString() {
        return "VerifyKey[" + suite + "]";
    }
}
