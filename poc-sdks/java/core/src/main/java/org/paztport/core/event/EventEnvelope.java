// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.event;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.internal.JsonWriter;

/**
 * The signed wrapper around an event on its way to the responder. The signature
 * covers the {@code payload} string exactly as sent, so the receiver verifies the
 * bytes it was given. The signed bytes carry a domain prefix, so an event
 * signature can never be mistaken for a stamp signature made with the same key,
 * and after it the name of the signing key's suite (spec wire.md, Suites).
 *
 * @param signer  the service whose key signed the event
 * @param payload base64url of the event's JCS bytes
 * @param sig     base64url of the signature, by the signer's key and its suite, over
 *                {@link #signingBytes(String, String)} of {@code payload}
 */
public record EventEnvelope(String signer, String payload, String sig) {

    /** Domain separator prepended to the payload before signing. */
    public static final String DOMAIN = "paztport-event\n";

    /** The envelope of {@code eventJson}, an event's JCS bytes, signed by {@code key} as {@code signer}. */
    public static EventEnvelope sign(String signer, byte[] eventJson, SigningKey key) {
        String payload = Base64Url.encode(eventJson);
        return new EventEnvelope(signer, payload,
                Base64Url.encode(key.sign(DOMAIN, payload.getBytes(StandardCharsets.UTF_8))));
    }

    /**
     * The exact bytes that are signed under a key of the suite {@code suite}: the domain prefix, the suite's name
     * and a line feed, then the payload string.
     */
    public static byte[] signingBytes(String suite, String payload) {
        return Crypto.signedBytes(DOMAIN, suite, payload.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * True only if {@code sig} is well-formed and valid for this payload under {@code key}, by the key's suite. A
     * key that cannot be used verifies nothing.
     */
    public boolean verifiesWith(VerifyKey key) {
        try {
            return key.verify(DOMAIN, payload.getBytes(StandardCharsets.UTF_8), Base64Url.decode(sig));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The wire form, the body sent to the responder: the envelope's JCS text, its members in JCS order. */
    public String toJson() {
        Map<String, JsonValue> o = new LinkedHashMap<>();
        o.put("signer", new JsonValue.Str(signer));
        o.put("payload", new JsonValue.Str(payload));
        o.put("sig", new JsonValue.Str(sig));
        return JsonWriter.text(new JsonValue.Obj(o));
    }

    /** The event's bytes, or null if the payload is not valid base64url. */
    public byte[] payloadBytes() {
        try {
            return Base64Url.decode(payload);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
