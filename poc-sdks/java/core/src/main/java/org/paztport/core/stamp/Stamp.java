// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.stamp;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.internal.JsonIntegers;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.internal.JsonWriter;
import org.paztport.core.policy.MerkleProof;

/**
 * A version 5 stamp (spec wire.md, Stamps): one hop's signature over what it sent, linked to the stamp before it.
 * {@code rcv} is signed, so a stamp is only good for the receiver it names and a captured one cannot be replayed at
 * another service. {@code ext} commits to the signer's block ({@link Block#commit}), and {@code proof} to the route
 * proof the signer sends with the stamp ({@link MerkleProof#commit}), {@code ""} when it sends none. {@code prev} is
 * {@code ""} at the origin and otherwise {@link #prevOf} of the stamp before it. The signature is made by the suite
 * of the signer's key and covers the JCS bytes of the stamp's other eleven members, which escape every string, so no
 * field needs a rule against a delimiter; a lone surrogate or a noncharacter, which no reader reads, is never signed.
 */
public record Stamp(String svc, String inst, String rid, long ts, String sess, String rcv, String bind,
        String ext, String proof, String prev, String sig) {

    /** The stamp version this SDK signs and reads (spec wire.md, Stamps): the one place the number is written. */
    public static final int VERSION = 5;

    /** The stamp's domain prefix (spec wire.md, Encodings), so no other signed message reads as a stamp. */
    private static final String DOMAIN = "paztport-stamp\n";

    /** What {@link #prevOf} hashes before the signature's bytes, naming what is hashed (spec wire.md, Chains). */
    private static final byte[] PREV_PREFIX = "paztport-prev\n".getBytes(StandardCharsets.UTF_8);

    /**
     * Signs a stamp with {@code key}, by its suite. {@code proof} is the commitment to the route proof sent with the
     * stamp, {@link MerkleProof#commit} of it, and {@code prev} the link to the stamp before it, {@link #prevOf} of
     * its {@code sig}, or {@code ""} at the origin.
     *
     * @throws IllegalArgumentException a field that is null or holds a lone surrogate or a noncharacter, or a
     *     {@code ts} outside [0, 2^53 &minus; 1]
     */
    public static Stamp sign(String svc, String inst, String rid, long ts, String sess, String rcv, String bind,
            String ext, String proof, String prev, SigningKey key) {
        if (!JsonIntegers.inRange(ts)) {
            throw new IllegalArgumentException("stamp ts must be an integer in [0, 2^53 - 1]");
        }
        Stamp unsigned = new Stamp(svc, inst, rid, ts, sess, rcv, bind, ext, proof, prev, "");
        return new Stamp(svc, inst, rid, ts, sess, rcv, bind, ext, proof, prev,
                Base64Url.encode(key.sign(DOMAIN, unsigned.body())));
    }

    /**
     * The link a stamp holds to the one before it (spec wire.md, Chains): the base64url of
     * {@code H(utf8("paztport-prev\n") || sigBytes)}, with {@code sigBytes} what {@code sig}, the earlier stamp's
     * signature text, decodes to. A hash, so a chain holds each signature once, whatever length its suite gives it.
     * Every writer of a stamp after the origin and the one link check come here.
     *
     * @throws IllegalArgumentException when {@code sig} is not canonical base64url; a stamp read off the wire never
     *     holds such a {@code sig}
     */
    public static String prevOf(String sig) {
        byte[] sigBytes = Base64Url.decode(sig);
        byte[] in = new byte[PREV_PREFIX.length + sigBytes.length];
        System.arraycopy(PREV_PREFIX, 0, in, 0, PREV_PREFIX.length);
        System.arraycopy(sigBytes, 0, in, PREV_PREFIX.length, sigBytes.length);
        return Base64Url.encode(Crypto.sha256(in));
    }

    /**
     * The bytes the stamp's signature covers under a key of the suite {@code suite}: {@code utf8("paztport-stamp\n")},
     * the suite's name and a line feed, then the JCS bytes of the eleven members other than {@code sig}, {@code v}
     * included (spec wire.md, Fields and signed bytes).
     *
     * @throws IllegalArgumentException a field that is null or holds a lone surrogate or a noncharacter, or a
     *     {@code ts} that is not a protocol integer
     */
    public byte[] signingBytes(String suite) {
        return Crypto.signedBytes(DOMAIN, suite, body());
    }

    /**
     * Whether {@code sig} is {@code key}'s signature over this stamp, by the key's suite. False, never an exception,
     * for a key that cannot be used, a field no stamp may hold, or a signature that does not verify.
     */
    public boolean verifiesUnder(VerifyKey key) {
        try {
            return key != null && key.verify(DOMAIN, body(), Base64Url.decode(sig));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The JCS bytes of the stamp without {@code sig}: what follows the prefix and the suite in the signed bytes. */
    private byte[] body() {
        Map<String, JsonValue> members = members();
        members.remove("sig");
        // the writer refuses a lone surrogate and a noncharacter, as the reader does, so neither is ever signed
        return JsonWriter.wire(new JsonValue.Obj(members));
    }

    /** The wire form: the object's JCS text, its members in JCS order. */
    public String toJson() {
        return JsonWriter.text(tree());
    }

    /** The stamp as a JSON value. */
    JsonValue.Obj tree() {
        return new JsonValue.Obj(members());
    }

    /** The stamp's twelve members, each checked for null so a missing field names itself. */
    private Map<String, JsonValue> members() {
        Map<String, JsonValue> o = new LinkedHashMap<>();
        o.put("v", new JsonValue.Int(VERSION));
        o.put("svc", text("svc", svc));
        o.put("inst", text("inst", inst));
        o.put("rid", text("rid", rid));
        o.put("ts", new JsonValue.Int(ts));
        o.put("sess", text("sess", sess));
        o.put("rcv", text("rcv", rcv));
        o.put("bind", text("bind", bind));
        o.put("ext", text("ext", ext));
        o.put("proof", text("proof", proof));
        o.put("prev", text("prev", prev));
        o.put("sig", text("sig", sig));
        return o;
    }

    private static JsonValue.Str text(String field, String value) {
        if (value == null) {
            throw new IllegalArgumentException("stamp field " + field + " is null");
        }
        return new JsonValue.Str(value);
    }
}
