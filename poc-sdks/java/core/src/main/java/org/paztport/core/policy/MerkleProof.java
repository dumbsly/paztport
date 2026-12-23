// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.encoding.Text;
import org.paztport.core.internal.JsonFields;
import org.paztport.core.internal.JsonReader;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.internal.JsonWriter;

/**
 * A membership proof for one route, carried in {@code X-Path-Proof}. Padded to a
 * fixed depth so its length leaks nothing about how many routes the tree holds.
 *
 * <p>{@code dirs} has one character per level: {@code 'L'} means the working
 * hash is the left input at that level (sibling on the right), {@code 'R'} the
 * reverse. Every field is required; a null field or sibling is rejected at
 * construction, so a decoded proof is never partly empty.
 */
public record MerkleProof(String leafSalt, List<String> siblings, String dirs, String rootId) {

    /** Every leaf salt is exactly this long; see {@link #verify}. */
    public static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;
    private static final Set<String> MEMBERS = Set.of("leafSalt", "siblings", "dirs", "rootId");

    /**
     * A proof holds what step 1 of the proof checks reads, whether it is read or built: no null member, and
     * {@code dirs} one {@code L} or {@code R} per sibling. So no proof a stamper commits to and sends is one its
     * receiver cannot read.
     *
     * @throws NullPointerException a null member or sibling
     * @throws IllegalArgumentException a {@code dirs} that is not one L or R per sibling
     */
    public MerkleProof {
        Objects.requireNonNull(leafSalt, "leafSalt");
        Objects.requireNonNull(dirs, "dirs");
        Objects.requireNonNull(rootId, "rootId");
        siblings = List.copyOf(siblings);
        if (!dirs.matches("[LR]*") || dirs.length() != siblings.size()) {
            throw new IllegalArgumentException("member dirs is not one L or R per sibling");
        }
    }

    /**
     * Recomputes the leaf from {@code path} and the carried salt, then walks to the root.
     *
     * <p>The salt must be exactly {@link #SALT_BYTES} long. A leaf hashes
     * {@code salt || path} with no separator, so a longer salt could absorb the
     * start of the path and prove a different route string. Siblings must be
     * hash-sized and {@code dirs} only {@code L}/{@code R}. Fails closed: any
     * malformed field returns {@code false}, never throws.
     */
    public boolean verify(String path, byte[] root) {
        byte[] salt;
        try {
            salt = Base64Url.decode(leafSalt);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (salt.length != SALT_BYTES) {
            return false;
        }
        if (!Text.isWellFormed(path)) {
            return false;
        }
        byte[] working = MerkleHash.leaf(salt, path);
        for (int i = 0; i < siblings.size(); i++) {
            byte[] sibling;
            try {
                sibling = Base64Url.decode(siblings.get(i));
            } catch (IllegalArgumentException e) {
                return false;
            }
            if (sibling.length != HASH_BYTES) {
                return false;
            }
            working = dirs.charAt(i) == 'L'
                    ? MerkleHash.node(working, sibling)
                    : MerkleHash.node(sibling, working);
        }
        return Arrays.equals(working, root);
    }

    /** The wire form: the object's JCS text, {@code {dirs, leafSalt, rootId, siblings}}. */
    public String toJson() {
        return JsonWriter.text(tree());
    }

    /** The header form: the base64url of {@link #toJson()}'s bytes. */
    public String encode() {
        return JsonWriter.token(tree());
    }

    JsonValue.Obj tree() {
        Map<String, JsonValue> o = new LinkedHashMap<>();
        o.put("leafSalt", new JsonValue.Str(leafSalt));
        o.put("siblings", new JsonValue.Arr(siblings.stream().map(s -> (JsonValue) new JsonValue.Str(s)).toList()));
        o.put("dirs", new JsonValue.Str(dirs));
        o.put("rootId", new JsonValue.Str(rootId));
        return new JsonValue.Obj(o);
    }

    /**
     * The commitment a stamp's {@code proof} holds to the route proof its signer sends with it (spec wire.md, The
     * proof commitment): {@code ""} for {@code null}, no proof sent, and otherwise the base64url of the SHA-256 of
     * the proof's JCS bytes, the form of a block's commitment. Those bytes are {@link #toJson}'s, the object of the
     * proof's four members that {@link #encode} also sends, so a signer commits to exactly the proof it sends. The
     * one place the commitment is computed: every writer of a stamp and check 8b come here.
     */
    public static String commit(MerkleProof proof) {
        return proof == null ? "" : Base64Url.encode(Crypto.sha256(JsonWriter.wire(proof.tree())));
    }

    /** Reads the header form: a token of the proof's JCS bytes, by {@link #parse}'s checks. */
    public static MerkleProof decode(String header) {
        return fromTree(JsonReader.token(header));
    }

    /**
     * Reads a proof object off the wire from its bytes: step 1 of the proof checks (spec wire.md, Proof object).
     * {@code json} must be the JCS text of an object with exactly the proof's four members, all strings but
     * {@code siblings}, an array of them, and {@code dirs} only {@code L}/{@code R} with one per sibling. Anything
     * else throws {@link IllegalArgumentException}: such a proof is none received. A proof that reads may still
     * prove nothing: the salt's and the siblings' lengths are {@link #verify}'s to check, with the root.
     */
    public static MerkleProof parse(String json) {
        if (json == null) {
            throw new IllegalArgumentException("proof must be an object");
        }
        return fromTree(JsonReader.wireText(json));
    }

    /** The proof's schema, step 1 of wire.md's proof checks, in the order the checks are made. */
    static MerkleProof fromTree(JsonValue value) {
        JsonValue.Obj o = JsonFields.object(value);
        JsonFields.exactly(o, MEMBERS, Set.of());
        List<String> siblings = new ArrayList<>();
        for (JsonValue s : JsonFields.array(o, "siblings")) {
            if (!(s instanceof JsonValue.Str sibling)) {
                throw new IllegalArgumentException("member siblings holds a value that is not a string");
            }
            siblings.add(sibling.value());
        }
        // The constructor holds dirs to one L or R per sibling.
        return new MerkleProof(JsonFields.string(o, "leafSalt"), siblings, JsonFields.string(o, "dirs"),
                JsonFields.string(o, "rootId"));
    }

    /**
     * Step 3 of the proof checks, the one a proof bundle's reader makes beside step 1, since it needs no root: the
     * salt decodes to exactly {@link #SALT_BYTES} and each sibling to exactly one hash.
     *
     * @throws IllegalArgumentException naming the member that does not
     */
    void requireSizes() {
        for (String sibling : siblings) {
            if (decodedLength(sibling) != HASH_BYTES) {
                throw new IllegalArgumentException("member siblings holds a value that is not 32 bytes of base64url");
            }
        }
        if (decodedLength(leafSalt) != SALT_BYTES) {
            throw new IllegalArgumentException("member leafSalt is not 16 bytes of base64url");
        }
    }

    /** The length of what canonical base64url {@code text} decodes to, or -1 when it does not decode. */
    private static int decodedLength(String text) {
        try {
            return Base64Url.decode(text).length;
        } catch (IllegalArgumentException e) {
            return -1;
        }
    }
}
