// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.encoding.Base64Url;

class MerkleTreeTest {

    private static final int DEPTH = 8;

    private static final List<String> ROUTES = List.of(
            "gateway/orders/payment",
            "gateway/orders",
            "gateway/search");

    private static List<MerkleLeaf> saltedLeaves() {
        List<MerkleLeaf> leaves = new ArrayList<>();
        for (String route : ROUTES) {
            leaves.add(new MerkleLeaf(Crypto.randomBytes(16), route));
        }
        return leaves;
    }

    @Test
    void everyRealLeafHasAProofThatVerifiesToRoot() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        for (String route : ROUTES) {
            MerkleProof proof = tree.proofFor(route);
            assertTrue(proof.verify(route, tree.root()), "proof must verify for " + route);
        }
    }

    @Test
    void aLeafOverALoneSurrogateRefuses() {
        byte[] salt = Crypto.randomBytes(16);
        assertThrows(IllegalArgumentException.class, () -> MerkleHash.leaf(salt, "a/\ud800"));
        assertEquals(32, MerkleHash.leaf(salt, "a/\ud83d\ude00").length);
    }

    @Test
    void aLoneSurrogateRouteDoesNotVerifyAndDoesNotThrow() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        assertFalse(tree.proofFor(ROUTES.get(0)).verify("gateway/\ud800", tree.root()));
    }

    @Test
    void explicitSlotsProveAndPlace() {
        List<MerkleLeaf> leaves = saltedLeaves().subList(0, 2);
        MerkleTree tree = MerkleTree.build(leaves, DEPTH, "v1", new int[] {5, 200});
        for (MerkleLeaf leaf : leaves) {
            assertTrue(tree.proofFor(leaf.path()).verify(leaf.path(), tree.root()));
        }
        // Slot 5 is binary 00000101, least significant bit first.
        assertEquals("RLRLLLLL", tree.proofFor(leaves.get(0).path()).dirs());
    }

    @Test
    void duplicateOrOutOfRangeSlotsRefused() {
        List<MerkleLeaf> two = saltedLeaves().subList(0, 2);
        assertThrows(IllegalArgumentException.class, () -> MerkleTree.build(two, DEPTH, "v1", new int[] {3, 3}));
        List<MerkleLeaf> one = saltedLeaves().subList(0, 1);
        assertThrows(IllegalArgumentException.class, () -> MerkleTree.build(one, DEPTH, "v1", new int[] {256}));
    }

    @Test
    void proofSiblingsAreAlwaysDepthLongRegardlessOfLeafCount() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");
        assertEquals(DEPTH, proof.siblings().size());
        assertEquals(DEPTH, proof.dirs().length());
    }

    @Test
    void wrongSaltDoesNotVerify() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");

        MerkleProof forged = new MerkleProof(
                Base64Url.encode(Crypto.randomBytes(16)), proof.siblings(), proof.dirs(), proof.rootId());
        assertFalse(forged.verify("gateway/orders/payment", tree.root()));
    }

    @Test
    void routeNotInTreeCannotBeProven() {
        // search can reach payment on the network but has no such leaf: with a
        // salted tree it cannot compute a membership proof for this route.
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof stolen = tree.proofFor("gateway/search");

        // Reusing another route's proof for the illicit route fails.
        assertFalse(stolen.verify("gateway/search/payment", tree.root()));
    }

    @Test
    void tamperedSiblingDoesNotVerify() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");

        List<String> siblings = new ArrayList<>(proof.siblings());
        siblings.set(0, Base64Url.encode(Crypto.randomBytes(32)));
        MerkleProof tampered = new MerkleProof(proof.leafSalt(), siblings, proof.dirs(), proof.rootId());

        assertFalse(tampered.verify("gateway/orders/payment", tree.root()));
    }

    @Test
    void saltAbsorbingPartOfThePathDoesNotProveAShorterRoute() {
        // leaf = H(0x00 || salt || path), so salt || "gateway/" with path "orders/payment"
        // hashes the same bytes. A fixed salt length closes the re-split.
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");
        byte[] salt = Base64Url.decode(proof.leafSalt());
        byte[] prefix = "gateway/".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] resalted = new byte[salt.length + prefix.length];
        System.arraycopy(salt, 0, resalted, 0, salt.length);
        System.arraycopy(prefix, 0, resalted, salt.length, prefix.length);
        MerkleProof forged =
                new MerkleProof(Base64Url.encode(resalted), proof.siblings(), proof.dirs(), proof.rootId());

        assertFalse(forged.verify("orders/payment", tree.root()));
    }

    @Test
    void shortSaltDoesNotVerify() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");
        byte[] salt = Base64Url.decode(proof.leafSalt());
        byte[] shorter = java.util.Arrays.copyOf(salt, salt.length - 1);
        MerkleProof forged = new MerkleProof(Base64Url.encode(shorter), proof.siblings(), proof.dirs(), proof.rootId());

        assertFalse(forged.verify("gateway/orders/payment", tree.root()));
    }

    @Test
    void siblingOfWrongLengthDoesNotVerify() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");
        List<String> siblings = new ArrayList<>(proof.siblings());
        siblings.set(0, Base64Url.encode(Crypto.randomBytes(31)));
        MerkleProof bad = new MerkleProof(proof.leafSalt(), siblings, proof.dirs(), proof.rootId());

        assertFalse(bad.verify("gateway/orders/payment", tree.root()));
    }

    @Test
    void dirsOtherThanLAndRDoNotVerify() {
        // X where the proof has R: a verify that read every character other than L as R would accept it.
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/search"); // index 2: dirs start "R"
        String dirs = "X" + proof.dirs().substring(1);

        // Such a proof cannot be built, so none is committed to and sent, and its text does not read.
        assertEquals("member dirs is not one L or R per sibling", assertThrows(IllegalArgumentException.class,
                () -> new MerkleProof(proof.leafSalt(), proof.siblings(), dirs, proof.rootId())).getMessage());
        assertThrows(IllegalArgumentException.class,
                () -> MerkleProof.parse(proof.toJson().replace("\"dirs\":\"" + proof.dirs(), "\"dirs\":\"" + dirs)));
        assertTrue(proof.verify("gateway/search", tree.root()), "the control");
    }

    @Test
    void undecodableSiblingDoesNotVerifyOrThrow() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");
        List<String> siblings = new ArrayList<>(proof.siblings());
        siblings.set(0, "!!not-base64!!");
        MerkleProof bad = new MerkleProof(proof.leafSalt(), siblings, proof.dirs(), proof.rootId());

        assertFalse(bad.verify("gateway/orders/payment", tree.root()));
    }

    @Test
    void proofEncodeDecodeRoundTrips() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");

        MerkleProof decoded = MerkleProof.decode(proof.encode());
        assertEquals(proof, decoded);
        assertTrue(decoded.verify("gateway/orders/payment", tree.root()));
    }

    @Test
    void aProofIsReadOnlyFromItsJcsBytes() {
        MerkleProof proof = MerkleTree.build(saltedLeaves(), DEPTH, "v1").proofFor("gateway/orders/payment");
        String jcs = proof.toJson();
        assertEquals(proof, MerkleProof.parse(jcs));
        String wireOrder = "{\"leafSalt\":\"" + proof.leafSalt() + "\",\"siblings\":[\""
                + String.join("\",\"", proof.siblings()) + "\"],\"dirs\":\"" + proof.dirs() + "\",\"rootId\":\""
                + proof.rootId() + "\"}";
        // in JCS order, so it is refused for the member alone
        String extra = jcs.replace(",\"leafSalt\"", ",\"extra\":1,\"leafSalt\"");
        for (String bad : new String[] {wireOrder, " " + jcs, extra}) {
            assertThrows(IllegalArgumentException.class, () -> MerkleProof.parse(bad), bad);
            assertThrows(IllegalArgumentException.class,
                    () -> MerkleProof.decode(Base64Url.encode(bad.getBytes(StandardCharsets.UTF_8))), bad);
        }
    }

    /**
     * wire.md, Proof object: a proof reads when it passes step 1, which holds {@code dirs} to one L or R per sibling.
     * Step 3, the lengths of the salt and the siblings, decides only whether it proves: such a proof reads, proves
     * nothing, and is refused by a proof bundle's reader, which makes the checks that need no root.
     */
    @Test
    void aProofReadsOnStepOneAndItsLengthsDecideOnlyWhetherItProves() {
        MerkleTree tree = MerkleTree.build(saltedLeaves(), DEPTH, "v1");
        MerkleProof proof = tree.proofFor("gateway/orders/payment");
        List<String> rest = proof.siblings().subList(1, proof.siblings().size());
        assertRefused(proof.leafSalt(), proof.siblings(), proof.dirs().substring(1), proof.rootId());
        assertRefused(proof.leafSalt(), rest, proof.dirs(), proof.rootId());
        assertRefused(proof.leafSalt(), proof.siblings(), "X" + proof.dirs().substring(1), proof.rootId());
        assertReadsAndProvesNothing("member leafSalt is not 16 bytes of base64url", tree, new MerkleProof(
                Base64Url.encode(Crypto.randomBytes(15)), proof.siblings(), proof.dirs(), proof.rootId()));
        assertReadsAndProvesNothing("member leafSalt is not 16 bytes of base64url", tree,
                new MerkleProof(proof.leafSalt() + "A", proof.siblings(), proof.dirs(), proof.rootId()));
        for (int n : new int[] {31, 33}) {
            List<String> siblings = new ArrayList<>(List.of(Base64Url.encode(Crypto.randomBytes(n))));
            siblings.addAll(rest);
            assertReadsAndProvesNothing("member siblings holds a value that is not 32 bytes of base64url", tree,
                    new MerkleProof(proof.leafSalt(), siblings, proof.dirs(), proof.rootId()));
        }
        assertEquals(proof, MerkleProof.decode(proof.encode()));
        assertTrue(proof.verify("gateway/orders/payment", tree.root()));
        assertEquals(proof, ProofBundle.parse(bundleOf(proof)).proofFor("gateway/orders/payment"));
    }

    /** A bundle file holding {@code proof} for one route. */
    private static String bundleOf(MerkleProof proof) {
        return new ProofBundle("orders", proof.rootId(), Map.of("gateway/orders/payment", proof)).toFile();
    }

    /**
     * {@code proof} reads from its JCS text and from its token, as it was written; it proves nothing; and a proof
     * bundle holding it is refused with {@code message}.
     */
    private static void assertReadsAndProvesNothing(String message, MerkleTree tree, MerkleProof proof) {
        assertEquals(proof, MerkleProof.parse(proof.toJson()));
        assertEquals(proof, MerkleProof.decode(proof.encode()));
        assertFalse(proof.verify("gateway/orders/payment", tree.root()));
        assertEquals(message, assertThrows(IllegalArgumentException.class,
                () -> ProofBundle.parse(bundleOf(proof))).getMessage());
    }

    /** wire.md, The proof commitment: the hash of the proof's JCS bytes, the bytes its token carries; none is "". */
    @Test
    void theCommitmentIsTheHashOfTheProofsJcsBytesAndEmptyForNone() {
        MerkleProof proof = MerkleTree.build(saltedLeaves(), DEPTH, "v1").proofFor("gateway/orders/payment");
        assertEquals("", MerkleProof.commit(null));
        String commitment = MerkleProof.commit(proof);
        assertEquals(Base64Url.encode(Crypto.sha256(proof.toJson().getBytes(StandardCharsets.UTF_8))), commitment);
        assertEquals(Base64Url.encode(Crypto.sha256(Base64Url.decode(proof.encode()))), commitment);
        assertEquals(43, commitment.length());
        assertTrue(proof.toJson().startsWith("{\"dirs\":"), "the four members in JCS order");
        // a proof read off the wire commits as the one written did, and any other proof to another text
        assertEquals(commitment, MerkleProof.commit(MerkleProof.decode(proof.encode())));
        assertFalse(commitment.equals(MerkleProof.commit(
                new MerkleProof(proof.leafSalt(), proof.siblings(), proof.dirs(), "v2"))));
    }

    /**
     * A proof of these members fails step 1 for its {@code dirs}: it cannot be built, and its JCS text and its token,
     * written here by hand, are both refused.
     */
    private static void assertRefused(String leafSalt, List<String> siblings, String dirs, String rootId) {
        String message = "member dirs is not one L or R per sibling";
        assertEquals(message, assertThrows(IllegalArgumentException.class,
                () -> new MerkleProof(leafSalt, siblings, dirs, rootId)).getMessage());
        String json = "{\"dirs\":\"" + dirs + "\",\"leafSalt\":\"" + leafSalt + "\",\"rootId\":\"" + rootId
                + "\",\"siblings\":[\"" + String.join("\",\"", siblings) + "\"]}";
        assertEquals(message, assertThrows(IllegalArgumentException.class, () -> MerkleProof.parse(json)).getMessage());
        assertEquals(message, assertThrows(IllegalArgumentException.class,
                () -> MerkleProof.decode(Base64Url.encode(json.getBytes(StandardCharsets.UTF_8)))).getMessage());
    }

    @Test
    void buildRejectsMoreLeavesThanDepthAllows() {
        // depth 1 -> 2 slots; three routes do not fit.
        assertThrows(IllegalArgumentException.class, () -> MerkleTree.build(saltedLeaves(), 1, "v1"));
    }

    @Test
    void leafAndNodeHashingAreDomainSeparated() {
        // A leaf hash and a node hash over the same 64 bytes must differ,
        // because of the 0x00 / 0x01 domain prefixes.
        byte[] left = Crypto.randomBytes(32);
        byte[] right = Crypto.randomBytes(32);
        byte[] asNode = MerkleHash.node(left, right);

        byte[] concat = new byte[64];
        System.arraycopy(left, 0, concat, 0, 32);
        System.arraycopy(right, 0, concat, 32, 32);
        byte[] asLeaf = MerkleHash.leaf(left, new String(right, java.nio.charset.StandardCharsets.ISO_8859_1));

        assertFalse(java.util.Arrays.equals(asNode, asLeaf));
    }
}
