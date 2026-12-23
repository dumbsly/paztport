// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.Vectors;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.internal.ChainChecks;
import org.paztport.core.internal.JsonIntegers;
import org.paztport.core.policy.Keyring;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.MerkleLeaf;
import org.paztport.core.policy.MerkleProof;
import org.paztport.core.policy.MerkleTree;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Chains;
import org.paztport.core.stamp.Stamp;

/**
 * The edges of the live verifier that the shared vectors do not reach: hostile input, a null peer, the pin, the
 * blocks' edges, and the order among checks 1 to 8 and around the peer.
 */
class VerifierTest {

    /** The validity window of the fixture roots and keyrings: 2100-01-01, beyond any clock here. */
    private static final long NOT_AFTER = 4_102_444_800_000L;

    private static JsonNode vectors;
    private static JsonNode peerOk;

    @BeforeAll
    static void load() throws IOException {
        vectors = Vectors.load("v5.json");
        for (JsonNode c : vectors.get("verify")) {
            if (c.get("name").asText().equals("peer ok")) {
                peerOk = c;
            }
        }
    }

    private static Verifier verifier() {
        JsonNode c = peerOk;
        JsonNode policy = vectors.get("policies").get(c.get("policy").asText());
        Map<String, VerifyKey> keys = new LinkedHashMap<>();
        c.get("keyring").properties().forEach(e -> keys.put(e.getKey(),
                VerifyKey.parse(vectors.get("keys").get(e.getValue().asText()).get("pub").asText())));
        long now = c.get("now").asLong();
        return new Verifier(new VerifierConfig(List.of(new PinnedKeyring(Keyring.of(keys), NOT_AFTER)),
                List.of(new PinnedRoot(Base64Url.decode(policy.get("root").asText()), policy.get("rootId").asText(),
                        NOT_AFTER)), NOT_AFTER, Set.of("session"), c.get("sess").asText(),
                new InMemoryNonceCache(c.get("nonceTtlMs").asLong()), () -> now, c.get("callMaxAgeMs").asLong(),
                c.get("runMaxAgeMs").asLong(), ExtensionSettings.of(Set.of("example"), null)));
    }

    private static VerifyInput input(String stamps, String bind, String blocks, String proof, Peer peer) {
        JsonNode policy = vectors.get("policies").get(peerOk.get("policy").asText());
        String good = Vectors.tokenText(policy.get("proofTokens").get(peerOk.get("proofRoute").asText()));
        return new VerifyInput(stamps, bind, blocks, proof == null ? good : proof, peerOk.get("receiver").asText(),
                peerOk.get("receiverInRoute").asBoolean(), peerOk.get("nonceKey").asText(), peer);
    }

    private static String bind() {
        return peerOk.get("expectedBind").asText();
    }

    @Test
    void neverThrows() {
        String chain = Vectors.tokenText(peerOk.get("chainToken"));
        String infl = Vectors.tokenText(peerOk.get("blocksToken"));
        assertEquals(ReasonCode.CHAIN_MISSING,
                verifier().verify(input("\"x\"", bind(), infl, null, null)).reason());
        assertEquals(ReasonCode.CHAIN_MISSING, verifier().verify(input(null, bind(), infl, null, null)).reason());
        assertEquals(ReasonCode.EXTENSION_MISMATCH,
                verifier().verify(input(chain, bind(), "{}", null, null)).reason());
        // A proof that does not read is none received, and the vector's last stamp commits to one (check 8b).
        assertEquals(ReasonCode.PROOF_MISMATCH,
                verifier().verify(input(chain, bind(), infl, "\"x\"", null)).reason());
        // Text that is not JSON at all fails at the check that reads it, as a wrong type does.
        assertEquals(ReasonCode.CHAIN_MISSING, verifier().verify(input(chain + "]", bind(), infl, null, null))
                .reason());
        assertEquals(ReasonCode.EXTENSION_MISMATCH,
                verifier().verify(input(chain, bind(), "[", null, null)).reason());
        assertEquals(ReasonCode.PROOF_MISMATCH,
                verifier().verify(input(chain, bind(), infl, "{", null)).reason());
        assertEquals(ReasonCode.BINDING_MISMATCH, verifier().verify(input(chain, null, infl, null, null)).reason());
    }

    @Test
    void nullPeerIsNoPeer() {
        VerifyResult r = verifier().verify(input(Vectors.tokenText(peerOk.get("chainToken")), bind(),
                Vectors.tokenText(peerOk.get("blocksToken")), null, null));
        assertEquals(ReasonCode.OK, r.reason());
        assertEquals("pi", r.suspectSvc());
        assertEquals("pi-1", r.suspectInst());
    }

    @Test
    void pinnedRefusesUnsignedKeyring() {
        SigningKey policy = SigningKey.generate();
        String pin = policy.verifyKey().text();
        byte[] root = new byte[32];
        SignedRoot signed = SignedRoot.sign(root, "v1", NOT_AFTER, policy);
        KeyringFile unsigned = new KeyringFile(Map.of(), pin, null, NOT_AFTER);
        assertThrows(IllegalArgumentException.class, () -> VerifierConfig.pinned(List.of(unsigned),
                List.of(signed), pin, 0L, Set.of("session"), "s", new InMemoryNonceCache(), () -> 0L, 5000, 5000,
                ExtensionSettings.NONE));
        KeyringFile good = KeyringFile.sign(Map.of(), pin, NOT_AFTER, policy);
        VerifierConfig cfg = VerifierConfig.pinned(List.of(good), List.of(signed), pin, 0L, Set.of("session"), "s",
                new InMemoryNonceCache(), () -> 0L, 5000, 5000, ExtensionSettings.NONE);
        assertEquals("v1", cfg.roots().get(0).rootId());
        SigningKey other = SigningKey.generate();
        SignedRoot forged = SignedRoot.sign(root, "v1", NOT_AFTER, other);
        assertThrows(IllegalArgumentException.class, () -> VerifierConfig.pinned(List.of(good), List.of(forged),
                pin, 0L, Set.of("session"), "s", new InMemoryNonceCache(), () -> 0L, 5000, 5000,
                ExtensionSettings.NONE));
    }

    @Test
    void nullInputsAreRejectionsNotExceptions() {
        String chain = Vectors.tokenText(peerOk.get("chainToken"));
        String infl = Vectors.tokenText(peerOk.get("blocksToken"));
        VerifyInput good = input(chain, bind(), infl, null, null);
        assertEquals(ReasonCode.CHAIN_MISSING, verifier().verify(null).reason());
        assertEquals(ReasonCode.BINDING_MISMATCH, verifier().verify(new VerifyInput(chain, bind(), infl,
                good.proof(), null, true, good.nonceKey(), null)).reason());
        assertEquals(ReasonCode.REPLAY, verifier().verify(new VerifyInput(chain, bind(), infl, good.proof(),
                good.receiver(), true, null, null)).reason());
        assertEquals(ReasonCode.PROOF_MISMATCH, verifier().verify(new VerifyInput(chain, bind(), infl, null,
                good.receiver(), true, good.nonceKey(), null)).reason());
    }

    @Test
    void nullConfigIsRefused() {
        assertThrows(NullPointerException.class, () -> new Verifier(null));
    }

    // Boundary cases, on chains the test signs itself so each reaches exactly the check it targets.

    private static final long NOW = 1_000_000_000L;
    private static final long CALL = 5000;
    private static final long RUN = 60_000;

    private static final SigningKey SESSION = SigningKey.generate();
    private static final SigningKey PI = SigningKey.generate();
    private static final MerkleTree TREE = MerkleTree.build(
            List.of(new MerkleLeaf(new byte[16], "session/pi/target")), 1, "vtest");
    private static final String PROOF = TREE.proofFor("session/pi/target").toJson();

    /**
     * A two-stamp chain, session then pi, its fields and its blocks; {@code ext} null signs the last stamp's
     * commitment to {@code last}, and anything else signs that text as its ext. {@code commit} null signs the last
     * stamp's commitment to the proof the chain is sent with, as a signer does, and anything else signs that text as
     * its proof.
     */
    private record Case(String origin, String rid, String sess, String prev, long originTs, long lastTs, Block first,
            Block last, String ext, String commit) {
        Case() {
            this("session", "r", "s", null, NOW - 100, NOW - 50, Block.EMPTY, Block.EMPTY, null, null);
        }

        Case origin(String o) {
            return new Case(o, rid, sess, prev, originTs, lastTs, first, last, ext, commit);
        }

        Case rid(String r) {
            return new Case(origin, r, sess, prev, originTs, lastTs, first, last, ext, commit);
        }

        Case sess(String s) {
            return new Case(origin, rid, s, prev, originTs, lastTs, first, last, ext, commit);
        }

        Case prev(String p) {
            return new Case(origin, rid, sess, p, originTs, lastTs, first, last, ext, commit);
        }

        Case originTs(long t) {
            return new Case(origin, rid, sess, prev, t, lastTs, first, last, ext, commit);
        }

        Case lastTs(long t) {
            return new Case(origin, rid, sess, prev, originTs, t, first, last, ext, commit);
        }

        Case blocks(Block f, Block l) {
            return new Case(origin, rid, sess, prev, originTs, lastTs, f, l, ext, commit);
        }

        Case ext(String e) {
            return new Case(origin, rid, sess, prev, originTs, lastTs, first, last, e, commit);
        }

        Case commit(String p) {
            return new Case(origin, rid, sess, prev, originTs, lastTs, first, last, ext, p);
        }

        /** The blocks as their sender writes them. */
        String blocksText() {
            return Block.toJson(List.of(first, last));
        }
    }

    /** The commitment to {@code proof}, a proof's JCS text as it is sent, or to none for null. */
    private static String commitTo(String proof) {
        return MerkleProof.commit(proof == null ? null : MerkleProof.parse(proof));
    }

    /** The case's chain as its signer sends it with {@code proof}, null for none: the last stamp commits to it. */
    private static String chain(Case c, String proof) {
        Stamp a = Stamp.sign(c.origin(), "i", "r", c.originTs(), "s", "pi", "b", c.first().commit(), "", "",
                SESSION);
        Stamp b = Stamp.sign("pi", "i", c.rid(), c.lastTs(), c.sess(), "target", "b",
                c.ext() == null ? c.last().commit() : c.ext(), c.commit() == null ? commitTo(proof) : c.commit(),
                c.prev() == null ? Stamp.prevOf(a.sig()) : c.prev(), PI);
        return Chains.toJson(List.of(a, b));
    }

    private static Verifier boundary(NonceCache cache, long callMax, long runMax) {
        return boundary(cache, callMax, runMax, ExtensionSettings.NONE);
    }

    private static Verifier boundary(NonceCache cache, long callMax, long runMax, ExtensionSettings settings) {
        Keyring ring = Keyring.of(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey(),
                "other", SigningKey.generate().verifyKey()));
        return new Verifier(new VerifierConfig(List.of(new PinnedKeyring(ring, NOT_AFTER)),
                List.of(root(TREE, NOT_AFTER)), NOT_AFTER, Set.of("session"), "s", cache, () -> NOW, callMax, runMax,
                settings));
    }

    private static ReasonCode run(Case c) {
        return run(c, new InMemoryNonceCache(RUN + CALL));
    }

    private static ReasonCode run(Case c, NonceCache cache) {
        return boundary(cache, CALL, RUN).verify(new VerifyInput(chain(c, PROOF), "b", null, PROOF, "target", true,
                "r|target|req", null)).reason();
    }

    @Test
    void lastStampAgeBoundary() {
        assertEquals(ReasonCode.OK, run(new Case().lastTs(NOW - CALL)));
        assertEquals(ReasonCode.EXPIRED, run(new Case().lastTs(NOW - CALL - 1)));
        assertEquals(ReasonCode.OK, run(new Case().lastTs(NOW + CALL).originTs(NOW)));
        assertEquals(ReasonCode.EXPIRED, run(new Case().lastTs(NOW + CALL + 1).originTs(NOW)));
    }

    @Test
    void originAgeBoundary() {
        assertEquals(ReasonCode.OK, run(new Case().originTs(NOW - RUN)));
        assertEquals(ReasonCode.EXPIRED, run(new Case().originTs(NOW - RUN - 1)));
        assertEquals(ReasonCode.OK, run(new Case().originTs(NOW + CALL)));
        assertEquals(ReasonCode.EXPIRED, run(new Case().originTs(NOW + CALL + 1)));
    }

    @Test
    void nonceTtlMustCoverTheRunAndCallWindowsAndIsNotSpentOtherwise() {
        assertEquals(ReasonCode.OK, run(new Case(), new InMemoryNonceCache(RUN + CALL)));
        // twice the call window is too short once the run outlives the call
        assertEquals(ReasonCode.REPLAY, run(new Case(), new InMemoryNonceCache(2 * CALL)));
        boolean[] touched = {false};
        NonceCache short1 = new NonceCache() {
            @Override
            public boolean seenBefore(String key, long now) {
                touched[0] = true;
                return false;
            }

            @Override
            public long ttlMs() {
                return RUN + CALL - 1;
            }
        };
        assertEquals(ReasonCode.REPLAY, run(new Case(), short1));
        assertEquals(false, touched[0], "a too-short cache is refused before the nonce is spent");
    }

    @Test
    void earlyChecksEachFailWithTheirOwnCode() {
        assertEquals(ReasonCode.BAD_ORIGIN, run(new Case().origin("other")));
        assertEquals(ReasonCode.BROKEN_LINK, run(new Case().prev("wrong")));
        // The link is the hash of the earlier signature under its prefix: the signature itself, as version 4
        // wrote it, its bare hash and an empty link are each another text.
        String originSig = Chains.parse(chain(new Case(), PROOF)).stamps().get(0).sig();
        assertEquals(ReasonCode.BROKEN_LINK, run(new Case().prev(originSig)));
        assertEquals(ReasonCode.BROKEN_LINK,
                run(new Case().prev(Base64Url.encode(Crypto.sha256(Base64Url.decode(originSig))))));
        assertEquals(ReasonCode.BROKEN_LINK, run(new Case().prev("")));
        assertEquals(ReasonCode.OK, run(new Case().prev(Stamp.prevOf(originSig))));
        assertEquals(ReasonCode.RID_MISMATCH, run(new Case().rid("r2")));
        assertEquals(ReasonCode.SESSION_UNKNOWN, run(new Case().sess("s2")));
    }

    // Checks 9a to 9c, the hand-over, and the order the spec gives, on chains the test signs.

    private static final String ITEM = "{\"note\":\"n1\"}";
    private static final Block NOTED = Block.of(Map.of("example", List.of(ITEM, "7")), List.of());
    private static final Block ALTERED = Block.of(Map.of("example", List.of(ITEM, "8")), List.of());
    private static final Block NOTED_TOO = Block.of(Map.of("example", List.of("\"n2\"")), List.of());
    private static final Block OTHER = Block.of(Map.of("other", List.of("1")), List.of());
    private static final ExtensionSettings EXAMPLE = ExtensionSettings.of(Set.of("example"), null);
    private static final ExtensionSettings LISTED = ExtensionSettings.of(Set.of("example"), Set.of("example"));
    private static final Peer SIGNER = new Peer("pi", "10.0.0.7");
    private static final Peer SOMEONE = new Peer("search", "10.0.0.9");

    private static VerifyInput signed(Case c, String blocks, String proof, String receiver, String bind, Peer peer) {
        return new VerifyInput(chain(c, proof), bind, blocks, proof, receiver, true, "r|target|req", peer);
    }

    private static VerifyInput signed(Case c, String blocks) {
        return signed(c, blocks, PROOF, "target", "b", null);
    }

    private static Verifier with(ExtensionSettings settings) {
        return boundary(new InMemoryNonceCache(RUN + CALL), CALL, RUN, settings);
    }

    private static ReasonCode verify(Case c, String blocks, ExtensionSettings settings) {
        return with(settings).verify(signed(c, blocks)).reason();
    }

    @Test
    void theExtensionsAreTheConfigsOwn() {
        assertSame(LISTED, with(LISTED).extensions());
        assertSame(ExtensionSettings.NONE, with(ExtensionSettings.NONE).extensions());
    }

    /** No blocks received is one empty block per stamp. */
    @Test
    void blocksAbsentAndEveryExtEmptyIsOk() {
        assertEquals(ReasonCode.OK, verify(new Case(), null, EXAMPLE));
        assertEquals(ReasonCode.OK, verify(new Case(), new Case().blocksText(), EXAMPLE));
    }

    /** Text that reads as JSON null is not an array of blocks, unlike no text at all. */
    @Test
    void blocksThatAreJsonNullAreExtensionMismatch() {
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(new Case(), "null", EXAMPLE));
    }

    @Test
    void blocksAbsentWhereAStampCommitsToABlockIsExtensionMismatch() {
        Case c = new Case().blocks(Block.EMPTY, NOTED);
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, null, EXAMPLE));
        assertEquals(ReasonCode.OK, verify(c, c.blocksText(), EXAMPLE));
    }

    /** A missing block is not read as an empty one, even where the stamp without one commits to the empty block. */
    @Test
    void oneBlockTooFewIsExtensionMismatch() {
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(new Case(), Block.toJson(List.of(Block.EMPTY)), EXAMPLE));
        Case c = new Case().blocks(NOTED, Block.EMPTY);
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, Block.toJson(List.of(NOTED)), EXAMPLE));
    }

    @Test
    void oneBlockTooManyIsExtensionMismatch() {
        assertEquals(ReasonCode.EXTENSION_MISMATCH,
                verify(new Case(), Block.toJson(List.of(Block.EMPTY, Block.EMPTY, Block.EMPTY)), EXAMPLE));
        Case c = new Case().blocks(Block.EMPTY, NOTED);
        assertEquals(ReasonCode.EXTENSION_MISMATCH,
                verify(c, Block.toJson(List.of(Block.EMPTY, NOTED, Block.EMPTY)), EXAMPLE));
    }

    @Test
    void twoBlocksSwappedIsExtensionMismatch() {
        Case c = new Case().blocks(NOTED_TOO, NOTED);
        assertEquals(ReasonCode.OK, verify(c, c.blocksText(), EXAMPLE));
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, Block.toJson(List.of(NOTED, NOTED_TOO)), EXAMPLE));
    }

    @Test
    void anItemAlteredIsExtensionMismatch() {
        Case c = new Case().blocks(Block.EMPTY, NOTED);
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, Block.toJson(List.of(Block.EMPTY, ALTERED)), EXAMPLE));
    }

    /**
     * A stamp's ext is compared as text and never decoded, so one whose ext is not base64url reads (check
     * 1) and is refused at check 9a. A reader that decoded ext, as it decodes sig, would give CHAIN_MISSING.
     */
    @Test
    void anExtThatIsNotBase64UrlIsExtensionMismatchNotChainMissing() {
        Case c = new Case().ext("not base64url!");
        assertTrue(Chains.parse(chain(c, PROOF)).ok(), "the chain reads");
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, null, EXAMPLE));
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, c.blocksText(), EXAMPLE));
    }

    /** The empty block's ext is "", not its hash: a stamp committing to the hash does not match the empty block. */
    @Test
    void anExtThatIsTheHashOfTheEmptyBlockIsExtensionMismatch() {
        String hash = Base64Url.encode(Crypto.sha256(Block.EMPTY.toJson().getBytes(StandardCharsets.UTF_8)));
        Case c = new Case().ext(hash);
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, null, EXAMPLE));
        assertEquals(ReasonCode.EXTENSION_MISMATCH, verify(c, c.blocksText(), EXAMPLE));
    }

    @Test
    void aNameOutsideTheAllowedListIsExtensionNotAllowed() {
        Case inItems = new Case().blocks(Block.EMPTY, OTHER);
        assertEquals(ReasonCode.EXTENSION_NOT_ALLOWED, verify(inItems, inItems.blocksText(), LISTED));
        Case inRequires = new Case().blocks(Block.of(Map.of(), List.of("other")), Block.EMPTY);
        assertEquals(ReasonCode.EXTENSION_NOT_ALLOWED, verify(inRequires, inRequires.blocksText(), LISTED));
    }

    @Test
    void theSameNameWithNoListIsOk() {
        Case inItems = new Case().blocks(Block.EMPTY, OTHER);
        assertEquals(ReasonCode.OK, verify(inItems, inItems.blocksText(), EXAMPLE));
        Case inRequires = new Case().blocks(Block.of(Map.of(), List.of("other")), Block.EMPTY);
        assertEquals(ReasonCode.OK, verify(inRequires, inRequires.blocksText(), EXAMPLE));
    }

    @Test
    void theCallersRequiresOfAnExtensionNotActedOnIsExtensionRequired() {
        Case c = new Case().blocks(Block.EMPTY, Block.of(Map.of(), List.of("other")));
        assertEquals(ReasonCode.EXTENSION_REQUIRED, verify(c, c.blocksText(), EXAMPLE));
        assertEquals(ReasonCode.OK, verify(c, c.blocksText(), ExtensionSettings.of(Set.of("other"), null)));
    }

    /** Only the direct caller's requires binds: check 9c reads the last block alone. */
    @Test
    void anEarlierBlocksRequiresBindsNoOne() {
        Case c = new Case().blocks(Block.of(Map.of(), List.of("other")), Block.EMPTY);
        assertEquals(ReasonCode.OK, verify(c, c.blocksText(), EXAMPLE));
    }

    /**
     * Every name the last block requires must be acted on. An implementation that asked whether any
     * required name is acted on would pass this call.
     */
    @Test
    void twoRequiredNamesOneActedOnIsExtensionRequired() {
        Case c = new Case().blocks(Block.EMPTY, Block.of(Map.of(), List.of("example", "other")));
        assertEquals(ReasonCode.EXTENSION_REQUIRED, verify(c, c.blocksText(), EXAMPLE));
        assertEquals(ReasonCode.EXTENSION_REQUIRED, verify(c, c.blocksText(),
                ExtensionSettings.of(Set.of("other"), null)));
        assertEquals(ReasonCode.OK, verify(c, c.blocksText(), ExtensionSettings.of(Set.of("example", "other"), null)));
    }

    @Test
    void verifyRecordedDoesNotRunCheck9c() {
        Case c = new Case().blocks(Block.EMPTY, Block.of(Map.of(), List.of("other")));
        assertEquals(ReasonCode.EXTENSION_REQUIRED, with(EXAMPLE).verify(signed(c, c.blocksText())).reason());
        VerifyResult recorded = with(EXAMPLE).verifyRecorded(signed(c, c.blocksText()));
        assertEquals(ReasonCode.OK, recorded.reason());
        assertTrue(recorded.handOver().verified());
    }

    @Test
    void verifyRecordedStillRunsChecks9aAnd9b() {
        Case noted = new Case().blocks(Block.EMPTY, NOTED);
        assertEquals(ReasonCode.EXTENSION_MISMATCH,
                with(EXAMPLE).verifyRecorded(signed(noted, Block.toJson(List.of(Block.EMPTY, ALTERED)))).reason());
        assertEquals(ReasonCode.EXTENSION_MISMATCH, with(EXAMPLE).verifyRecorded(signed(noted, null)).reason());
        Case other = new Case().blocks(Block.EMPTY, OTHER);
        assertEquals(ReasonCode.EXTENSION_NOT_ALLOWED,
                with(LISTED).verifyRecorded(signed(other, other.blocksText())).reason());
    }

    @Test
    void onOkTheHandOverHoldsOneEntryPerStampForEachNameActedOn() {
        Case c = new Case().blocks(Block.of(Map.of("influence", List.of()), List.of()), NOTED);
        VerifyResult r = with(ExtensionSettings.of(Set.of("example", "influence"), null))
                .verify(signed(c, c.blocksText()));
        assertEquals(ReasonCode.OK, r.reason());
        HandOver h = r.handOver();
        assertTrue(h.verified());
        assertEquals(Set.of("example", "influence"), h.names());
        assertEquals(List.of(new HandOver.StampItems("session", null),
                new HandOver.StampItems("pi", List.of(ITEM, "7"))), h.under("example"));
        assertEquals(List.of(new HandOver.StampItems("session", List.of()), new HandOver.StampItems("pi", null)),
                h.under("influence"));
        assertNull(h.under("other"), "a name the service does not act on is not handed over");
        // With a peer the hand-over is the same, and the result names the peer.
        VerifyResult byPeer = with(ExtensionSettings.of(Set.of("example", "influence"), null))
                .verify(signed(c, c.blocksText(), PROOF, "target", "b", SIGNER));
        assertEquals(new VerifyResult(ReasonCode.OK, "pi", "10.0.0.7", h), byPeer);
    }

    /**
     * Check 10 before check 11: a request from another peer spends no nonce key, so its signer's own sending is
     * still new. Were the nonce spent first, the second sending would be REPLAY.
     */
    @Test
    void aWrongPeerIsFoundBeforeTheNonceIsSpent() {
        Verifier v = with(EXAMPLE);
        assertEquals(ReasonCode.PEER_MISMATCH, v.verify(signed(new Case(), null, PROOF, "target", "b", SOMEONE))
                .reason());
        assertEquals(ReasonCode.OK, v.verify(signed(new Case(), null, PROOF, "target", "b", SIGNER)).reason());
    }

    @Test
    void aWrongPeerIsFoundBeforeAnUnprovenRoute() {
        assertEquals(ReasonCode.PEER_MISMATCH,
                with(EXAMPLE).verify(signed(new Case(), null, null, "target", "b", SOMEONE)).reason());
    }

    /** Check 11 before check 12: an unproven route spends its key, so sending it again is REPLAY. */
    @Test
    void aReplayIsFoundBeforeAnUnprovenRoute() {
        Verifier v = with(EXAMPLE);
        assertEquals(ReasonCode.PATH_NOT_ALLOWED, v.verify(signed(new Case(), null, null, "target", "b", null))
                .reason());
        assertEquals(ReasonCode.REPLAY, v.verify(signed(new Case(), null, null, "target", "b", null)).reason());
    }

    @Test
    void aBadBlockIsFoundBeforeAWrongPeer() {
        Case c = new Case().blocks(Block.EMPTY, NOTED);
        assertEquals(new VerifyResult(ReasonCode.EXTENSION_MISMATCH, "search", "10.0.0.9", null),
                with(EXAMPLE).verify(signed(c, null, PROOF, "target", "b", SOMEONE)));
    }

    // The order among checks 1 to 8, which v5.json does not pin: each input fails both checks, and the earlier
    // check's code is the result; each check alone gives its own code, so the test fails if the two are swapped.

    @Test
    void aDisallowedOriginIsFoundBeforeABadSignature() {
        // "other" has a key, but not SESSION's, which signed its stamp.
        Case c = new Case().origin("other");
        assertEquals(ReasonCode.BAD_ORIGIN, run(c));
        Keyring ring = Keyring.of(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey(),
                "other", SigningKey.generate().verifyKey()));
        Verifier allowingOther = new Verifier(new VerifierConfig(List.of(new PinnedKeyring(ring, NOT_AFTER)),
                List.of(root(TREE, NOT_AFTER)), NOT_AFTER, Set.of("session", "other"), "s",
                new InMemoryNonceCache(RUN + CALL), () -> NOW, CALL, RUN, ExtensionSettings.NONE));
        assertEquals(ReasonCode.BAD_SIGNATURE, allowingOther.verify(signed(c, null)).reason());
    }

    @Test
    void aWrongReceiverIsFoundBeforeAnotherRid() {
        assertEquals(ReasonCode.BINDING_MISMATCH,
                with(EXAMPLE).verify(signed(new Case(), null, PROOF, "elsewhere", "b", null)).reason());
        assertEquals(ReasonCode.RID_MISMATCH, run(new Case().rid("r2")));
        assertEquals(ReasonCode.BINDING_MISMATCH,
                with(EXAMPLE).verify(signed(new Case().rid("r2"), null, PROOF, "elsewhere", "b", null)).reason());
    }

    @Test
    void anotherRidIsFoundBeforeAnotherSession() {
        assertEquals(ReasonCode.SESSION_UNKNOWN, run(new Case().sess("s2")));
        assertEquals(ReasonCode.RID_MISMATCH, run(new Case().rid("r2").sess("s2")));
    }

    @Test
    void anotherSessionIsFoundBeforeAStaleStamp() {
        assertEquals(ReasonCode.EXPIRED, run(new Case().lastTs(NOW - CALL - 1)));
        assertEquals(ReasonCode.SESSION_UNKNOWN, run(new Case().sess("s2").lastTs(NOW - CALL - 1)));
    }

    @Test
    void aStaleStampIsFoundBeforeAWrongBinding() {
        assertEquals(ReasonCode.BINDING_MISMATCH,
                with(EXAMPLE).verify(signed(new Case(), null, PROOF, "target", "other", null)).reason());
        assertEquals(ReasonCode.EXPIRED, with(EXAMPLE)
                .verify(signed(new Case().lastTs(NOW - CALL - 1), null, PROOF, "target", "other", null)).reason());
    }

    @Test
    void cacheThrowingAnyRuntimeExceptionIsUnavailable() {
        IllegalStateException down = new IllegalStateException("cache down");
        NonceCache broken = new NonceCache() {
            @Override
            public boolean seenBefore(String key, long now) {
                throw down;
            }

            @Override
            public long ttlMs() {
                return RUN + CALL;
            }
        };
        NonceCacheUnavailableException thrown = assertThrows(NonceCacheUnavailableException.class,
                () -> run(new Case(), broken));
        assertSame(down, thrown.getCause());
        assertFalse(String.valueOf(thrown.getMessage()).contains("cache down"), "the message is not the cause's");
    }

    @Test
    void cacheThrowingACheckedExceptionIsUnavailable() {
        IOException down = new IOException("store unreachable");
        NonceCache broken = new NonceCache() {
            @Override
            public boolean seenBefore(String key, long now) {
                throw VerifierTest.<RuntimeException>sneaky(down);
            }

            @Override
            public long ttlMs() {
                return RUN + CALL;
            }
        };
        NonceCacheUnavailableException thrown = assertThrows(NonceCacheUnavailableException.class,
                () -> run(new Case(), broken));
        assertSame(down, thrown.getCause());
    }

    /** Throws {@code t}, checked or not, where the compiler cannot see it, as a Kotlin cache can. */
    @SuppressWarnings("unchecked")
    private static <T extends Throwable> T sneaky(Throwable t) throws T {
        throw (T) t;
    }

    @Test
    void clockFaultStillPropagatesUnwrapped() {
        IllegalStateException broken = new IllegalStateException("clock down");
        Keyring ring = Keyring.of(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()));
        Verifier v = new Verifier(new VerifierConfig(List.of(new PinnedKeyring(ring, NOT_AFTER)),
                List.of(root(TREE, NOT_AFTER)), NOT_AFTER, Set.of("session"), "s", new InMemoryNonceCache(RUN + CALL),
                () -> {
                    throw broken;
                }, CALL, RUN, ExtensionSettings.NONE));
        IllegalStateException thrown = assertThrows(IllegalStateException.class,
                () -> v.verify(boundaryInput("k", null)));
        assertSame(broken, thrown);
    }

    // The pinned policy's own window: checked before anything about the request, and blaming no one.

    private static VerifyInput boundaryInput(String nonceKey, Peer peer) {
        return new VerifyInput(chain(new Case(), PROOF), "b", null, PROOF, "target", true, nonceKey, peer);
    }

    /**
     * verification.md, Attribution: a call reaches check 12 only with exactly the proof, or the absence of one, that
     * its last stamp committed to, so without a peer its unproven route names the last signer; with one, the peer.
     */
    @Test
    void aCallsUnprovenRouteNamesItsLastSignerWithoutAPeer() {
        assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "pi", "i", null),
                with(EXAMPLE).verify(signed(new Case(), null, null, "target", "b", null)));
        assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, SIGNER.svc(), SIGNER.inst(), null),
                with(EXAMPLE).verify(signed(new Case(), null, null, "target", "b", SIGNER)));
        // a proof the signer committed to, for a tree no root pins
        assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "pi", "i", null),
                with(EXAMPLE).verify(signed(new Case(), null, proofOf(UNPINNED), "target", "b", null)));
    }

    /**
     * wire.md, Suites: a verifier that finds one key for a service in two keyrings tries it once, comparing the key
     * text, so the same bytes under two suite names are two keys; a key it cannot use is among a service's keys.
     */
    @Test
    void keysAreComparedAsTextWhenTwoKeyringsHoldOne() {
        VerifyKey pi = PI.verifyKey();
        VerifyKey relabelled = VerifyKey.parse("mldsa44" + pi.text().substring(7));
        Keyring one = Keyring.of(Map.of("pi", pi));
        Keyring same = Keyring.of(Map.of("pi", VerifyKey.parse(pi.text())));
        Keyring other = Keyring.of(Map.of("pi", relabelled));
        assertEquals(List.of(pi), ChainChecks.keysFor(List.of(one, same), "pi"));
        assertEquals(List.of(pi, relabelled), ChainChecks.keysFor(List.of(one, other, same), "pi"));
        assertEquals(List.of(), ChainChecks.keysFor(List.of(one), "session"));
        // one unusable and one good key across two keyrings: the stamp verifies under the good one
        assertEquals(OK_PI, keyedBy(ring(Map.of("session", SESSION.verifyKey(), "pi", relabelled)),
                ring(Map.of("pi", pi))));
        // a service whose only key cannot be used is known, and its signature fails
        assertEquals(new VerifyResult(ReasonCode.BAD_SIGNATURE, "", "", null),
                keyedBy(ring(Map.of("session", SESSION.verifyKey(), "pi", relabelled))));
    }

    /**
     * The other half of that last case: pi's stamp signed over the bytes that name the relabelled key's own suite,
     * which a verifier that tried the bytes as an Ed25519 key under that line would accept. It verifies under
     * neither the relabelled key nor pi's own.
     */
    @Test
    void aStampSignedOverAnotherSuitesLineVerifiesUnderNoKey() {
        VerifyKey relabelled = VerifyKey.parse("mldsa44" + PI.verifyKey().text().substring(7));
        List<Stamp> genuine = Chains.parse(chain(new Case(), PROOF)).stamps();
        Stamp b = genuine.get(1);
        Stamp overItsOwn = new Stamp(b.svc(), b.inst(), b.rid(), b.ts(), b.sess(), b.rcv(), b.bind(), b.ext(),
                b.proof(), b.prev(), Base64Url.encode(RawEd25519.sign(PI, b.signingBytes("mldsa44"))));
        String chain = Chains.toJson(List.of(genuine.get(0), overItsOwn));
        for (VerifyKey key : List.of(relabelled, PI.verifyKey())) {
            Verifier v = new Verifier(new VerifierConfig(
                    List.of(ring(Map.of("session", SESSION.verifyKey(), "pi", key))), List.of(root(TREE)), NOT_AFTER,
                    Set.of("session"), "s", new InMemoryNonceCache(RUN + CALL), () -> NOW, CALL, RUN,
                    ExtensionSettings.NONE));
            assertEquals(ReasonCode.BAD_SIGNATURE,
                    v.verify(new VerifyInput(chain, "b", null, PROOF, "target", true, "k", null)).reason());
        }
        // the control: the chain as pi signed it verifies under pi's key
        assertEquals(OK_PI, keyedBy(ring(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()))));
    }

    /**
     * verification.md, HTTP requests and responses: a proof that does not read is no proof received, so beside a
     * last stamp that holds "" check 8b holds and the route is not proven (PATH_NOT_ALLOWED), naming the last signer.
     * Beside a stamp that commits it is PROOF_MISMATCH ({@code carried} above).
     */
    @Test
    void anUnreadableProofBesideAStampThatCommitsToNoneIsPathNotAllowed() {
        MerkleProof p = MerkleProof.parse(PROOF);
        String fifthMember = PROOF.replace("{\"dirs\"", "{\"also\":1,\"dirs\"");
        String dirsShort = PROOF.replace("\"dirs\":\"" + p.dirs(), "\"dirs\":\"" + p.dirs().substring(1));
        for (String unreadable : List.of("{", "\"x\"", " " + PROOF, fifthMember, dirsShort)) {
            assertThrows(IllegalArgumentException.class, () -> MerkleProof.parse(unreadable), unreadable);
            VerifyInput in = new VerifyInput(chain(new Case().commit(""), null), "b", null, unreadable, "target",
                    true, "r|target|req", null);
            assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "pi", "i", null), with(EXAMPLE).verify(in),
                    unreadable);
            assertEquals(MISMATCH, with(EXAMPLE).verify(carried(unreadable, null)), unreadable);
        }
    }

    // Check 8b: the proof received is the one its stamp signed for.

    /** The proof for another route of the same tree shape: valid in itself, and not the one the stamp signed for. */
    private static final String OTHER_PROOF = MerkleTree.build(
            List.of(new MerkleLeaf(new byte[16], "session/pi/elsewhere")), 1, "vtest")
            .proofFor("session/pi/elsewhere").toJson();
    private static final VerifyResult MISMATCH = new VerifyResult(ReasonCode.PROOF_MISMATCH, "", "", null);

    /** A request as its signer sent it with PROOF, received with {@code received} in its place. */
    private static VerifyInput carried(String received, Peer peer) {
        return new VerifyInput(chain(new Case(), PROOF), "b", null, received, "target", true, "r|target|req", peer);
    }

    @Test
    void aProofDroppedSwappedOrAlteredOnTheWayIsProofMismatchAndNamesNoOne() {
        assertEquals(MISMATCH, with(EXAMPLE).verify(carried(null, null)), "dropped");
        assertEquals(MISMATCH, with(EXAMPLE).verify(carried(OTHER_PROOF, null)), "swapped for another route's");
        MerkleProof p = MerkleProof.parse(PROOF);
        List<String> siblings = new ArrayList<>(p.siblings());
        siblings.set(0, Base64Url.encode(new byte[32]));
        assertEquals(MISMATCH, with(EXAMPLE).verify(carried(
                new MerkleProof(p.leafSalt(), siblings, p.dirs(), p.rootId()).toJson(), null)), "one sibling altered");
        assertEquals(MISMATCH, with(EXAMPLE).verify(carried("{", null)), "a proof that does not read is none");
        assertEquals(MISMATCH, with(EXAMPLE).verify(carried(" " + PROOF, null)), "nor do bytes that are not JCS");
        assertEquals(ReasonCode.OK, with(EXAMPLE).verify(carried(PROOF, null)).reason(), "the control");
    }

    @Test
    void aStampThatCommitsToAnotherTextThanTheProofReceivedIsProofMismatch() {
        // no proof sent, though the stamp holds a commitment; a proof sent, though the stamp holds none
        assertEquals(MISMATCH, with(EXAMPLE).verify(signed(new Case().commit(commitTo(PROOF)), null, null, "target",
                "b", null)));
        assertEquals(MISMATCH, with(EXAMPLE).verify(signed(new Case().commit(""), null, PROOF, "target", "b", null)));
        // the proof's own text or token is not its commitment, and the comparison is of text, never decoded
        assertEquals(MISMATCH, with(EXAMPLE).verify(signed(new Case().commit(MerkleProof.parse(PROOF).encode()),
                null, PROOF, "target", "b", null)));
        assertEquals(MISMATCH, with(EXAMPLE).verify(signed(new Case().commit(commitTo(PROOF) + "="), null, PROOF,
                "target", "b", null)));
    }

    /** With a peer the transport says who sent the request as it arrived, proof included: the result names it. */
    @Test
    void aProofMismatchNamesThePeerWhoeverItIs() {
        assertEquals(new VerifyResult(ReasonCode.PROOF_MISMATCH, "pi", "10.0.0.7", null),
                with(EXAMPLE).verify(carried(null, SIGNER)));
        // check 8b before check 10: another peer's sending is a mismatch too, not PEER_MISMATCH
        assertEquals(new VerifyResult(ReasonCode.PROOF_MISMATCH, "search", "10.0.0.9", null),
                with(EXAMPLE).verify(carried(null, SOMEONE)));
        assertEquals(ReasonCode.PEER_MISMATCH, with(EXAMPLE).verify(carried(PROOF, SOMEONE)).reason(),
                "the control: with its proof, the wrong peer alone is found");
    }

    /**
     * Check 8b before check 11: a request whose proof was dropped or swapped on the way spends no nonce key, so the
     * genuine request arriving after it is not REPLAY. Under version 4 the first spent the key at check 11 and was
     * refused at check 12.
     */
    @Test
    void aRequestWithADroppedProofSpendsNoKeySoTheGenuineOneAfterItIsServed() {
        for (String carried : Arrays.asList(null, OTHER_PROOF)) {
            int[] asked = {0};
            NonceCache counting = new NonceCache() {
                private final InMemoryNonceCache inner = new InMemoryNonceCache(RUN + CALL);

                @Override
                public boolean seenBefore(String key, long now) {
                    asked[0]++;
                    return inner.seenBefore(key, now);
                }

                @Override
                public long ttlMs() {
                    return inner.ttlMs();
                }
            };
            Verifier v = boundary(counting, CALL, RUN, EXAMPLE);
            assertEquals(ReasonCode.PROOF_MISMATCH, v.verify(carried(carried, null)).reason());
            assertEquals(0, asked[0], "the cache was not asked");
            assertEquals(ReasonCode.OK, v.verify(carried(PROOF, null)).reason());
            assertEquals(ReasonCode.REPLAY, v.verify(carried(PROOF, null)).reason());
        }
    }

    /** Check 8 before 8b, and 8b before 9a: each input fails both, and the earlier check's code is the result. */
    @Test
    void theProofCommitmentIsCheckedAfterTheBindingAndBeforeTheBlocks() {
        VerifyInput bindingToo = new VerifyInput(chain(new Case(), PROOF), "other", null, null, "target", true,
                "r|target|req", null);
        assertEquals(ReasonCode.BINDING_MISMATCH, with(EXAMPLE).verify(bindingToo).reason());
        Case blocked = new Case().blocks(Block.EMPTY, NOTED);
        VerifyInput blocksToo = new VerifyInput(chain(blocked, PROOF), "b", null, null, "target", true,
                "r|target|req", null);
        assertEquals(ReasonCode.PROOF_MISMATCH, with(EXAMPLE).verify(blocksToo).reason());
        // each alone gives its own code
        assertEquals(ReasonCode.EXTENSION_MISMATCH, with(EXAMPLE).verify(signed(blocked, null)).reason());
    }

    /** A proof reads on step 1 alone: wrong lengths read, are committed to, and prove nothing. */
    @Test
    void aProofThatReadsAndProvesNothingIsPathNotAllowedNotProofMismatch() {
        MerkleProof p = MerkleProof.parse(PROOF);
        String shortSalt = new MerkleProof(Base64Url.encode(new byte[15]), p.siblings(), p.dirs(), p.rootId())
                .toJson();
        String shortSibling = new MerkleProof(p.leafSalt(), List.of(Base64Url.encode(new byte[31])), p.dirs(),
                p.rootId()).toJson();
        String notBase64 = new MerkleProof("not base64url!", p.siblings(), p.dirs(), p.rootId()).toJson();
        for (String proof : List.of(shortSalt, shortSibling, notBase64)) {
            assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "pi", "i", null),
                    with(EXAMPLE).verify(signed(new Case(), null, proof, "target", "b", null)));
        }
    }

    /** Only the stamp whose rcv ends the route is compared: an earlier stamp committed to a shorter route's proof. */
    @Test
    void anEarlierStampsProofIsNotCompared() {
        Stamp a = Stamp.sign("session", "i", "r", NOW - 100, "s", "pi", "b", "", "anything at all", "", SESSION);
        Stamp b = Stamp.sign("pi", "i", "r", NOW - 50, "s", "target", "b", "", commitTo(PROOF),
                Stamp.prevOf(a.sig()), PI);
        assertEquals(ReasonCode.OK, with(EXAMPLE).verify(new VerifyInput(Chains.toJson(List.of(a, b)), "b", null,
                PROOF, "target", true, "k", null)).reason());
    }

    // Check 8b on a response: the route leaves the receiver off, so the stamp before the last commits.

    /**
     * A response chain over session/pi/target: session, pi, then target's answer to pi, each stamp's proof as given.
     */
    private static VerifyResult response(String originProof, String callerProof, String responseProof,
            String received, Peer peer) {
        SigningKey target = SigningKey.generate();
        Stamp a = Stamp.sign("session", "i", "r", NOW - 100, "s", "pi", "b", "", originProof, "", SESSION);
        Stamp b = Stamp.sign("pi", "i", "r", NOW - 50, "s", "target", "b", "", callerProof, Stamp.prevOf(a.sig()), PI);
        Stamp c = Stamp.sign("target", "i", "r", NOW - 10, "s", "pi", "resp", "", responseProof,
                Stamp.prevOf(b.sig()), target);
        Keyring ring = Keyring.of(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey(), "target",
                target.verifyKey()));
        Verifier v = new Verifier(new VerifierConfig(List.of(new PinnedKeyring(ring, NOT_AFTER)),
                List.of(root(TREE, NOT_AFTER)), NOT_AFTER, Set.of("session"), "s", new InMemoryNonceCache(RUN + CALL),
                () -> NOW, CALL, RUN, ExtensionSettings.NONE));
        return v.verify(new VerifyInput(Chains.toJson(List.of(a, b, c)), "resp", null, received, "pi", false, "k",
                peer));
    }

    @Test
    void onAResponseTheStampBeforeTheLastCommitsAndTheResponseStampsProofIsNotCompared() {
        String commit = commitTo(PROOF);
        assertEquals(ReasonCode.OK, response("", commit, "", PROOF, null).reason());
        assertEquals(ReasonCode.OK, response("", commit, commit, PROOF, null).reason(),
                "the response stamp's own proof is not compared");
        assertEquals(ReasonCode.OK, response("x", commit, "y", PROOF, null).reason());
        // only the first committing, or only the last, is no commitment by the stamp that hands to the last signer
        assertEquals(MISMATCH, response(commit, "", "", PROOF, null));
        assertEquals(MISMATCH, response("", "", commit, PROOF, null));
        assertEquals(MISMATCH, response("", commit, "", null, null), "the proof dropped");
        assertEquals(MISMATCH, response("", commit, "", OTHER_PROOF, null), "the proof swapped");
    }

    /** A response's last signer signed for no proof, so its unproven route names no one without a peer. */
    @Test
    void aResponsesUnprovenRouteNamesNoOneWithoutAPeer() {
        assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "", "", null),
                response("", commitTo(OTHER_PROOF), "", OTHER_PROOF, null));
        assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "", "", null), response("", "", "", null, null));
        Peer answering = new Peer("target", "10.0.0.8");
        assertEquals(new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "target", "10.0.0.8", null),
                response("", "", "", null, answering));
        assertEquals(new VerifyResult(ReasonCode.PROOF_MISMATCH, "target", "10.0.0.8", null),
                response("", "", "", PROOF, answering));
    }

    /** A response chain of one stamp has no stamp whose rcv ends the route, so none signed for the proof. */
    @Test
    void aResponseChainOfOneStampFailsTheProofCheck() {
        Stamp only = Stamp.sign("session", "i", "r", NOW - 50, "s", "pi", "resp", "", "", "", SESSION);
        Verifier v = with(EXAMPLE);
        for (String received : Arrays.asList(null, PROOF)) {
            assertEquals(MISMATCH, v.verify(new VerifyInput(Chains.toJson(List.of(only)), "resp", null, received, "pi",
                    false, "k", null)));
        }
        Stamp committing = Stamp.sign("session", "i", "r", NOW - 50, "s", "pi", "resp", "", commitTo(PROOF), "",
                SESSION);
        assertEquals(MISMATCH, v.verify(new VerifyInput(Chains.toJson(List.of(committing)), "resp", null, PROOF, "pi",
                false, "k", null)));
    }

    /**
     * The last signer stamps again each second under one origin, for the run window and past it: one call passes,
     * since a cache sized by {@link VerifierConfig#nonceTtlFor} remembers the key while the origin is accepted.
     */
    @Test
    void aKeyStaysSpentForTheOriginsLife() {
        long[] clock = {NOW};
        Keyring ring = Keyring.of(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()));
        Verifier v = new Verifier(new VerifierConfig(List.of(new PinnedKeyring(ring, NOT_AFTER)),
                List.of(root(TREE, NOT_AFTER)), NOT_AFTER, Set.of("session"), "s",
                new InMemoryNonceCache(VerifierConfig.nonceTtlFor(CALL, RUN)), () -> clock[0], CALL, RUN,
                ExtensionSettings.NONE));
        int accepted = 0;
        for (clock[0] = NOW - CALL; clock[0] <= NOW + RUN + CALL; clock[0] += 1000) {
            if (v.verify(signed(new Case().originTs(NOW).lastTs(clock[0]), null)).reason() == ReasonCode.OK) {
                accepted++;
            }
        }
        assertEquals(1, accepted);
    }

    /** A verifier pinned to a keyring valid until {@code ringNotAfter} and a root until {@code rootNotAfter}. */
    private static Verifier pinnedAt(long[] clock, long ringNotAfter, long rootNotAfter) {
        SigningKey policy = SigningKey.generate();
        String pin = policy.verifyKey().text();
        Map<String, String> services = Map.of(
                "session", SESSION.verifyKey().text(),
                "pi", PI.verifyKey().text());
        KeyringFile ring = KeyringFile.sign(services, pin, ringNotAfter, policy);
        SignedRoot root = SignedRoot.sign(TREE.root(), "vtest", rootNotAfter, policy);
        return new Verifier(VerifierConfig.pinned(List.of(ring), List.of(root), pin, clock[0], Set.of("session"), "s",
                new InMemoryNonceCache(RUN + CALL), () -> clock[0], CALL, RUN, ExtensionSettings.NONE));
    }

    @Test
    void expiresWhileRunning() {
        long[] clock = {NOW};
        Verifier v = pinnedAt(clock, NOW + 1000, NOW + 2000);
        assertEquals(ReasonCode.OK, v.verify(boundaryInput("k1", null)).reason());
        clock[0] = NOW + 1001;
        // The stamps are still fresh (within the call window), so only the keyring's window can refuse.
        assertEquals(new VerifyResult(ReasonCode.POLICY_EXPIRED, "", "", null), v.verify(boundaryInput("k2", null)));
    }

    @Test
    void theEarlierWindowGoverns() {
        long[] clock = {NOW};
        Verifier v = pinnedAt(clock, NOW + 2000, NOW + 1000);
        assertEquals(ReasonCode.OK, v.verify(boundaryInput("k1", null)).reason());
        clock[0] = NOW + 1001;
        assertEquals(ReasonCode.POLICY_EXPIRED, v.verify(boundaryInput("k2", null)).reason());
    }

    @Test
    void atNotAfterStillVerifies() {
        long[] clock = {NOW};
        Verifier v = pinnedAt(clock, NOW, NOW);
        assertEquals(OK_PI, v.verify(boundaryInput("k1", null)));
        clock[0] = NOW + 1;
        assertEquals(ReasonCode.POLICY_EXPIRED, v.verify(boundaryInput("k2", null)).reason());
    }

    @Test
    void policyExpiredNamesNoPeerAndPrecedesEveryStampCheck() {
        long[] clock = {NOW};
        Verifier v = pinnedAt(clock, NOW, NOW);
        clock[0] = NOW + 1;
        VerifyResult none = new VerifyResult(ReasonCode.POLICY_EXPIRED, "", "", null);
        // Expiry is not the sender's fault, so even an authenticated peer is not named.
        assertEquals(none, v.verify(boundaryInput("k1", new Peer("pi", "10.0.0.7"))));
        assertEquals(none, v.verify(null));
        assertEquals(none, v.verify(new VerifyInput("\"x\"", "b", null, PROOF, "target", true, "k2",
                new Peer("search", "10.0.0.9"))));
    }

    @Test
    void anExpiredPolicySpendsNoNonce() {
        long[] clock = {NOW};
        Verifier v = pinnedAt(clock, NOW, NOW + 2000);
        clock[0] = NOW + 1;
        assertEquals(ReasonCode.POLICY_EXPIRED, v.verify(boundaryInput("k1", null)).reason());
        clock[0] = NOW;
        assertEquals(ReasonCode.OK, v.verify(boundaryInput("k1", null)).reason(), "the refused call's key is unspent");
    }

    /**
     * A config built directly, as tests and vectors do, with a window outside [0, 2^53 &minus; 1]: no signed object
     * carries one, so check 0 refuses every request rather than reading 2^53 as a window that never closes.
     */
    @Test
    void aWindowOutOfRangeIsPolicyExpired() {
        for (long window : new long[] {JsonIntegers.MAX_SAFE + 1, Long.MAX_VALUE, -1, Long.MIN_VALUE}) {
            Keyring ring = Keyring.of(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()));
            Verifier v = new Verifier(new VerifierConfig(List.of(new PinnedKeyring(ring, NOT_AFTER)),
                    List.of(root(TREE, NOT_AFTER)), window, Set.of("session"), "s", new InMemoryNonceCache(RUN + CALL),
                    () -> NOW, CALL, RUN, ExtensionSettings.NONE));
            assertEquals(new VerifyResult(ReasonCode.POLICY_EXPIRED, "", "", null), v.verify(boundaryInput("k1", null)),
                    String.valueOf(window));
        }
        Keyring ring = Keyring.of(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()));
        Verifier largest = new Verifier(new VerifierConfig(List.of(new PinnedKeyring(ring, NOT_AFTER)),
                List.of(root(TREE, NOT_AFTER)), JsonIntegers.MAX_SAFE, Set.of("session"), "s",
                new InMemoryNonceCache(RUN + CALL), () -> NOW, CALL, RUN, ExtensionSettings.NONE));
        assertEquals(ReasonCode.OK, largest.verify(boundaryInput("k1", null)).reason());
    }

    // Several pinned keyrings and roots, as while a rollover is under way: only those current at now are used.

    private static final SigningKey OLD_PI = SigningKey.generate();
    /** The same route under a second policy, the first tree renewed under its rootId, and a tree pinned nowhere. */
    private static final MerkleTree SECOND = tree("v2", 1);
    private static final MerkleTree RENEWED = tree("vtest", 2);
    private static final MerkleTree UNPINNED = tree("v3", 3);
    /** What a service that acts on no extension is handed: nothing under any name, verified. */
    private static final HandOver NOTHING = new HandOver(true, List.of(), List.of(), ExtensionSettings.NONE);
    private static final VerifyResult OK_PI = new VerifyResult(ReasonCode.OK, "pi", "i", NOTHING);
    /** With no peer an unproven route names no one: no stamp covers the proof. */
    /** A call's unproven route, with no peer: it names the last signer, whose stamp committed to the proof. */
    private static final VerifyResult DENIED = new VerifyResult(ReasonCode.PATH_NOT_ALLOWED, "pi", "i", null);
    private static final VerifyResult UNSIGNED = new VerifyResult(ReasonCode.BAD_SIGNATURE, "", "", null);

    /** A one-leaf tree for the boundary route, its salt filled with {@code salt} so each tree has its own root. */
    private static MerkleTree tree(String rootId, int salt) {
        byte[] bytes = new byte[16];
        Arrays.fill(bytes, (byte) salt);
        return MerkleTree.build(List.of(new MerkleLeaf(bytes, "session/pi/target")), 1, rootId);
    }

    private static PinnedKeyring ring(Map<String, VerifyKey> keys, long notAfter) {
        return new PinnedKeyring(Keyring.of(keys), notAfter);
    }

    private static PinnedKeyring ring(Map<String, VerifyKey> keys) {
        return ring(keys, NOT_AFTER);
    }

    private static PinnedRoot root(MerkleTree tree, long notAfter) {
        return new PinnedRoot(tree.root(), tree.rootId(), notAfter);
    }

    private static PinnedRoot root(MerkleTree tree) {
        return root(tree, NOT_AFTER);
    }

    private static String proofOf(MerkleTree tree) {
        return tree.proofFor("session/pi/target").toJson();
    }

    /** {@code tree}'s proof, its {@code rootId} relabelled as {@code rootId}. */
    private static String relabelled(MerkleTree tree, String rootId) {
        MerkleProof p = tree.proofFor("session/pi/target");
        return new MerkleProof(p.leafSalt(), p.siblings(), p.dirs(), rootId).toJson();
    }

    /** The boundary chain at {@code NOW}, checked against these keyrings and roots with {@code proof}. */
    private static VerifyResult under(List<PinnedKeyring> keyrings, List<PinnedRoot> roots, String proof) {
        Verifier v = new Verifier(new VerifierConfig(keyrings, roots, NOT_AFTER, Set.of("session"), "s",
                new InMemoryNonceCache(RUN + CALL), () -> NOW, CALL, RUN, ExtensionSettings.NONE));
        return v.verify(new VerifyInput(chain(new Case(), proof), "b", null, proof, "target", true, "k", null));
    }

    private static VerifyResult keyedBy(PinnedKeyring... keyrings) {
        return under(List.of(keyrings), List.of(root(TREE)), PROOF);
    }

    private static VerifyResult provenBy(String proof, PinnedRoot... roots) {
        return under(List.of(ring(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()))), List.of(roots),
                proof);
    }

    @Test
    void aStampVerifiesUnderAKeyOnlyInTheSecondKeyring() {
        // The first keyring has pi's old key, or none: each key the current keyrings give pi is tried.
        assertEquals(OK_PI, keyedBy(ring(Map.of("session", SESSION.verifyKey(), "pi", OLD_PI.verifyKey())),
                ring(Map.of("pi", PI.verifyKey()))));
        assertEquals(OK_PI, keyedBy(ring(Map.of("session", SESSION.verifyKey())),
                ring(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()))));
    }

    @Test
    void aChainMayTakeItsKeysFromTwoKeyrings() {
        assertEquals(OK_PI, keyedBy(ring(Map.of("session", SESSION.verifyKey())), ring(Map.of("pi", PI.verifyKey()))));
        assertEquals(OK_PI, keyedBy(ring(Map.of("pi", PI.verifyKey())), ring(Map.of("session", SESSION.verifyKey()))));
    }

    @Test
    void aKeyOnlyInAnExpiredKeyringIsBadSignature() {
        assertEquals(UNSIGNED, keyedBy(ring(Map.of("session", SESSION.verifyKey(), "pi", OLD_PI.verifyKey())),
                ring(Map.of("pi", PI.verifyKey()), NOW - 1)));
        assertEquals(UNSIGNED, keyedBy(ring(Map.of("session", SESSION.verifyKey())),
                ring(Map.of("pi", PI.verifyKey()), NOW - 1)));
    }

    /** A key is looked up by the stamp's own service name: pi's key filed under another name signs nothing. */
    @Test
    void aKeyUnderAnotherNameIsBadSignature() {
        assertEquals(OK_PI, keyedBy(ring(Map.of("session", SESSION.verifyKey(), "pi", PI.verifyKey()))));
        assertEquals(UNSIGNED, keyedBy(ring(Map.of("session", SESSION.verifyKey(), "other", PI.verifyKey()))));
        assertEquals(UNSIGNED, keyedBy(ring(Map.of("session", SESSION.verifyKey(), "pi", OLD_PI.verifyKey())),
                ring(Map.of("Pi", PI.verifyKey(), "pi-1", PI.verifyKey(), "session", PI.verifyKey()))));
    }

    @Test
    void aProofUnderTheSecondRootProves() {
        assertEquals(OK_PI, provenBy(proofOf(SECOND), root(TREE), root(SECOND)));
        assertEquals(OK_PI, provenBy(proofOf(TREE), root(TREE), root(SECOND)));
    }

    @Test
    void aProofWhoseRootIdIsPinnedNowhereIsPathNotAllowed() {
        assertEquals(DENIED, provenBy(proofOf(UNPINNED), root(TREE), root(SECOND)));
    }

    /**
     * The proof's rootId selects the root it is checked against: one tree's proof relabelled with the other current
     * root's rootId is checked against that root, and proves nothing, though it would prove against its own.
     */
    @Test
    void aProofRelabelledWithTheOtherCurrentRootsIdIsPathNotAllowed() {
        assertEquals(DENIED, provenBy(relabelled(SECOND, "vtest"), root(TREE), root(SECOND)));
        assertEquals(DENIED, provenBy(relabelled(TREE, "v2"), root(TREE), root(SECOND)));
        assertEquals(DENIED, provenBy(relabelled(TREE, "v2"), root(SECOND), root(TREE)));
    }

    @Test
    void aProofUnderAnExpiredRootIsPathNotAllowedWhileAnotherIsCurrent() {
        assertEquals(DENIED, provenBy(proofOf(TREE), root(TREE, NOW - 1), root(SECOND)));
        assertEquals(OK_PI, provenBy(proofOf(SECOND), root(TREE, NOW - 1), root(SECOND)));
    }

    @Test
    void twoRootsSharingARootIdBothServe() {
        assertEquals(OK_PI, provenBy(proofOf(TREE), root(TREE), root(RENEWED)));
        assertEquals(OK_PI, provenBy(proofOf(RENEWED), root(TREE), root(RENEWED)));
        // The renewal's tree is not the old one's: each proof proves against its own root only.
        assertEquals(DENIED, provenBy(proofOf(RENEWED), root(TREE)));
    }

    @Test
    void aMemberAtNowIsCurrentAndOneMsPastIsNot() {
        PinnedKeyring session = ring(Map.of("session", SESSION.verifyKey()));
        assertEquals(OK_PI, keyedBy(session, ring(Map.of("pi", PI.verifyKey()), NOW)));
        assertEquals(UNSIGNED, keyedBy(session, ring(Map.of("pi", PI.verifyKey()), NOW - 1)));
        assertEquals(OK_PI, provenBy(PROOF, root(TREE, NOW)));
        assertEquals(DENIED, provenBy(PROOF, root(TREE, NOW - 1)));
    }

    /**
     * A member's window is a protocol integer, or {@link Long#MAX_VALUE} for none; any other is current at no time,
     * as no signed object carries one.
     */
    @Test
    void aMemberWindowOutOfRangeIsNeverCurrent() {
        PinnedKeyring session = ring(Map.of("session", SESSION.verifyKey()));
        assertEquals(OK_PI, keyedBy(session, ring(Map.of("pi", PI.verifyKey()), JsonIntegers.MAX_SAFE)));
        assertEquals(OK_PI, keyedBy(session, ring(Map.of("pi", PI.verifyKey()), Long.MAX_VALUE)));
        assertEquals(OK_PI, provenBy(PROOF, root(TREE, Long.MAX_VALUE)));
        for (long window : new long[] {JsonIntegers.MAX_SAFE + 1, Long.MAX_VALUE - 1, -1, Long.MIN_VALUE}) {
            String at = String.valueOf(window);
            assertEquals(UNSIGNED, keyedBy(session, ring(Map.of("pi", PI.verifyKey()), window)), at);
            assertEquals(DENIED, provenBy(PROOF, root(TREE, window)), at);
        }
    }

    private static final SigningKey GW = SigningKey.generate();
    private static final SigningKey ORD = SigningKey.generate();
    private static final SigningKey POL = SigningKey.generate();
    private static final long OP_NOW = 1_000_000L;
    private static final String OP_ROUTE = "gateway/orders#createOrder/payment#charge";

    private static final PolicyBuilder.Result OP_POLICY =
            PolicyBuilder.build(
                    List.of(List.of("gateway", "orders#createOrder", "payment#charge"),
                            List.of("gateway", "orders#getOrder", "payment#charge")),
                    4, NOT_AFTER, POL);

    private static Verifier opVerifier() {
        return new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", GW.verifyKey(), "orders", ORD.verifyKey())),
                        NOT_AFTER)),
                List.of(new PinnedRoot(OP_POLICY.signedRoot().rootBytes(), OP_POLICY.signedRoot().rootId(),
                        NOT_AFTER)),
                NOT_AFTER, Set.of("gateway"), "", new InMemoryNonceCache(330_000), () -> OP_NOW, 30_000, 300_000,
                ExtensionSettings.NONE));
    }

    /** The proof of {@code route}, from whichever bundle of the policy holds it. */
    private static String opProof(String route) {
        return OP_POLICY.bundles().values().stream().map(b -> b.proofFor(route)).filter(p -> p != null)
                .findFirst().orElseThrow().toJson();
    }

    /** A gateway to orders chain: the gateway's rcv is {@code gatewayRcv}, orders' is {@code payment#charge}. */
    private static String opChain(String gatewayRcv) {
        Stamp g = Stamp.sign("gateway", "g-1", "rid-1", OP_NOW, "", gatewayRcv, "b", "", "", "", GW);
        Stamp o = Stamp.sign("orders", "o-1", "rid-1", OP_NOW, "", "payment#charge", "b2", "",
                commitTo(opProof(OP_ROUTE)), Stamp.prevOf(g.sig()), ORD);
        return Chains.toJson(List.of(g, o));
    }

    private static VerifyInput opInput(String chain, String proof, String receiver) {
        return new VerifyInput(chain, "b2", null, proof, receiver, true, "rid-1|payment|req", null);
    }

    @Test
    void operationNamedInRcvVerifies() {
        assertEquals(ReasonCode.OK, opVerifier()
                .verify(opInput(opChain("orders#createOrder"), opProof(OP_ROUTE), "payment#charge")).reason());
    }

    @Test
    void anotherOperationIsBindingMismatch() {
        Verifier v = opVerifier();
        String chain = opChain("orders#createOrder");
        assertEquals(ReasonCode.BINDING_MISMATCH,
                v.verify(opInput(chain, opProof(OP_ROUTE), "payment#refund")).reason());
        assertEquals(ReasonCode.OK, v.verify(opInput(chain, opProof(OP_ROUTE), "payment#charge")).reason());
    }

    @Test
    void innerRcvNamingAnotherServiceFails() {
        assertEquals(ReasonCode.BINDING_MISMATCH, opVerifier()
                .verify(opInput(opChain("search#find"), opProof(OP_ROUTE), "payment#charge")).reason());
    }

    @Test
    void emptyOperationFails() {
        assertEquals(ReasonCode.BINDING_MISMATCH, opVerifier()
                .verify(opInput(opChain("orders#"), opProof(OP_ROUTE), "payment#charge")).reason());
    }

    @Test
    void proofForAnotherOperationsRouteFails() {
        assertEquals(ReasonCode.PATH_NOT_ALLOWED, opVerifier()
                .verify(opInput(opChain("orders#getOrder"), opProof(OP_ROUTE), "payment#charge")).reason());
    }
}
