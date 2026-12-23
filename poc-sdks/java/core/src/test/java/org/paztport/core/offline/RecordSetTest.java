// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.offline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.paztport.core.offline.Handshake.ENTRY;
import static org.paztport.core.offline.Handshake.FAR;
import static org.paztport.core.offline.Handshake.NOW;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.policy.Keyring;
import org.paztport.core.policy.MerkleProof;
import org.paztport.core.stamp.Bindings;
import org.paztport.core.stamp.Chains;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.NonceCache;
import org.paztport.core.verify.PinnedKeyring;
import org.paztport.core.verify.PinnedRoot;
import org.paztport.core.verify.ReasonCode;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.core.verify.Verifier;
import org.paztport.core.verify.VerifyInput;

/**
 * verification.md §Offline verification: a recorded call counts in its session only up to the session's limits, and
 * replay is judged across the whole record set. The names are the TypeScript core's; this SDK has no local steps
 * (the MCP profile), so its record set holds only calls and responses. A recorded response is checked by the live
 * chain verifier at the time recorded, as {@code paztport-http}'s response check runs it.
 */
class RecordSetTest {

    private static final String NONCE_KEY = "rid-1|call-1|req";
    private static final String RESPONSE_KEY = "rid-1|call-1|resp";

    /** A two-stamp call chain in the handshake's session, its last stamp at {@code ts}, signed by its client keys. */
    private static String call(Handshake h, long ts) {
        Stamp origin = Stamp.sign("session", "pi-1", "rid-1", ts - 1, h.sess(), "pi", Bindings.prompt("p"), "", "",
                "", h.session);
        Stamp hop = Stamp.sign("pi", "pi-1", "rid-1", ts, h.sess(), "orders", "call-bind", "",
                MerkleProof.commit(h.clientTree.proofFor("session/pi/orders")), Stamp.prevOf(origin.sig()), h.pi);
        return Chains.toJson(List.of(origin, hop));
    }

    /** The offline check of a call recorded in the handshake's session, with the config the session gives it. */
    private static ReasonCode checkCall(Handshake h, String chain, long ts, Set<String> spent) {
        return OfflineVerifier.verify(
                new OfflineInput(chain, "call-bind", null, h.clientTree.proofFor("session/pi/orders").toJson(),
                        "orders", true, NONCE_KEY, "rid-1", new RecordedTimes(ts, null), "p"),
                h.recorded().callConfig(Set.of("session"), spent, null, null, ExtensionSettings.NONE)).reason();
    }

    // "The call counts in its session only up to the session's limits, judged at the last stamp's ts. A call that
    // otherwise verifies, in a session whose recorded handshake is attested, but whose last stamp's ts is past one
    // of the session's limits, is OUTSIDE_SESSION."
    @Test
    void aCallPastALimitIsOutsideSession() {
        Handshake h = Handshake.with(o -> o.cert = NOW);
        RecordedSession s = h.recorded();
        Map<Long, ReasonCode> want = Map.of(NOW - 1, ReasonCode.OK, NOW, ReasonCode.OK,
                NOW + 1, ReasonCode.OUTSIDE_SESSION);
        want.forEach((ts, code) -> {
            ReasonCode verified = checkCall(h, call(h, ts), ts, new RecordSet().spent());
            assertEquals(ReasonCode.OK, verified);
            assertEquals(code, RecordSet.callInSession(s, verified, ts), "at " + ts);
        });
    }

    // The config a session gives its calls holds the client material as the request signed it. "The client policy
    // key signed their text, so a key there that cannot be used can stand in a signed request: it is kept and
    // verifies nothing, so a stamp under it is BAD_SIGNATURE."
    @Test
    void aRecordedKeyTheVerifierCannotUseIsKeptAndSignsNoCall() {
        // The recorded keyring files pi's own key, the one that signs the call, under a suite this SDK does not
        // implement. So only the suite is at fault: the call signed over the ed25519 line, which a verifier that
        // dropped the key's suite name would accept, and the same call signed over the line naming that suite, which
        // one that tried the bytes as an Ed25519 key would, are each BAD_SIGNATURE.
        Handshake relabelled = Handshake.with(o -> o.piSuite = "mldsa44");
        assertTrue(relabelled.recorded().attested(), "the policy key signed the keyring's text");
        VerifyKey kept = relabelled.recorded().callConfig(Set.of("session"), new HashSet<>(), null, null,
                ExtensionSettings.NONE).keyrings().get(0).keys().keyFor("pi");
        assertEquals("mldsa44" + Handshake.key(relabelled.pi).substring(7), kept.text(), "the key is kept");
        assertFalse(kept.usable());
        assertEquals(ReasonCode.BAD_SIGNATURE,
                checkCall(relabelled, call(relabelled, NOW), NOW, new RecordSet().spent()));
        List<Stamp> signed = Chains.parse(call(relabelled, NOW)).stamps();
        Stamp hop = signed.get(1);
        Stamp overItsOwn = new Stamp(hop.svc(), hop.inst(), hop.rid(), hop.ts(), hop.sess(), hop.rcv(), hop.bind(),
                hop.ext(), hop.proof(), hop.prev(),
                Base64Url.encode(RawEd25519.sign(relabelled.pi, hop.signingBytes("mldsa44"))));
        assertEquals(ReasonCode.BAD_SIGNATURE, checkCall(relabelled,
                Chains.toJson(List.of(signed.get(0), overItsOwn)), NOW, new RecordSet().spent()));
        // ed25519 over bytes that are not a key: kept too, and it signs no call
        Handshake notAKey = Handshake.with(o -> o.piKey = "ed25519.AAAA");
        assertTrue(notAKey.recorded().attested());
        assertEquals(ReasonCode.BAD_SIGNATURE, checkCall(notAKey, call(notAKey, NOW), NOW, new RecordSet().spent()));
        Handshake good = Handshake.attested();
        assertEquals(ReasonCode.OK, checkCall(good, call(good, NOW), NOW, new RecordSet().spent()));
    }

    // "A malformed key is another matter: the request that holds one does not read, so the session it opened is not
    // attested, and a call made in it has no result here, as in any session that is not attested."
    @Test
    void aRecordedRequestHoldingAMalformedKeyDoesNotReadSoItsSessionGivesNoConfig() {
        String bare = Handshake.key(Handshake.attested().pi).substring("ed25519.".length());
        for (String malformed : List.of("not-a-key", bare, "")) {
            Handshake h = Handshake.with(o -> o.piKey = malformed);
            assertFalse(h.recorded().attested(), "the request does not read, though the policy key signed its text");
            assertFalse(h.recorded().attestedAt(NOW));
            assertNull(h.recorded().callConfig(Set.of("session"), new HashSet<>(), null, null,
                    ExtensionSettings.NONE));
        }
    }

    @Test
    void aRecordedRootThatDoesNotDecodeProvesNoRoute() {
        Handshake h = Handshake.with(o -> o.clientRootText = "not base64url!");
        assertTrue(h.recorded().attested(), "the policy key signed the root's text");
        assertEquals(ReasonCode.PATH_NOT_ALLOWED, checkCall(h, call(h, NOW), NOW, new RecordSet().spent()));
    }

    @Test
    void aCallThatFailsKeepsItsOwnResult() {
        RecordedSession s = Handshake.with(o -> o.cert = NOW).recorded();
        assertEquals(ReasonCode.BAD_SIGNATURE, RecordSet.callInSession(s, ReasonCode.BAD_SIGNATURE, NOW + 1));
        assertEquals(ReasonCode.PATH_NOT_ALLOWED, RecordSet.callInSession(s, ReasonCode.PATH_NOT_ALLOWED, NOW + 1));
    }

    @Test
    void aSessionNotAttestedGivesNoResult() {
        Handshake h = Handshake.with(o -> o.status = "unsafe");
        assertNull(RecordSet.callInSession(h.recorded(), ReasonCode.OK, NOW));
    }

    // "The nonce key has not been spent anywhere in the record set (REPLAY)."
    @Test
    void callsShareOneSetOfSpentKeys() {
        Handshake h = Handshake.attested();
        RecordSet records = new RecordSet();
        assertEquals(ReasonCode.OK, checkCall(h, call(h, NOW), NOW, records.spent()));
        assertTrue(records.spent().contains(NONCE_KEY));
        // a copy recorded much later is still a replay: the set never forgets
        assertEquals(ReasonCode.REPLAY, checkCall(h, call(h, FAR), FAR, records.spent()));
    }

    @Test
    void aRepeatedSessionRecordResetsNeitherCache() {
        Handshake h = Handshake.attested();
        RecordSet records = new RecordSet();
        RecordedSession first = h.recorded();
        assertEquals(ReasonCode.OK,
                RecordSet.callInSession(first, checkCall(h, call(h, NOW), NOW, records.spent()), NOW));
        assertEquals(ReasonCode.OK,
                checkResponse(h, first.responseNotAfter().getAsLong(), records.responseNonces(), NOW));
        // the same handshake recorded again
        RecordedSession again = h.recorded();
        assertTrue(again.attested());
        assertEquals(ReasonCode.REPLAY,
                RecordSet.callInSession(again, checkCall(h, call(h, NOW), NOW, records.spent()), NOW));
        assertEquals(ReasonCode.REPLAY,
                checkResponse(h, again.responseNotAfter().getAsLong(), records.responseNonces(), NOW));
    }

    // "A recorded response: … one nonce cache that never forgets across the record set."
    @Test
    void theResponseCacheNeverForgets() {
        Handshake h = Handshake.attested();
        RecordSet records = new RecordSet();
        long limit = h.recorded().responseNotAfter().getAsLong();
        assertEquals(ReasonCode.OK, checkResponse(h, limit, records.responseNonces(), NOW));
        assertEquals(ReasonCode.REPLAY, checkResponse(h, limit, records.responseNonces(), NOW));
        // a live cache forgets a key after its TTL; this one still holds it at the end of time
        assertEquals(Long.MAX_VALUE, records.responseNonces().ttlMs());
        assertTrue(records.responseNonces().seenBefore(RESPONSE_KEY, Long.MAX_VALUE));
    }

    // "Check 0 runs at that time, with the policyNotAfter the client used … So a response recorded after the
    // server's material expired is POLICY_EXPIRED."
    @Test
    void aResponsePastTheServersMaterialIsPolicyExpired() {
        Handshake h = Handshake.with(o -> o.serverRoot = NOW + 10);
        long limit = h.recorded().responseNotAfter().getAsLong();
        assertEquals(ReasonCode.POLICY_EXPIRED, checkResponse(h, limit, new RecordSet().responseNonces(), NOW + 11));
        assertEquals(ReasonCode.OK, checkResponse(h, limit, new RecordSet().responseNonces(), NOW));
    }

    /**
     * The live check of the server's signed response to call-1, stamped at NOW, as recorded at {@code at}: the
     * reply's keyring and the server's root, the session's response limit, and the record set's response cache.
     */
    private static ReasonCode checkResponse(Handshake h, long policyNotAfter, NonceCache nonces, long at) {
        // The entry's stamp hands to the last signer, so it commits to the proof for the server's route.
        Stamp s0 = Stamp.sign(ENTRY, "e-1", "rid-1", NOW, h.sess(), "tools", "b0", "",
                MerkleProof.commit(h.serverTree.proofFor("mcp-entry/tools")), "", h.entry);
        Stamp s1 = Stamp.sign("tools", "t-1", "rid-1", NOW, h.sess(), "pi", "response-bind", "", "",
                Stamp.prevOf(s0.sig()),
                h.entry);
        Keyring keyring = Keyring.of(Map.of(ENTRY, h.entry.verifyKey(), "tools", h.entry.verifyKey()));
        // The session's one keyring and root, each until the session's response limit.
        VerifierConfig cfg = new VerifierConfig(List.of(new PinnedKeyring(keyring, policyNotAfter)),
                List.of(new PinnedRoot(h.serverTree.root(), "s1", policyNotAfter)), policyNotAfter, Set.of(ENTRY),
                h.sess(), nonces, () -> at, VerifierConfig.CALL_MAX_AGE_MS, VerifierConfig.RUN_MAX_AGE_MS,
                ExtensionSettings.NONE);
        return new Verifier(cfg).verify(new VerifyInput(Chains.toJson(List.of(s0, s1)), "response-bind", null,
                h.serverTree.proofFor("mcp-entry/tools").toJson(), "pi", false, RESPONSE_KEY, null)).reason();
    }
}
