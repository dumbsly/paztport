// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;
import org.paztport.core.session.SessionRequest;
import org.paztport.core.session.Sessions;
import org.slf4j.LoggerFactory;

/**
 * The partner's startup checks on its own material, as the builder makes them for any framework: each fault it
 * refuses, in its order, and what it defaults. The starter's words for each are tested with its configuration.
 */
class PartnerSessionsBuilderTest {

    /** The validity window of the fixture roots and keyrings: 2100-01-01, beyond any clock here. */
    private static final long NOT_AFTER = 4_102_444_800_000L;
    private static final long WEEK = 7 * 86_400_000L;

    private final SigningKey policy = SigningKey.generate();
    private final SigningKey key = SigningKey.generate();
    private final KeyringFile keyring = KeyringFile.sign(Map.of("psp", pub(key)), pub(policy), NOT_AFTER,
            policy);
    private final SignedRoot root = PolicyBuilder.build(List.of(List.of("psp", "x")), 4, NOT_AFTER,
            policy).signedRoot();
    private final long now = System.currentTimeMillis();

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    private ReplyCert cert(String service, SigningKey certified, long notAfter, SigningKey signer) {
        return RawEd25519.cert(pub(policy), service, pub(certified), notAfter, signer);
    }

    /** Everything a partner needs, all of it sound. */
    private PartnerSessions.Builder sound() {
        return PartnerSessions.builder()
                .ownRoot(root)
                .ownKeyring(keyring)
                .ownPolicyKey(pub(policy))
                .ownService("psp")
                .ownServiceKey(key)
                .ownReplyCert(cert("psp", key, now + WEEK, policy))
                .pinnedClientKeys(Set.of(pub(SigningKey.generate())))
                .clientOrigins(Set.of("payment"))
                .clock(() -> now)
                .callMaxAgeMs(5000);
    }

    private static PartnerSessions.Fault fault(PartnerSessions.Builder builder) {
        return assertThrows(PartnerSessions.InvalidMaterial.class, builder::build).fault();
    }

    /**
     * wire.md, Suites: nothing is accepted under a pin that cannot be used, so a partner whose own policy key is one
     * is refused at construction, with a fault that names the key, before anything is judged under it. The refusal
     * carries no key material.
     */
    @Test
    void anOwnPolicyKeyThatCannotBeUsedIsRefusedAtConstruction() {
        String bare = pub(policy).substring("ed25519.".length());
        for (String unusable : List.of("mldsa44." + bare, "ed25519.AAAA", bare, "")) {
            PartnerSessions.InvalidMaterial e = assertThrows(PartnerSessions.InvalidMaterial.class,
                    () -> sound().ownPolicyKey(unusable).build(), unusable);
            assertEquals(PartnerSessions.Fault.POLICY_KEY_UNUSABLE, e.fault());
            assertEquals("the partner's own material is unusable: POLICY_KEY_UNUSABLE", e.getMessage());
        }
    }

    /**
     * A pinned client policy key in a suite this SDK does not implement is kept, since a partner may pin a client's
     * newer key while a suite is rolled out, and one warning at construction names its place and its suite, never
     * its text. Nothing verifies under it: the client's sessions open unsafe whether its root and keyring are
     * signed over the line naming that suite or over the ed25519 line, by the very key whose bytes the pin holds.
     * The same client under its key in its own suite is attested, so only the pin's suite is at fault.
     */
    @Test
    void aPinnedClientKeyInAnotherSuiteIsKeptWarnedOfAndAttestsNothing() {
        SigningKey client = SigningKey.generate();
        String relabelled = "mldsa44" + pub(client).substring("ed25519".length());
        Map<String, String> services = Map.of("payment", pub(SigningKey.generate()));
        String rootText = Base64Url.encode(new byte[32]);
        ListAppender<ILoggingEvent> warnings = new ListAppender<>();
        Logger log = (Logger) LoggerFactory.getLogger(PartnerSessions.class);
        warnings.start();
        log.addAppender(warnings);
        log.setLevel(Level.WARN);
        PartnerSessions sessions;
        try {
            sessions = sound().pinnedClientKeys(new LinkedHashSet<>(List.of(pub(client), relabelled))).build();
        } finally {
            log.detachAppender(warnings);
        }
        assertEquals(List.of("pinned client policy key 2 of 2 is in the signature suite mldsa44, which this SDK does"
                + " not implement: nothing verifies under it, so every session under it opens unsafe"),
                warnings.list.stream().map(ILoggingEvent::getFormattedMessage).toList());
        assertEquals(Level.WARN, warnings.list.get(0).getLevel());
        assertFalse(RawEd25519.quotes(warnings.list.get(0).getFormattedMessage(), relabelled));
        for (String line : List.of("ed25519", "mldsa44")) {
            SessionRequest request = SessionRequest.of(
                    RawEd25519.rootOverLine("c1", rootText, NOT_AFTER, client, line), relabelled,
                    RawEd25519.keyringOverLine(services, relabelled, NOT_AFTER, client, line), Sessions.newNonce());
            assertEquals("unsafe", sessions.open(request, "CN=shop CA", "payment").status(), line);
        }
        // the control: the same key in its own suite, pinned beside it, attests
        SessionRequest genuine = SessionRequest.of(RawEd25519.rootOverLine("c1", rootText, NOT_AFTER, client,
                "ed25519"), pub(client), KeyringFile.sign(services, pub(client), NOT_AFTER, client),
                Sessions.newNonce());
        assertEquals("attested", sessions.open(genuine, "CN=shop CA", "payment").status());
    }

    /**
     * A pinned client key that is not a key text, or that is in a suite this SDK implements with bytes that are not
     * a public key of it, is a mistake no session could be attested under: it is refused at construction, named by
     * its place and never quoted. A private key's text is such a pin, and nothing of it reaches the message or a log.
     */
    @Test
    void aPinnedClientKeyThatIsNoPublicKeyIsRefusedByItsPlaceAndNeverQuoted() {
        SigningKey client = SigningKey.generate();
        String good = pub(SigningKey.generate());
        String bare = pub(client).substring("ed25519.".length());
        assertTrue(bare.startsWith("MCow") && client.text().startsWith("ed25519.MC4CAQAw"));
        ListAppender<ILoggingEvent> logged = new ListAppender<>();
        Logger log = (Logger) LoggerFactory.getLogger(PartnerSessions.class);
        logged.start();
        log.addAppender(logged);
        log.setLevel(Level.TRACE);
        try {
            for (String malformed : List.of(bare, "", "ed25519.", "not a key")) {
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                        () -> sound().pinnedClientKeys(new LinkedHashSet<>(List.of(good, malformed))).build());
                assertEquals("pinned client policy key 2 of 2 is not a key text (<suite>.<base64url>)",
                        e.getMessage());
            }
            for (String notAKey : List.of(client.text(), "ed25519.AAAA", "ed25519." + bare.substring(0, 56))) {
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                        () -> sound().pinnedClientKeys(new LinkedHashSet<>(List.of(notAKey, good))).build());
                assertEquals("pinned client policy key 1 of 2 is in the suite ed25519 and its bytes are not a public"
                        + " key of it", e.getMessage());
                assertFalse(e.getMessage().contains("MC4CAQAw"));
            }
        } finally {
            log.detachAppender(logged);
        }
        assertEquals(List.of(), logged.list, "a refusal logs nothing, so nothing of the private key is logged");
    }

    @Test
    void soundMaterialBuildsWithTheDefaults() {
        PartnerSessions sessions = sound().build();

        assertEquals(List.of(), sessions.unsafeEndpoints().disabled());
        assertNotNull(sessions.open(SessionRequest.of(null, pub(policy), keyring, Sessions.newNonce()),
                "CN=shop CA", "orders"));
        assertEquals(16, PartnerSessions.DEFAULT_MAX_SESSIONS_PER_PEER);
        assertEquals(900_000, PartnerSessions.DEFAULT_SESSION_IDLE_MS);
    }

    @Test
    void ownMaterialMustVerifyUnderThePinAndBeCurrent() {
        SigningKey other = SigningKey.generate();
        assertEquals(PartnerSessions.Fault.OWN_MATERIAL, fault(sound().ownPolicyKey(pub(other))));
        assertEquals(PartnerSessions.Fault.OWN_MATERIAL, fault(sound().ownKeyring(
                KeyringFile.sign(Map.of("psp", pub(key)), pub(policy), now - 1, policy))));
        assertEquals(PartnerSessions.Fault.OWN_MATERIAL, fault(sound().ownRoot(
                SignedRoot.sign(root.rootBytes(), root.rootId(), now - 1, policy))));
    }

    @Test
    void theKeyringMustHoldTheEntryServicesKey() {
        assertEquals(PartnerSessions.Fault.NO_ENTRY_KEY, fault(sound().ownService("ledger")));
        assertEquals(PartnerSessions.Fault.KEY_MISMATCH,
                fault(sound().ownServiceKey(SigningKey.generate())));
    }

    @Test
    void theReplyCertificateMustVerifyNameTheServiceAndItsKeyAndBeCurrent() {
        SigningKey other = SigningKey.generate();
        assertEquals(PartnerSessions.Fault.CERT_UNVERIFIED, fault(sound().ownReplyCert(cert("psp", key,
                now + WEEK, other))));
        assertEquals(PartnerSessions.Fault.CERT_WRONG_SERVICE, fault(sound().ownReplyCert(cert("ledger", key,
                now + WEEK, policy))));
        assertEquals(PartnerSessions.Fault.CERT_WRONG_KEY, fault(sound().ownReplyCert(cert("psp", other,
                now + WEEK, policy))));
        assertEquals(PartnerSessions.Fault.CERT_EXPIRED, fault(sound().ownReplyCert(cert("psp", key, now - 1,
                policy))));
    }

    // The checks run in the order the javadoc gives, so a partner wrong in two ways hears of the first.
    @Test
    void theFirstFaultIsTheOneNamed() {
        assertEquals(PartnerSessions.Fault.NO_ENTRY_KEY, fault(sound().ownService("ledger")
                .ownReplyCert(cert("psp", key, now - 1, policy))));
        assertEquals(PartnerSessions.Fault.KEY_MISMATCH, fault(sound()
                .ownServiceKey(SigningKey.generate())
                .ownReplyCert(cert("psp", key, now + WEEK, SigningKey.generate()))));
    }

    @Test
    void aPartnerNeedsItsMaterialAClientToTrustAndAnOrigin() {
        assertThrows(NullPointerException.class, () -> sound().ownReplyCert(null).build());
        assertThrows(NullPointerException.class, () -> sound().ownServiceKey(null).build());
        IllegalArgumentException noClients = assertThrows(IllegalArgumentException.class,
                () -> sound().pinnedClientKeys(Set.of()).build());
        assertTrue(noClients.getMessage().contains("no client policy key"), noClients.getMessage());
        assertThrows(IllegalArgumentException.class, () -> sound().clientOrigins(Set.of()).build());
        assertThrows(IllegalArgumentException.class, () -> sound().maxSessionsPerPeer(0).build());
        assertThrows(IllegalArgumentException.class, () -> sound().sessionIdleMs(0).build());
    }

    @Test
    void theEndpointsSwitchedOffAreTheOnesTheRepliesList() {
        PartnerSessions sessions = sound().unsafeDisabled(List.of("POST /refund")).build();

        assertEquals(List.of("POST /refund"), sessions.unsafeEndpoints().disabled());
        assertTrue(sessions.unsafeEndpoints().refuses("POST", "/refund"));
    }
}
