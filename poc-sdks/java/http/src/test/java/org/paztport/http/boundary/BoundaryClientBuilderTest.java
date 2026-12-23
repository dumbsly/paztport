// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http.boundary;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.influence.BoundaryInfluence;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.stamp.Stamper;

/**
 * The egress's checks on its settings, as the builder makes them for any framework: the partner URL above all,
 * which the calls' stamps and owners must not cross in the clear, and the fault each refusal names. The checks on
 * this side's own root and keyring, and the starter's words for each, are tested with the client and the starter's
 * configuration.
 */
class BoundaryClientBuilderTest {

    /** The validity window of the fixture roots and keyrings: 2100-01-01, beyond any clock here. */
    private static final long NOT_AFTER = 4_102_444_800_000L;
    /** A validity window long past: 1970, one second in. */
    private static final long EXPIRED = 1_000L;

    private final SigningKey payment = SigningKey.generate();
    private final SigningKey policy = SigningKey.generate();
    private final PolicyBuilder.Result built = PolicyBuilder.build(List.of(List.of("payment", "psp")), 4, NOT_AFTER,
            policy);
    private final HttpClient http = HttpClient.newHttpClient();

    @AfterEach
    void close() {
        http.close();
    }

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    /** Everything an egress needs, all of it sound, against {@code https://psp:8443}. */
    private BoundaryClient.Builder sound() {
        return BoundaryClient.builder()
                .stamper(new Stamper("payment", "payment-1", payment, false, () -> "unused",
                        System::currentTimeMillis))
                .bundle(built.bundles().get("payment"))
                .ownRoot(built.signedRoot())
                .ownKeyring(KeyringFile.sign(Map.of("payment", pub(payment)), pub(policy), NOT_AFTER,
                        policy))
                .ownPolicyKey(pub(policy))
                .partner("psp")
                .partnerUrl(URI.create("https://psp:8443"))
                .pinnedPartnerKey(pub(SigningKey.generate()))
                .blindingKey(new byte[BoundaryInfluence.KEY_LENGTH])
                .http(http)
                .sessionIdleMs(600_000);
    }

    private static BoundaryClient.Fault fault(BoundaryClient.Builder builder) {
        return assertThrows(BoundaryClient.InvalidSetting.class, builder::build).fault();
    }

    /**
     * wire.md, Suites: nothing is accepted under a pin that cannot be used, so an egress is refused at construction
     * over its own policy key, or the partner's pinned one, when it is not a key text, is in a suite this SDK does
     * not implement, or holds bytes that are not a key. Each cause has its own message, which names the setting and
     * never the key; a key with no suite is one an earlier wire version wrote, and the message says so.
     */
    @Test
    void aPolicyKeyThatCannotBeUsedIsRefusedNamingTheSettingAndTheCause() {
        String bare = pub(policy).substring("ed25519.".length());
        assertTrue(bare.startsWith("MCow"));
        String notKeyText = " is not a key text (<suite>.<base64url>): a key that names no signature suite was"
                + " written for an earlier wire version, so make new keys";
        String noSuite = " is in a signature suite this SDK does not implement, so nothing could be checked under it";
        String noKey = " is in the suite ed25519 and its bytes are not a public key of it";
        Map<String, String> causes = new LinkedHashMap<>();
        causes.put(bare, notKeyText);
        causes.put("some words", notKeyText);
        causes.put("mldsa44." + bare, noSuite);
        causes.put("ed25519.AAAA", noKey);
        causes.put(policy.text(), noKey);
        causes.forEach((unusable, why) -> {
            BoundaryClient.InvalidSetting own = assertThrows(BoundaryClient.InvalidSetting.class,
                    () -> sound().ownPolicyKey(unusable).build());
            assertEquals(BoundaryClient.Fault.POLICY_KEY_UNUSABLE, own.fault());
            assertEquals("the policy key (ownPolicyKey)" + why, own.getMessage());
            assertFalse(RawEd25519.quotes(own.getMessage(), unusable), own.getMessage());
            BoundaryClient.InvalidSetting partner = assertThrows(BoundaryClient.InvalidSetting.class,
                    () -> sound().pinnedPartnerKey(unusable).build());
            assertEquals(BoundaryClient.Fault.PARTNER_KEY_UNUSABLE, partner.fault());
            assertEquals("the pinned partner policy key (pinnedPartnerKey)" + why, partner.getMessage());
            assertFalse(RawEd25519.quotes(partner.getMessage(), unusable), partner.getMessage());
        });
    }

    @Test
    void soundSettingsBuildWithTheDefaultReadTimeout() {
        BoundaryClient client = sound().build();

        assertEquals(Duration.ofSeconds(30), client.readTimeout());
        assertEquals(BoundaryClient.DEFAULT_READ_TIMEOUT, client.readTimeout());
    }

    @Test
    void onlyAnHttpsPartnerUrlIsTaken() {
        for (String url : List.of("http://psp:8080", "ftp://psp", "//psp:8443", "psp:8443")) {
            BoundaryClient.InvalidSetting refused = assertThrows(BoundaryClient.InvalidSetting.class,
                    () -> sound().partnerUrl(URI.create(url)).build(), url);
            assertEquals(BoundaryClient.Fault.NOT_HTTPS, refused.fault(), url);
            assertEquals("the partner URL must be an https URL: " + url, refused.getMessage());
        }
        sound().partnerUrl(URI.create("HTTPS://psp:8443/")).build();
    }

    @Test
    void thePartnerUrlIsAnOriginOnly() {
        for (String url : List.of("https://psp:8443/pay", "https://psp:8443?x=1", "https://psp:8443#top",
                "https:psp")) {
            assertEquals(BoundaryClient.Fault.NOT_AN_ORIGIN, fault(sound().partnerUrl(URI.create(url))), url);
        }
    }

    @Test
    void eachOtherRefusalNamesItsFault() {
        assertEquals(BoundaryClient.Fault.KEY_LENGTH, fault(sound().blindingKey(new byte[31])));
        assertEquals(BoundaryClient.Fault.KEY_LENGTH, fault(sound().blindingKey(null)));
        assertEquals(BoundaryClient.Fault.READ_TIMEOUT, fault(sound().readTimeout(Duration.ZERO)));
        assertEquals(BoundaryClient.Fault.UNNAMED_PARTNER, fault(sound().partner("")));
        for (String svc : Arrays.asList("", null)) {
            assertEquals(BoundaryClient.Fault.UNNAMED_EGRESS, fault(sound().stamper(new Stamper(svc, "payment-1",
                    payment, false, () -> "unused", System::currentTimeMillis))), svc);
        }
        // A name no verifier could take a key or a route for would only fail at the first call, so it fails here.
        for (String name : Arrays.asList("ps/p", "ps|p", ".", "..", "ps\\p")) {
            assertEquals(BoundaryClient.Fault.PARTNER_NOT_A_NODE, fault(sound().partner(name)), name);
            assertEquals(BoundaryClient.Fault.EGRESS_NOT_A_NODE, fault(sound().stamper(new Stamper(name, "payment-1",
                    payment, false, () -> "unused", System::currentTimeMillis))), name);
        }
        assertEquals(BoundaryClient.Fault.IDLE_PERIOD, fault(sound().sessionIdleMs(0)));
        assertEquals(BoundaryClient.Fault.OWN_UNVERIFIED,
                fault(sound().ownPolicyKey(pub(SigningKey.generate()))));
        // The URL comes first: a plain one is refused as such whatever else is wrong.
        assertEquals(BoundaryClient.Fault.NOT_HTTPS,
                fault(sound().partnerUrl(URI.create("http://psp")).sessionIdleMs(0).blindingKey(null)));
    }

    // The partner would judge an expired root or keyring unsafe, so none is taken that could only ever open unsafe
    // sessions.
    @Test
    void expiredOwnMaterialIsRefused() {
        SignedRoot root = built.signedRoot();
        Map<String, String> services = Map.of("payment", pub(payment));

        assertEquals(BoundaryClient.Fault.OWN_EXPIRED, fault(sound().ownRoot(
                SignedRoot.sign(root.rootBytes(), root.rootId(), EXPIRED, policy))));
        assertEquals(BoundaryClient.Fault.OWN_EXPIRED, fault(sound().ownKeyring(
                KeyringFile.sign(services, pub(policy), EXPIRED, policy))));
    }

    @Test
    void aMissingSettingIsANullPointer() {
        assertThrows(NullPointerException.class, () -> sound().partnerUrl(null).build());
        assertThrows(NullPointerException.class, () -> sound().http(null).build());
        // Each has a default, so null is a mistake, not a way to ask for it.
        assertThrows(NullPointerException.class, () -> sound().extensions(null));
        assertThrows(NullPointerException.class, () -> sound().requires(null));
    }
}
