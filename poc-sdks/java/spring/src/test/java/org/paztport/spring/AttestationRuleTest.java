// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.observation.ObservationRegistry;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.influence.Influence;
import org.paztport.core.influence.InfluenceClass;
import org.paztport.core.influence.InfluenceEntry;
import org.paztport.core.policy.Keyring;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.stamp.Stamper;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.HandOver;
import org.paztport.core.verify.InMemoryNonceCache;
import org.paztport.core.verify.PinnedKeyring;
import org.paztport.core.verify.PinnedRoot;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.core.verify.Verifier;
import org.paztport.http.RequestContext;
import org.paztport.http.wire.HttpWire;
import org.paztport.http.wire.PaztportHeaders;
import org.paztport.spring.outbound.OutboundInterceptor;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

/**
 * Who attests, through the real container and the real RestClient. A response stamp is shaped like a request stamp,
 * so a service attests only a chain that passed the full live order there, whether or not it enforces; an origin
 * never attests; and a service with no verifier cannot know a chain is good, so it never attests either. Four apps
 * share one name, {@code localhost}, and one key, because the interceptor takes the receiver from the URI host:
 *
 * <ul>
 *   <li>{@code origin} starts request trees, as gateway does;</li>
 *   <li>{@code hop} holds a stamp key and trust material but does not verify requests, as orders and search do;</li>
 *   <li>{@code enforcingOrigin} is an origin that verifies requests;</li>
 *   <li>{@code bare} holds a stamp key and nothing to verify with.</li>
 * </ul>
 *
 * <p>Every app and the test's own caller act on influence, so a hop's labels ride in its response's block and the
 * caller takes them, and what a caller added rides in its own block (spec influence.md, Content labels).
 */
class AttestationRuleTest {

    /** The validity window of the fixture roots and keyrings: 2100-01-01, beyond any clock here. */
    private static final long NOT_AFTER = 4_102_444_800_000L;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SigningKey APP = SigningKey.generate();
    private static final InfluenceEntry WEB = new InfluenceEntry(InfluenceClass.THIRD_PARTY, "web:a", "h1", null, null);
    private static final ExtensionSettings INFLUENCE = ExtensionSettings.of(Set.of(Influence.NAME), null);
    /** One JDK client for every call the test makes, closed with the apps; {@link TestHttp} bounds its waits. */
    private static HttpClient http;
    private static Path trust;
    private static PolicyBuilder.Result built;
    private static String policyPub;
    private static final List<ConfigurableApplicationContext> APPS = new ArrayList<>();
    private static int origin;
    private static int hop;
    private static int enforcingOrigin;
    private static int bare;

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @Import(Handlers.class)
    static class App {
    }

    @RestController
    static class Handlers {
        private final RestClient client;

        Handlers(RestClient.Builder builder) {
            this.client = builder.build();
        }

        @GetMapping("/labelled")
        String labelled() {
            RequestContext.label(InfluenceClass.PRIVATE, "alice");
            return "alice's order history";
        }

        /**
         * What the handler was given: the inbound chain's length (-1 for none) and the classes of the entries it was
         * handed under influence.
         */
        @GetMapping("/seen")
        Map<String, Object> seen() {
            List<Stamp> chain = RequestContext.inboundChain();
            HandOver handedOn = RequestContext.handedOn();
            List<InfluenceEntry> handed = handedOn == null ? List.of()
                    : Influence.readRequest(handedOn.under(Influence.NAME)).entries();
            return Map.of("chain", chain == null ? -1 : chain.size(),
                    "influence", handed.stream().map(e -> e.cls().wire()).toList());
        }

        /** Calls {@code path} on the app at {@code port} and reports what the call recorded as influence. */
        @GetMapping("/call")
        Map<String, Object> call(@RequestParam int port, @RequestParam String path) {
            return client.get().uri(URI.create("http://localhost:" + port + path)).exchange((request, response) -> {
                Map<String, Object> out = new HashMap<>();
                out.put("status", response.getStatusCode().value());
                out.put("attested", response.getHeaders().getFirst(PaztportHeaders.RESPONSE) != null);
                out.put("recorded", RequestContext.added().stream().map(e -> e.cls().wire()).toList());
                return out;
            }, false);
        }
    }

    @BeforeAll
    static void startApps() throws IOException {
        http = TestHttp.newClient();
        trust = Files.createTempDirectory("paztport-attestation-rule");
        SigningKey policy = SigningKey.generate();
        policyPub = policy.verifyKey().text();
        built = PolicyBuilder.build(List.of(List.of("localhost", "localhost")), 4, NOT_AFTER, policy);
        Files.writeString(trust.resolve("localhost.key"), APP.text());
        Files.writeString(trust.resolve("policy.pub"), policyPub);
        JSON.writeValue(trust.resolve("keyring.json").toFile(), keyring(policy));
        JSON.writeValue(trust.resolve("root.json").toFile(), built.signedRoot());
        JSON.writeValue(trust.resolve("proofs-localhost.json").toFile(), built.bundles().get("localhost"));

        origin = start(true, false, true);
        hop = start(false, false, true);
        enforcingOrigin = start(true, true, true);
        bare = start(false, false, false);
    }

    private static KeyringFile keyring(SigningKey policy) {
        return KeyringFile.sign(Map.of("localhost", APP.verifyKey().text()),
                policyPub, NOT_AFTER, policy);
    }

    /** Starts one app on a free port and answers the port. */
    private static int start(boolean isOrigin, boolean verify, boolean withTrust) {
        List<String> props = new ArrayList<>(List.of(
                "server.port=0",
                "spring.main.banner-mode=off",
                "paztport.service-name=localhost",
                "paztport.origins=localhost",
                "paztport.origin=" + isOrigin,
                "paztport.verify=" + verify,
                "paztport.key-path=" + trust.resolve("localhost.key"),
                "paztport.proofs-path=" + trust.resolve("proofs-localhost.json"),
                "paztport.extensions.acts-on=influence"));
        if (withTrust) {
            props.add("paztport.keyring-path=" + trust.resolve("keyring.json"));
            props.add("paztport.root-path=" + trust.resolve("root.json"));
            props.add("paztport.policy-key-path=" + trust.resolve("policy.pub"));
        }
        ConfigurableApplicationContext app = new SpringApplicationBuilder(App.class)
                .properties(props.toArray(String[]::new)).run();
        APPS.add(app);
        return Integer.parseInt(app.getEnvironment().getProperty("local.server.port"));
    }

    @AfterAll
    static void stopApps() throws IOException {
        APPS.forEach(ConfigurableApplicationContext::close);
        http.close();
        try (Stream<Path> files = Files.walk(trust)) {
            for (Path p : files.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(p);
            }
        }
    }

    /** The test's own client, an origin with its own trust material and replay cache, plus {@code extra}. */
    private static RestClient caller(ClientHttpRequestInterceptor... extra) {
        long notAfter = built.signedRoot().notAfter();
        Verifier verifier = new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("localhost", APP.verifyKey())), notAfter)),
                List.of(new PinnedRoot(built.signedRoot().rootBytes(), built.signedRoot().rootId(), notAfter)),
                notAfter, Set.of("localhost"), "",
                new InMemoryNonceCache(15_000), System::currentTimeMillis, 5000, 5000, INFLUENCE));
        RestClient.Builder b = TestHttp.restClient(http).requestInterceptor(new OutboundInterceptor(
                new Stamper("localhost", "caller-1", APP, true, () -> UUID.randomUUID().toString(),
                        System::currentTimeMillis), built.bundles().get("localhost"), verifier, "localhost",
                INFLUENCE, ObservationRegistry.NOOP));
        for (ClientHttpRequestInterceptor i : extra) {
            b.requestInterceptor(i);
        }
        return b.build();
    }

    /** What one call answered, and what the caller recorded from it. */
    private record Answer(int status, String body, String attestation, List<InfluenceEntry> recorded) {
    }

    private static Answer get(RestClient client, int port, String path) {
        try (RequestContext.Scope scope = RequestContext.open()) {
            return client.get().uri(URI.create("http://localhost:" + port + path)).exchange((request, response) ->
                    new Answer(response.getStatusCode().value(),
                            new String(response.getBody().readAllBytes(), StandardCharsets.UTF_8),
                            response.getHeaders().getFirst(PaztportHeaders.RESPONSE),
                            RequestContext.added()), false);
        }
    }

    private static List<InfluenceClass> classes(Answer answer) {
        return answer.recorded().stream().map(InfluenceEntry::cls).toList();
    }

    @Test
    void anHonestHopThatDoesNotVerifyRequestsStillAttests() {
        Answer direct = get(caller(), hop, "/labelled");

        assertEquals("alice's order history", direct.body());
        assertNotNull(direct.attestation());
        assertEquals(List.of(InfluenceClass.PRIVATE), classes(direct), "its labels arrive verified");
        assertEquals("alice", direct.recorded().get(0).owner());
    }

    @Test
    void inTheMeshShapeTheOriginsCallToAHopComesBackVerified() throws Exception {
        // The test asks the origin to call the hop: gateway calling orders, both auto-configured.
        Answer answer = get(TestHttp.restClient(http).build(), origin, "/call?port=" + hop + "&path=/labelled");

        Map<?, ?> reported = JSON.readValue(answer.body(), Map.class);
        assertEquals(200, reported.get("status"));
        assertEquals(true, reported.get("attested"));
        assertEquals(List.of("private"), reported.get("recorded"));
    }

    /**
     * Runs after the stamping interceptor and swaps the chain for one anyone could write: an origin stamp with
     * signature {@code sig}, the {@code ext} {@code commit} gives for the blocks the caller sent, and the commitment
     * of the proof that travels with it ({@code ""} when none does), so that the proof is not what is false.
     */
    private static ClientHttpRequestInterceptor forging(String sig, Function<List<Block>, String> commit) {
        return (request, body, execution) -> {
            List<Block> sent = Block.parseAll(HttpWire.decodeBlocks(
                    request.getHeaders().getFirst(PaztportHeaders.EXTENSIONS)));
            String proof = request.getHeaders().getFirst(PaztportHeaders.PROOF);
            Stamp forged = new Stamp("localhost", "x", UUID.randomUUID().toString(),
                    System.currentTimeMillis(), "", "localhost", "b", commit.apply(sent),
                    proof == null ? "" : Base64Url.encode(Crypto.sha256(Base64Url.decode(proof))), "", sig);
            request.getHeaders().set(PaztportHeaders.CHAIN, HttpWire.encodeChain(List.of(forged)));
            return execution.execute(request, body);
        };
    }

    // A hop that does not verify still applies check 9a to what it serves (spec verification.md, "A service never
    // serves a request whose blocks fail check 9a"): the caller acts on influence, so the block it sent names it,
    // and a forged stamp committing to no block does not match it.
    @Test
    void aForgedStampCommittingToNoBlockIsRefusedByAHopThatDoesNotVerify() {
        Answer answer = get(caller(forging("", sent -> "")), hop, "/labelled");

        assertEquals(400, answer.status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", answer.body());
        assertNull(answer.attestation());
        assertEquals(List.of(InfluenceClass.LOCAL_UNTRUSTED), classes(answer));
    }

    @Test
    void aForgedChainSentToAHopThatDoesNotVerifyIsServedButNeverAttested() {
        for (String sig : List.of("", Base64Url.encode(new byte[64]))) {
            // The forgery commits to the block that travels, so check 9a holds and only the signature is false.
            Answer answer = get(caller(forging(sig, sent -> sent.get(0).commit())), hop, "/labelled");

            assertEquals(200, answer.status(), "sig=\"" + sig + "\": not refused, since the hop does not enforce");
            assertEquals("alice's order history", answer.body());
            assertNull(answer.attestation(), "sig=\"" + sig + "\": the hop's key mints nothing");
            assertEquals(List.of(InfluenceClass.LOCAL_UNTRUSTED), classes(answer), "sig=\"" + sig + "\"");
        }
    }

    @Test
    void anOriginNeverAttestsEvenAChainThatWouldVerify() {
        for (int port : new int[] {origin, enforcingOrigin}) {
            Answer answer = get(caller(), port, "/labelled");

            assertEquals(200, answer.status(), "the chain verifies, so even the enforcing origin serves it");
            assertNull(answer.attestation());
            assertEquals(List.of(InfluenceClass.LOCAL_UNTRUSTED), classes(answer));
        }
    }

    @Test
    void anOriginStartsFromNoChainAndNoInfluence() throws Exception {
        for (int port : new int[] {origin, enforcingOrigin}) {
            Answer answer;
            try (RequestContext.Scope scope = RequestContext.open()) {
                // Influence the caller has read, so it is sent and committed to.
                RequestContext.addInfluence(WEB);
                answer = caller().get().uri(URI.create("http://localhost:" + port + "/seen"))
                        .exchange((request, response) -> new Answer(response.getStatusCode().value(),
                                new String(response.getBody().readAllBytes(), StandardCharsets.UTF_8), null,
                                List.of()), false);
            }

            assertEquals(200, answer.status());
            assertEquals(Map.of("chain", -1, "influence", List.of()), JSON.readValue(answer.body(), Map.class));
        }
        // A hop, by contrast, carries both.
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.addInfluence(WEB);
            String body = caller().get().uri(URI.create("http://localhost:" + hop + "/seen")).retrieve()
                    .body(String.class);
            assertEquals(Map.of("chain", 1, "influence", List.of("third-party")), JSON.readValue(body, Map.class));
        }
    }

    @Test
    void aServiceWithAStampKeyButNoVerifierNeverAttests() {
        Answer answer = get(caller(), bare, "/labelled");

        assertEquals("alice's order history", answer.body());
        assertNull(answer.attestation());
        assertEquals(List.of(InfluenceClass.LOCAL_UNTRUSTED), classes(answer));
    }
}
