// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.influence.ContentLabel;
import org.paztport.core.influence.Influence;
import org.paztport.core.influence.InfluenceClass;
import org.paztport.core.influence.InfluenceEntry;
import org.paztport.core.intent.Intent;
import org.paztport.core.intent.IntentFacts;
import org.paztport.core.policy.Keyring;
import org.paztport.core.policy.MerkleProof;
import org.paztport.core.policy.OperationTable;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Chains;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.stamp.Stamper;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.HandOver;
import org.paztport.core.verify.InMemoryNonceCache;
import org.paztport.core.verify.NonceCache;
import org.paztport.core.verify.PinnedKeyring;
import org.paztport.core.verify.PinnedRoot;
import org.paztport.core.verify.ReasonCode;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.core.verify.Verifier;
import org.paztport.http.wire.HttpWire;
import org.paztport.http.wire.PaztportHeaders;
import org.paztport.http.wire.RequestBinding;
import org.slf4j.LoggerFactory;

class HttpCallerTest {

    /** The validity window of the fixture roots and keyrings: 2100-01-01, beyond any clock here. */
    private static final long NOT_AFTER = 4_102_444_800_000L;

    private static final InfluenceEntry WEB = new InfluenceEntry(InfluenceClass.THIRD_PARTY, "web:a", "h1", null, null);
    private static final InfluenceEntry MINE = new InfluenceEntry(InfluenceClass.PRIVATE, "db:a", "h2", null, "alice");
    private static final ExtensionSettings ACTS_ON_INFLUENCE = ExtensionSettings.of(Set.of(Influence.NAME), null);

    private static final URI ORDERS = URI.create("http://orders:8080/orders");
    private static final byte[] NO_BODY = new byte[0];

    private final SigningKey gateway = SigningKey.generate();
    private final SigningKey orders = SigningKey.generate();
    private final PolicyBuilder.Result policy = PolicyBuilder.build(
            List.of(List.of("gateway", "orders", "payment"), List.of("gateway", "orders"),
                    List.of("gateway", "search")), 4, NOT_AFTER,
            SigningKey.generate());

    private final ListAppender<ILoggingEvent> traces = new ListAppender<>();
    private final Logger traceLog = (Logger) LoggerFactory.getLogger("PAZTPORT_TRACE");

    @BeforeEach
    void captureTraces() {
        traces.start();
        traceLog.addAppender(traces);
        traceLog.setLevel(Level.INFO);
        traceLog.setAdditive(false);
    }

    @AfterEach
    void cleanup() {
        traceLog.detachAppender(traces);
        traceLog.setLevel(null);
        traceLog.setAdditive(true);
        RequestContext.reset();
    }

    private List<String> traceLines() {
        return traces.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    /** What gateway uses to check the responses it gets: it trusts gateway and orders, and gateway is the origin. */
    private Verifier gatewayVerifier() {
        return gatewayVerifier(ACTS_ON_INFLUENCE);
    }

    private Verifier gatewayVerifier(ExtensionSettings settings) {
        long notAfter = policy.signedRoot().notAfter();
        return new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", gateway.verifyKey(), "orders",
                        orders.verifyKey())), notAfter)),
                List.of(new PinnedRoot(policy.signedRoot().rootBytes(), policy.signedRoot().rootId(), notAfter)),
                notAfter, Set.of("gateway"), "",
                new InMemoryNonceCache(), () -> 2500L, 5000, 5000, settings));
    }

    private Stamper gatewayStamper() {
        return new Stamper("gateway", "gw-1", gateway, true, () -> "rid-1", () -> 1000L);
    }

    private Stamper ordersStamper() {
        return new Stamper("orders", "ord-1", orders, false, () -> "x", () -> 2000L);
    }

    /** Gateway's caller, which holds its proofs but checks no response. */
    private HttpCaller gatewayCaller() {
        return HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway")).build();
    }

    /** Gateway's caller, which checks every response. */
    private HttpCaller verifyingCaller() {
        return HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway"))
                .verifier(gatewayVerifier()).build();
    }

    /**
     * Orders' {@code X-Path-Response} over {@code attested}, as a responder that acts on influence would send it to
     * the call sent: its block names influence with {@code labels}.
     */
    private String attestation(HttpCaller.Outbound sent, String attested, List<ContentLabel> labels) {
        return respondWith(sent, attested, ContentLabel.block(labels, List.of()));
    }

    /** Orders' {@code X-Path-Response} over {@code attested}, with {@code block} as its own, whatever that holds. */
    private String respondWith(HttpCaller.Outbound sent, String attested, Block block) {
        List<Stamp> inbound = chainOf(sent.headers());
        String hash = HttpWire.resultHash(200, utf8(attested));
        Stamp stamp = ordersStamper().respond(inbound, hash, inbound.get(0).rid(), block);
        return HttpWire.encodeResponse(stamp, block);
    }

    /** The blocks a call carries, as its {@code X-Path-Extensions} header reads. */
    private static List<Block> blocksOf(Map<String, String> headers) {
        return Block.parseAll(HttpWire.decodeBlocks(headers.get(PaztportHeaders.EXTENSIONS)));
    }

    private static List<Stamp> chainOf(Map<String, String> headers) {
        return Chains.parse(HttpWire.decodeChain(headers.get(PaztportHeaders.CHAIN))).stamps();
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    // --- Stamping ---

    @Test
    void stampsForTheUriHostAndAttachesTheProof() {
        HttpCaller.Outbound sent = gatewayCaller().stampFromContext("POST", ORDERS, utf8("{}"));

        List<Stamp> chain = chainOf(sent.headers());
        assertEquals(1, chain.size());
        assertEquals("gateway", chain.get(0).svc());
        assertEquals("orders", chain.get(0).rcv());
        assertEquals("", chain.get(0).ext(), "it acts on no extension and no requirement is asked");
        assertEquals(sent.sent().chain(), chain, "the header carries the chain that was stamped");
        assertNotNull(sent.headers().get(PaztportHeaders.PROOF), "proof for gateway/orders must be attached");
        // wire.md, HTTP: the last stamp's proof commits to the proof in X-Path-Proof, the very bytes sent.
        assertEquals(Base64Url.encode(Crypto.sha256(Base64Url.decode(sent.headers().get(PaztportHeaders.PROOF)))),
                chain.get(0).proof(), "the caller's own stamp commits to the proof it sends");
        assertEquals(MerkleProof.commit(sent.sent().proof()), chain.get(0).proof());
    }

    /** Orders' caller, acting on influence. */
    private HttpCaller ordersCaller() {
        return HttpCaller.builder("orders", ordersStamper()).bundle(policy.bundles().get("orders"))
                .extensions(ACTS_ON_INFLUENCE).build();
    }

    @Test
    void appendsToTheInboundChainSigningWhatItAdded() {
        Stamper.Stamped received = gatewayStamper().next(null, "orders", "b", Block.EMPTY,
                policy.bundles().get("gateway"));
        HttpCaller.Outbound sent;
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.setInboundChain(received.chain());
            RequestContext.addInfluence(MINE, WEB);

            sent = ordersCaller().stampFromContext("POST", URI.create("http://payment:8080/pay"),
                    utf8("{\"amount\":1}"));
        }

        List<Stamp> chain = chainOf(sent.headers());
        assertEquals(2, chain.size());
        Stamp last = chain.get(1);
        assertEquals("orders", last.svc());
        assertEquals("payment", last.rcv());
        Block own = Influence.block(List.of(MINE, WEB), List.of());
        assertEquals(own.commit(), last.ext());
        assertEquals(RequestBinding.compute("POST", "/pay", utf8("{\"amount\":1}")), last.bind());
        assertEquals(List.of(Block.EMPTY, own), blocksOf(sent.headers()),
                "a chain set by hand is carried with one empty block per stamp, then the caller's own");
        assertNotNull(sent.headers().get(PaztportHeaders.PROOF));
    }

    // The function is the protocol: it stamps after what it is given, and the thread's context does not enter it.
    @Test
    void theFunctionStampsAfterWhatItIsGivenNotTheContext() {
        Stamper.Stamped received = gatewayStamper().next(null, "orders", "b", Block.EMPTY,
                policy.bundles().get("gateway"));
        HttpCaller.Outbound sent;
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.addInfluence(WEB);

            sent = ordersCaller().stamp("POST", URI.create("http://payment:8080/pay"), utf8("{}"), received.chain(),
                    null, List.of(MINE));
        }

        Block own = Influence.block(List.of(MINE), List.of());
        assertEquals(own.commit(), chainOf(sent.headers()).get(1).ext());
        assertEquals(List.of(Block.EMPTY, own), blocksOf(sent.headers()));
        assertEquals(List.of(Block.EMPTY, own), sent.blocks());
    }

    @Test
    void theHeadersAreTheChainThenTheProofThenTheBlocks() {
        assertEquals(List.of(PaztportHeaders.CHAIN, PaztportHeaders.PROOF, PaztportHeaders.EXTENSIONS),
                List.copyOf(gatewayCaller().stampFromContext("GET", ORDERS, NO_BODY).headers().keySet()));
    }

    /** The blocks always travel, the empty ones of an origin's call that adds nothing included. */
    @Test
    void theBlocksAlwaysTravel() {
        HttpCaller.Outbound sent = gatewayCaller().stampFromContext("POST", ORDERS, utf8("{}"));

        assertEquals(List.of(Block.EMPTY), blocksOf(sent.headers()));
    }

    @Test
    void theCallerForwardsTheBlocksItReceivedThenItsOwn() {
        Block gatewayBlock = Influence.block(List.of(WEB), List.of());
        Block other = Block.of(Map.of("other", List.of("1")), List.of());
        Stamper.Stamped atOrders = gatewayStamper().next(null, "orders", "b", gatewayBlock,
                policy.bundles().get("gateway"));
        Stamper.Stamped atPayment = ordersStamper().next(atOrders.chain(), "payment", "b", other,
                policy.bundles().get("orders"));
        SigningKey payment = SigningKey.generate();
        HttpCaller paymentCaller = HttpCaller.builder("payment",
                new Stamper("payment", "pay-1", payment, false, () -> "x", () -> 3000L))
                .extensions(ACTS_ON_INFLUENCE).build();

        HttpCaller.Outbound sent = paymentCaller.stamp("POST", URI.create("http://search/find"), NO_BODY,
                atPayment.chain(), List.of(gatewayBlock, other), List.of());

        Block own = Influence.block(List.of(), List.of());
        assertEquals(List.of(gatewayBlock, other, own), blocksOf(sent.headers()),
                "the two received unchanged, then its own, which holds none of what it received");
        assertEquals(own.commit(), chainOf(sent.headers()).get(2).ext());
    }

    @Test
    void aCallerThatActsOnInfluenceNamesItWithWhatItAdded() {
        Block received = Influence.block(List.of(WEB), List.of());
        Stamper.Stamped atOrders = gatewayStamper().next(null, "orders", "b", received,
                policy.bundles().get("gateway"));
        HttpCaller caller = ordersCaller();
        URI payment = URI.create("http://payment:8080/pay");
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.setInbound(atOrders.chain(), List.of(received));

            HttpCaller.Outbound first = caller.stampFromContext("POST", payment, NO_BODY);
            assertEquals(List.of(received, Influence.block(List.of(), List.of())), blocksOf(first.headers()),
                    "it names influence with [] when it has added nothing, and never the entries it received");

            caller.recordToContext(first, 500, null, utf8("boom"));
            List<InfluenceEntry> added = RequestContext.added();
            HttpCaller.Outbound second = caller.stampFromContext("POST", payment, NO_BODY);

            Block own = Influence.block(added, List.of());
            assertEquals(1, added.size(), "the one entry the response added");
            assertEquals(List.of(received, own), blocksOf(second.headers()));
            assertEquals(own.commit(), chainOf(second.headers()).get(1).ext());
        }
    }

    @Test
    void aCallerThatDoesNotActOnInfluenceSignsTheEmptyBlock() {
        HttpCaller.Outbound sent;
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.addInfluence(MINE);
            sent = gatewayCaller().stampFromContext("GET", ORDERS, NO_BODY);
        }

        assertEquals(List.of(Block.EMPTY), blocksOf(sent.headers()));
        assertEquals("", chainOf(sent.headers()).get(0).ext());
    }

    // --- Intent ---

    private static final ExtensionSettings ACTS_ON_INTENT = ExtensionSettings.of(Set.of(Intent.NAME), null);
    private static final IntentFacts FACTS = IntentFacts.builder().put("amount", 100).put("order", "123").build();

    /** Gateway's caller, the origin, acting on {@code settings}. */
    private HttpCaller originActingOn(ExtensionSettings settings) {
        return HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway"))
                .extensions(settings).build();
    }

    @Test
    void anOriginPutsTheFactsInItsBlock() {
        HttpCaller.Outbound sent = originActingOn(ACTS_ON_INTENT).stamp("POST", ORDERS, NO_BODY, null, null,
                List.of(), FACTS);

        Block own = sent.blocks().get(0);
        assertEquals(List.of(FACTS.toItem()), own.itemsUnder(Intent.NAME));
        assertEquals(Set.of(Intent.NAME), own.names());
        assertEquals(own.commit(), chainOf(sent.headers()).get(0).ext(), "the origin's stamp commits to the facts");
        assertEquals(List.of(own), blocksOf(sent.headers()));
    }

    @Test
    void anOriginThatActsOnBothSendsOneBlockWithBoth() {
        HttpCaller.Outbound sent = originActingOn(ExtensionSettings.of(Set.of(Influence.NAME, Intent.NAME), null))
                .stamp("POST", ORDERS, NO_BODY, null, null, List.of(MINE), FACTS);

        Block own = sent.blocks().get(0);
        assertEquals(Set.of(Influence.NAME, Intent.NAME), own.names());
        assertEquals(List.of(MINE.toJson()), own.itemsUnder(Influence.NAME));
        assertEquals(List.of(FACTS.toItem()), own.itemsUnder(Intent.NAME));
        assertEquals(1, sent.blocks().size());
    }

    /** A stamper for {@code svc} that counts each stamp it signs in {@code signed}, by the times it reads its clock. */
    private static Stamper counting(String svc, SigningKey key, boolean origin, AtomicInteger signed) {
        return new Stamper(svc, svc + "-1", key, origin, () -> "rid-1", () -> {
            signed.incrementAndGet();
            return 2000L;
        });
    }

    @Test
    void aLaterHopCannotSealIntent() {
        Stamper.Stamped received = gatewayStamper().next(null, "orders", "b", Block.EMPTY,
                policy.bundles().get("gateway"));
        AtomicInteger signed = new AtomicInteger();
        HttpCaller orders = HttpCaller.builder("orders", counting("orders", this.orders, false, signed))
                .bundle(policy.bundles().get("orders")).extensions(ACTS_ON_INTENT).build();
        URI payment = URI.create("http://payment:8080/pay");

        IllegalStateException refused = assertThrows(IllegalStateException.class, () -> orders.stamp("POST",
                payment, NO_BODY, received.chain(), null, List.of(), FACTS));
        assertTrue(refused.getMessage().contains("only an origin"), refused.getMessage());

        // The context's binding refuses the same.
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.setInboundChain(received.chain());
            RequestContext.sealIntent(FACTS);
            assertThrows(IllegalStateException.class, () -> orders.stampFromContext("POST", payment, NO_BODY));
        }
        assertEquals(0, signed.get(), "nothing is signed");

        orders.stamp("POST", payment, NO_BODY, received.chain(), null, List.of());
        assertEquals(1, signed.get(), "the same call without facts is signed, so the count would have seen one");
    }

    @Test
    void sealingNeedsTheServiceToActOnIntent() {
        for (ExtensionSettings settings : List.of(ACTS_ON_INFLUENCE, ExtensionSettings.NONE)) {
            AtomicInteger signed = new AtomicInteger();
            HttpCaller caller = HttpCaller.builder("gateway", counting("gateway", gateway, true, signed))
                    .bundle(policy.bundles().get("gateway")).extensions(settings).build();
            assertThrows(IllegalStateException.class, () -> caller.stamp("POST", ORDERS, NO_BODY, null, null,
                    List.of(), FACTS), settings.actsOn().toString());
            assertEquals(0, signed.get(), "nothing is signed: " + settings.actsOn());
        }
    }

    @Test
    void withNoFactsTheBlockIsWhatItWasBefore() {
        for (ExtensionSettings settings : List.of(ExtensionSettings.NONE, ACTS_ON_INFLUENCE, ACTS_ON_INTENT,
                ExtensionSettings.of(Set.of(Influence.NAME, Intent.NAME), null))) {
            HttpCaller caller = originActingOn(settings);
            // The block as it was built before intent: influence's where the service acts on it, else the empty one.
            Block before = settings.actsOn().contains(Influence.NAME) ? Influence.block(List.of(MINE), List.of())
                    : Block.EMPTY;
            Block withNull = caller.stamp("POST", ORDERS, NO_BODY, null, null, List.of(MINE), null).blocks().get(0);
            Block sixArguments = caller.stamp("POST", ORDERS, NO_BODY, null, null, List.of(MINE)).blocks().get(0);
            assertEquals(before, withNull, settings.actsOn().toString());
            assertEquals(before, sixArguments, settings.actsOn().toString());
        }
    }

    @Test
    void theContextCarriesTheSealedFactsToTheOriginsCalls() {
        HttpCaller.Outbound sent;
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.sealIntent(FACTS);
            sent = originActingOn(ACTS_ON_INTENT).stampFromContext("POST", ORDERS, NO_BODY);
        }
        assertEquals(List.of(FACTS.toItem()), sent.blocks().get(0).itemsUnder(Intent.NAME));
    }

    @Test
    void requiresIsPerDestination() {
        for (ExtensionSettings settings : List.of(ExtensionSettings.NONE, ACTS_ON_INFLUENCE)) {
            HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper()).extensions(settings)
                    .requires("payment", Set.of(Influence.NAME)).build();

            Block toPayment = caller.stamp("POST", URI.create("http://payment/pay"), NO_BODY, null, null, List.of())
                    .blocks().get(0);
            Block toSearch = caller.stamp("GET", URI.create("http://search/find"), NO_BODY, null, null, List.of())
                    .blocks().get(0);

            assertEquals(List.of(Influence.NAME), toPayment.requires(), settings.actsOn().toString());
            assertEquals(List.of(), toSearch.requires(), settings.actsOn().toString());
            assertEquals(settings.actsOn(), toPayment.names(), "it names only what it acts on");
        }
    }

    @Test
    void aRequiresNameThatIsNotAnExtensionNameIsRefusedAtBuild() {
        for (String name : List.of("Influence", "", "a b", "x".repeat(33))) {
            assertThrows(IllegalArgumentException.class, () -> HttpCaller.builder("gateway", gatewayStamper())
                    .requires("payment", Set.of(name)).build(), name);
        }
    }

    /** Nothing is dropped to fit the wire limit; a call whose blocks would pass it is not signed or sent. */
    @Test
    void aCallWhoseBlocksPassTheWireLimitIsNotSent() {
        List<Stamp> inbound = gatewayStamper().next(null, "orders", "b", Block.EMPTY, policy.bundles().get("gateway"))
                .chain();
        AtomicInteger signed = new AtomicInteger();
        Stamper counting = new Stamper("orders", "ord-1", orders, false, () -> "x",
                () -> {
                    signed.incrementAndGet();
                    return 2000L;
                });
        HttpCaller caller = HttpCaller.builder("orders", counting).extensions(ACTS_ON_INFLUENCE).build();
        URI payment = URI.create("http://payment:8080/pay");
        String big = "h".repeat(1024);
        List<InfluenceEntry> many = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            many.add(new InfluenceEntry(InfluenceClass.PUBLIC, "web:" + i, big, null, null));
        }

        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.setInboundChain(inbound);
            RequestContext.addInfluence(many.toArray(InfluenceEntry[]::new));
            assertThrows(IllegalArgumentException.class, () -> caller.stampFromContext("POST", payment, NO_BODY));
        }
        // The block received and its own each fit alone, and only the token of both passes the limit.
        Block received = Influence.block(many.subList(0, 150), List.of());
        assertThrows(IllegalArgumentException.class, () -> caller.stamp("POST", payment, NO_BODY, inbound,
                List.of(received), many.subList(150, 300)));

        assertEquals(0, signed.get(), "nothing is signed");
        assertEquals(List.of(received, Influence.block(List.of(), List.of())),
                caller.stamp("POST", payment, NO_BODY, inbound, List.of(received), List.of()).blocks(),
                "a call within the limit is stamped");
    }

    /**
     * Blocks forwarded are one per stamp of the inbound chain (spec wire.md, Blocks), so a list of another length is
     * refused before anything is signed, rather than sent to a next hop that would refuse it at check 9a.
     */
    @Test
    void inboundBlocksOfAnotherLengthThanTheChainAreRefusedBeforeSigning() {
        List<Stamp> inbound = gatewayStamper().next(null, "orders", "b", Block.EMPTY, policy.bundles().get("gateway"))
                .chain();
        AtomicInteger signed = new AtomicInteger();
        HttpCaller caller = HttpCaller.builder("orders", countingOrdersStamper(signed)).extensions(ACTS_ON_INFLUENCE)
                .build();
        URI payment = URI.create("http://payment:8080/pay");

        assertThrows(IllegalArgumentException.class, () -> caller.stamp("POST", payment, NO_BODY, inbound,
                List.of(Block.EMPTY, Block.EMPTY), List.of()));
        assertThrows(IllegalArgumentException.class, () -> caller.stamp("POST", payment, NO_BODY, inbound,
                List.of(), List.of()));

        assertEquals(0, signed.get(), "nothing is signed");
        assertEquals(2, caller.stamp("POST", payment, NO_BODY, inbound, List.of(Block.EMPTY), List.of()).blocks()
                .size(), "one block per stamp is forwarded, then the caller's own");
        assertEquals(1, signed.get());
    }

    /** Blocks given with no inbound chain belong to no stamp, so they are refused rather than silently left out. */
    @Test
    void inboundBlocksWithNoInboundChainAreRefusedBeforeSigning() {
        AtomicInteger signed = new AtomicInteger();
        Stamper counting = new Stamper("gateway", "gw-1", gateway, true, () -> "rid-1", () -> {
            signed.incrementAndGet();
            return 1000L;
        });
        HttpCaller caller = HttpCaller.builder("gateway", counting).extensions(ACTS_ON_INFLUENCE).build();

        assertThrows(IllegalArgumentException.class, () -> caller.stamp("POST", ORDERS, NO_BODY, null,
                List.of(Block.EMPTY), List.of()));

        assertEquals(0, signed.get(), "nothing is signed");
        assertEquals(1, caller.stamp("POST", ORDERS, NO_BODY, null, null, List.of()).blocks().size(),
                "with neither, the call carries its own block alone");
        assertEquals(1, signed.get());
    }

    /** Orders' stamper, counting each stamp it signs by the clock reads it makes, one per stamp. */
    private Stamper countingOrdersStamper(AtomicInteger signed) {
        return new Stamper("orders", "ord-1", orders, false, () -> "x", () -> {
            signed.incrementAndGet();
            return 2000L;
        });
    }

    /** A caller states its extension settings once, so a builder given others beside a verifier refuses. */
    @Test
    void builderSettingsThatDifferFromTheVerifiersAreRefused() {
        HttpCaller.Builder differing = HttpCaller.builder("gateway", gatewayStamper()).verifier(gatewayVerifier())
                .extensions(ExtensionSettings.NONE);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, differing::build);
        assertTrue(e.getMessage().contains("verifier"), e.getMessage());

        HttpCaller same = HttpCaller.builder("gateway", gatewayStamper()).verifier(gatewayVerifier())
                .extensions(ACTS_ON_INFLUENCE).build();
        assertEquals(Set.of(Influence.NAME), same.stamp("GET", ORDERS, NO_BODY, null, null, List.of()).blocks().get(0)
                .names(), "the verifier's own settings, given again, are the same settings");
    }

    @Test
    void omitsTheProofHeaderWhenNoneIsHeldForTheRoute() {
        // gateway -> payment is not a route gateway holds a proof for.
        HttpCaller.Outbound sent = gatewayCaller().stampFromContext("POST", URI.create("http://payment:8080/pay"),
                utf8("{}"));

        assertNull(sent.headers().get(PaztportHeaders.PROOF));
        assertEquals("", chainOf(sent.headers()).get(0).proof(), "no proof sent, so the stamp commits to none");
    }

    @Test
    void bindsTheRawPathAndQueryAsSent() {
        HttpCaller.Outbound sent = gatewayCaller().stampFromContext("GET",
                URI.create("http://search:8080/search?q=caf%C3%A9%20x"), NO_BODY);

        Stamp stamp = chainOf(sent.headers()).get(0);
        assertEquals("search", stamp.rcv());
        assertEquals(RequestBinding.compute("GET", "/search?q=caf%C3%A9%20x", NO_BODY), stamp.bind());
    }

    // --- Naming the receiver ---

    @Test
    void aMappedHostIsStampedForItsPolicyName() {
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway"))
                .receivers(Map.of("orders-internal", "orders")).build();

        HttpCaller.Outbound sent = caller.stampFromContext("GET", URI.create("https://orders-internal/x"), NO_BODY);

        assertEquals("orders", sent.sent().chain().get(0).rcv());
        assertEquals("orders", sent.receiver());
    }

    @Test
    void withNoMappingTheHostIsTheName() {
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper()).build();

        HttpCaller.Outbound sent = caller.stampFromContext("GET", URI.create("https://orders-internal/x"), NO_BODY);

        assertEquals("orders-internal", sent.sent().chain().get(0).rcv());
    }

    @Test
    void aMappedHostIsMatchedIgnoringCaseAndAHostNotListedIsItsOwnName() {
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper())
                .receivers(Map.of("Orders-Internal", "orders")).build();

        assertEquals("orders", caller.receiver(URI.create("https://ORDERS-internal:8443/x")));
        assertEquals("orders", caller.receiver(URI.create("https://orders-internal/x")));
        assertEquals("search", caller.receiver(URI.create("https://Search/x")), "an unlisted host, lower-cased");
        assertNull(caller.receiver(URI.create("file:/x")), "no host, no name");
    }

    @Test
    void anUnmappedHostIsNamedInLowerCase() {
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper()).build();

        HttpCaller.Outbound sent = caller.stampFromContext("GET", URI.create("https://ORDERS-Internal:8443/x"),
                NO_BODY);

        assertEquals("orders-internal", sent.receiver());
        assertEquals("orders-internal", sent.sent().chain().get(0).rcv());
    }

    @Test
    void aHostWithANonAsciiCharacterHasNoNameAndIsNotStamped() {
        // A non-ASCII host (U+212A KELVIN SIGN, which a Unicode fold would turn into 'k') gets no name through URI,
        // and the call is refused with the stated message instead of reaching the "kafka" mapping.
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper())
                .receivers(Map.of("kafka", "events")).build();
        URI kelvin = URI.create("https://\u212Aafka/x");

        assertNull(caller.receiver(kelvin));
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> caller.stampFromContext("GET", kelvin, NO_BODY));
        assertEquals("the host of a call has no receiver name", refused.getMessage());
    }

    @Test
    void aMappingKeyedByANonAsciiHostIsRefusedWithoutNamingIt() {
        HttpCaller.Builder builder = HttpCaller.builder("gateway", gatewayStamper());

        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                () -> builder.receivers(Map.of("\u212Aafka", "events")));
        assertEquals("a receiver's host must be ASCII", refused.getMessage());
    }

    // The policy name is the response's target too: the nonce key, the service that must attest, and the src.
    @Test
    void aMappedReceiverIsTheResponsesTarget() {
        ContentLabel web = ContentLabel.fresh(InfluenceClass.THIRD_PARTY, null);
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway"))
                .verifier(gatewayVerifier()).receivers(Map.of("orders-internal", "orders")).build();
        HttpCaller.Outbound sent = caller.stampFromContext("GET", URI.create("https://orders-internal/orders"),
                NO_BODY);

        HttpCaller.Received received = caller.check(sent, 200, attestation(sent, "hello", List.of(web)),
                utf8("hello"));

        assertEquals(ReasonCode.OK, received.check().result().reason());
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.THIRD_PARTY, "http:orders",
                HttpWire.resultHash(200, utf8("hello")), web.cid(), null)), received.influence());
    }

    // Nothing but case is normalised: the README's keys for these hosts rest on it.
    @Test
    void aHostIsMatchedAsTheUriGivesIt() {
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper())
                .receivers(Map.of("[::1]", "orders", "::2", "payment", "search", "search")).build();

        assertEquals("orders", caller.receiver(URI.create("http://[::1]:8080/x")), "an IPv6 host keeps its brackets");
        assertEquals("[::2]", caller.receiver(URI.create("http://[::2]:8080/x")), "so a key without them misses");
        assertEquals("search.", caller.receiver(URI.create("http://search.:8080/x")), "a trailing dot is kept");
    }

    @Test
    void aBlankOrTwiceListedMappingOrAnOperationIsRefused() {
        HttpCaller.Builder builder = HttpCaller.builder("gateway", gatewayStamper());

        assertThrows(IllegalArgumentException.class, () -> builder.receivers(Map.of("orders-internal", " ")));
        assertThrows(IllegalArgumentException.class, () -> builder.receivers(Map.of("", "orders")));
        // A receivers map names services: a caller names an operation only from the receiver's table.
        for (String name : List.of(".", "..", "orders/x", "orders\\x", "orders|x", "orders#createOrder")) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> builder.receivers(Map.of("orders-internal", name)), name);
            assertTrue(refused.getMessage().contains("route node"), refused.getMessage());
            assertTrue(name.length() < 3 || !refused.getMessage().contains(name), "the rule is named, not the value");
        }
        Map<String, String> twice = new TreeMap<>(Map.of("orders-internal", "orders", "ORDERS-INTERNAL", "payment"));
        assertThrows(IllegalArgumentException.class, () -> builder.receivers(twice));
    }

    @Test
    void aNullMappingIsRefusedByName() {
        HttpCaller.Builder builder = HttpCaller.builder("gateway", gatewayStamper());

        NullPointerException e = assertThrows(NullPointerException.class, () -> builder.receivers(null));
        assertEquals("receivers", e.getMessage());
    }

    // --- Operations ---

    private static final OperationTable ORDERS_TABLE = new OperationTable("orders", List.of(
            new OperationTable.Operation("getOrder", "GET", "/orders/{}"),
            new OperationTable.Operation("findOrders", "GET", "/orders")));

    private final PolicyBuilder.Result opsPolicy = PolicyBuilder.build(
            List.of(List.of("gateway", "orders#getOrder"), List.of("gateway", "orders#findOrders"),
                    List.of("gateway", "payment")), 4, NOT_AFTER, SigningKey.generate());

    private HttpCaller.Builder gatewayOpsCaller() {
        return HttpCaller.builder("gateway", gatewayStamper()).bundle(opsPolicy.bundles().get("gateway"));
    }

    /** What gateway uses to check responses under the operations policy. */
    private Verifier gatewayOpsVerifier() {
        long notAfter = opsPolicy.signedRoot().notAfter();
        return new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", gateway.verifyKey(), "orders",
                        orders.verifyKey())), notAfter)),
                List.of(new PinnedRoot(opsPolicy.signedRoot().rootBytes(), opsPolicy.signedRoot().rootId(),
                        notAfter)),
                notAfter, Set.of("gateway"), "",
                new InMemoryNonceCache(), () -> 2500L, 5000, 5000, ExtensionSettings.NONE));
    }

    @Test
    void namesTheOperationFromTheReceiversTable() {
        HttpCaller caller = gatewayOpsCaller().operations(List.of(ORDERS_TABLE)).build();
        URI uri = URI.create("https://orders:8080/orders/123");

        HttpCaller.Outbound outside = caller.stamp("GET", uri, NO_BODY, null, null, List.of());
        HttpCaller.Outbound inside;
        try (RequestContext.Scope scope = RequestContext.open()) {
            inside = caller.stampFromContext("GET", uri, NO_BODY);
        }

        for (HttpCaller.Outbound sent : List.of(outside, inside)) {
            assertEquals("orders#getOrder", chainOf(sent.headers()).get(0).rcv());
            assertNotNull(sent.sent().proof(), "a proof was attached");
            assertTrue(sent.sent().proof().verify("gateway/orders#getOrder", opsPolicy.signedRoot().rootBytes()),
                    "it is the proof for gateway/orders#getOrder");
            assertEquals("orders", sent.receiver());
        }
    }

    @Test
    void namesAnOperationByItsQuery() {
        OperationTable payment = new OperationTable("payment", List.of(
                new OperationTable.Operation("charge", "POST", "/charge"),
                new OperationTable.Operation("refund", "POST", "/charge",
                        new OperationTable.Condition("mode", "refund"))));
        PolicyBuilder.Result policy = PolicyBuilder.build(
                List.of(List.of("gateway", "payment#charge"), List.of("gateway", "payment#refund")), 4, NOT_AFTER,
                SigningKey.generate());
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway"))
                .operations(List.of(payment)).build();

        HttpCaller.Outbound refund = caller.stamp("POST", URI.create("https://payment/charge?mode=refund"), NO_BODY,
                null, null, List.of());
        HttpCaller.Outbound charge = caller.stamp("POST", URI.create("https://payment/charge"), NO_BODY, null,
                null, List.of());

        assertEquals("payment#refund", chainOf(refund.headers()).get(0).rcv());
        assertEquals("payment#charge", chainOf(charge.headers()).get(0).rcv());
    }

    @Test
    void refusesACallNoOperationMatches() {
        HttpCaller caller = gatewayOpsCaller().operations(List.of(ORDERS_TABLE)).build();

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> caller.stamp("DELETE",
                URI.create("https://orders:8080/orders/123"), NO_BODY, null, null, List.of()));

        assertTrue(e.getMessage().contains("orders"), e.getMessage());
        assertTrue(e.getMessage().contains("DELETE"), e.getMessage());
        assertTrue(!e.getMessage().contains("/orders/123"), e.getMessage());
        assertTrue(e.getMessage().endsWith("; nothing is sent"), e.getMessage());
    }

    @Test
    void matchesThePathWithoutTheQuery() {
        HttpCaller caller = gatewayOpsCaller().operations(List.of(ORDERS_TABLE)).build();
        URI uri = URI.create("https://orders:8080/orders?email=a");

        HttpCaller.Outbound sent = caller.stamp("GET", uri, NO_BODY, null, null, List.of());

        Stamp stamp = chainOf(sent.headers()).get(0);
        assertEquals("orders#findOrders", stamp.rcv());
        assertEquals(RequestBinding.compute("GET", "/orders?email=a", NO_BODY), stamp.bind());
    }

    @Test
    void callerWithoutATableNamesTheService() {
        HttpCaller caller = gatewayOpsCaller().build();

        HttpCaller.Outbound sent = caller.stamp("GET", URI.create("https://payment:8080/pay"), NO_BODY, null,
                null, List.of());

        assertEquals("payment", chainOf(sent.headers()).get(0).rcv());
    }

    @Test
    void twoTablesForOneServiceAreRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> gatewayOpsCaller().operations(List.of(ORDERS_TABLE, ORDERS_TABLE)));
    }

    @Test
    void responseAfterAnOperationUsesTheBareTarget() {
        HttpCaller caller = gatewayOpsCaller().operations(List.of(ORDERS_TABLE)).verifier(gatewayOpsVerifier())
                .build();
        URI uri = URI.create("https://orders:8080/orders/123");
        HttpCaller.Outbound attested = caller.stamp("GET", uri, NO_BODY, null, null, List.of());
        HttpCaller.Outbound bare = caller.stamp("GET", uri, NO_BODY, null, null, List.of());

        HttpCaller.Received good = caller.check(attested, 200, attestation(attested, "hello", List.of()),
                utf8("hello"));
        HttpCaller.Received unattested = caller.check(bare, 200, null, utf8("hello"));

        assertTrue(good.check().result().ok(), good.check().result().reason().name());
        assertEquals("http:orders", good.influence().get(0).src());
        assertEquals("http:orders", unattested.influence().get(0).src());
    }

    // --- Keyed operations ---

    /** Orders' table: {@code reserve} keyed by its item segment. */
    private static final OperationTable ORDERS_KEYED = new OperationTable("orders", List.of(
            new OperationTable.Operation("reserve", "POST", "/items/{}/reserve", null,
                    OperationTable.Key.segment(1))));

    private final PolicyBuilder.Result keysPolicy = PolicyBuilder.build(
            List.of(List.of("gateway", "orders#reserve"), List.of("gateway", "orders")), 4, NOT_AFTER,
            SigningKey.generate());

    /** A nonce cache that remembers, in order, every key it is asked about. */
    private static final class Recording implements NonceCache {
        final List<String> asked = new ArrayList<>();
        private final InMemoryNonceCache cache = new InMemoryNonceCache();

        @Override
        public boolean seenBefore(String key, long now) {
            asked.add(key);
            return cache.seenBefore(key, now);
        }

        @Override
        public long ttlMs() {
            return cache.ttlMs();
        }
    }

    /** Gateway's caller under the keys policy, checking responses with {@code nonces}. */
    private HttpCaller.Builder gatewayKeysCaller(Stamper stamper, NonceCache nonces) {
        long notAfter = keysPolicy.signedRoot().notAfter();
        Verifier verifier = new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", gateway.verifyKey(), "orders",
                        orders.verifyKey())), notAfter)),
                List.of(new PinnedRoot(keysPolicy.signedRoot().rootBytes(), keysPolicy.signedRoot().rootId(),
                        notAfter)),
                notAfter, Set.of("gateway"), "", nonces, () -> 2500L, 5000, 5000, ExtensionSettings.NONE));
        return HttpCaller.builder("gateway", stamper).bundle(keysPolicy.bundles().get("gateway")).verifier(verifier);
    }

    @Test
    void keyedCallCarriesKey() {
        Recording nonces = new Recording();
        HttpCaller caller = gatewayKeysCaller(gatewayStamper(), nonces).operations(List.of(ORDERS_KEYED)).build();

        HttpCaller.Outbound sent = caller.stamp("POST", URI.create("https://orders/items/A1/reserve"), NO_BODY, null,
                null, List.of());
        HttpCaller.Received received = caller.check(sent, 200, attestation(sent, "held", List.of()), utf8("held"));

        assertEquals("A1", sent.key());
        assertEquals("orders#reserve", chainOf(sent.headers()).get(0).rcv());
        assertEquals(ReasonCode.OK, received.check().result().reason());
        assertEquals(List.of("[\"rid-1\",\"orders#reserve\",\"A1\",\"resp\"]"), nonces.asked);
    }

    @Test
    void keyedCallWithoutValueIsRefused() {
        AtomicInteger signed = new AtomicInteger();
        Stamper counting = new Stamper("gateway", "gw-1", gateway, true, () -> "rid-1",
                () -> {
                    signed.incrementAndGet();
                    return 1000L;
                });
        HttpCaller caller = gatewayKeysCaller(counting, new InMemoryNonceCache()).operations(List.of(ORDERS_KEYED))
                .build();

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> caller.stamp("POST",
                URI.create("https://orders/items/%41/reserve"), NO_BODY, null, null, List.of()));

        assertEquals(0, signed.get(), "nothing is signed");
        assertTrue(e.getMessage().contains("orders#reserve"), e.getMessage());
        assertTrue(!e.getMessage().contains("/items"), e.getMessage());
        assertTrue(!e.getMessage().contains("%41"), e.getMessage());
        assertTrue(e.getMessage().endsWith("; nothing is sent"), e.getMessage());
    }

    @Test
    void bareCallerKeepsOncePerTree() {
        Recording nonces = new Recording();
        HttpCaller caller = gatewayKeysCaller(gatewayStamper(), nonces).build();

        HttpCaller.Outbound sent = caller.stamp("POST", URI.create("https://orders/items/A1/reserve"), NO_BODY, null,
                null, List.of());
        HttpCaller.Received received = caller.check(sent, 200, attestation(sent, "held", List.of()), utf8("held"));

        assertNull(sent.key());
        assertEquals("orders", chainOf(sent.headers()).get(0).rcv());
        assertEquals(ReasonCode.OK, received.check().result().reason());
        assertEquals(List.of("[\"rid-1\",\"orders\",\"resp\"]"), nonces.asked);
    }

    // --- Responses ---

    /** The HTTP rule (spec influence.md, Content labels): one entry per label of a response that verifies. */
    @Test
    void aVerifiedResponseWithLabelsAddsOneEntryPerLabel() {
        ContentLabel mine = ContentLabel.fresh(InfluenceClass.PRIVATE, "alice");
        ContentLabel web = ContentLabel.fresh(InfluenceClass.THIRD_PARTY, null);
        HttpCaller caller = verifyingCaller();
        List<InfluenceEntry> recorded;
        HttpWire.ResponseCheck check;
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = caller.stampFromContext("GET", ORDERS, NO_BODY);
            check = caller.recordToContext(sent, 200, attestation(sent, "hello", List.of(mine, web)),
                    utf8("hello")).check();
            recorded = RequestContext.added();
        }

        String hash = HttpWire.resultHash(200, utf8("hello"));
        assertTrue(check.result().ok());
        assertEquals(new HandOver.StampItems("orders", List.of(mine.toJson(), web.toJson())),
                check.response(Influence.NAME), "the labels verified");
        assertEquals(List.of(
                new InfluenceEntry(InfluenceClass.PRIVATE, "http:orders", hash, mine.cid(), "alice"),
                new InfluenceEntry(InfluenceClass.THIRD_PARTY, "http:orders", hash, web.cid(), null)), recorded);
        assertEquals(List.of(), RequestContext.added(), "closing the scope drops what it recorded");
    }

    @Test
    void aVerifiedResponseThatNamesInfluenceWithNoLabelAddsNothing() {
        HttpCaller.Received received;
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller caller = verifyingCaller();
            HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());
            received = caller.check(sent, 200, attestation(sent, "hello", List.of()), utf8("hello"));
        }

        assertEquals(ReasonCode.OK, received.check().result().reason());
        assertEquals(List.of(), received.influence());
        assertFalse(received.refused());
    }

    @Test
    void aSilentResponseAddsOneLocalUntrusted() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        HttpCaller.Received received = caller.check(sent, 200, respondWith(sent, "hello", Block.EMPTY),
                utf8("hello"));

        assertEquals(ReasonCode.OK, received.check().result().reason());
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(200, utf8("hello")), null, null)), received.influence());
        assertFalse(received.refused());
    }

    // A label beside an entry is not a label the rule reads, so it is not believed at all.
    @Test
    void aResponseWithALabelAndAnEntryAddsOneLocalUntrusted() {
        ContentLabel mine = ContentLabel.fresh(InfluenceClass.PRIVATE, "alice");
        Block block = Block.of(Map.of(Influence.NAME, List.of(mine.toJson(), MINE.toJson())), List.of(Influence.NAME));
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        HttpCaller.Received received = caller.check(sent, 200, respondWith(sent, "hello", block), utf8("hello"));

        assertEquals(ReasonCode.OK, received.check().result().reason());
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(200, utf8("hello")), null, null)), received.influence());
        assertFalse(received.refused());
    }

    // The interceptor reads what the caller refuses from the record's own answer, not from a reason it restates.
    @Test
    void recordToContextGivesWhatCheckGives() {
        HttpCaller blind = HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway"))
                .verifier(gatewayVerifier(ExtensionSettings.NONE)).build();
        ContentLabel label = ContentLabel.fresh(InfluenceClass.PRIVATE, "alice");
        HttpCaller.Received refused;
        List<InfluenceEntry> refusedEntries;
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = blind.stampFromContext("GET", ORDERS, NO_BODY);
            refused = blind.recordToContext(sent, 200, attestation(sent, "hello", List.of(label)), utf8("hello"));
            refusedEntries = RequestContext.added();
        }
        String hash = HttpWire.resultHash(200, utf8("hello"));
        InfluenceEntry untrusted = new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders", hash, null, null);
        assertTrue(refused.refused());
        assertEquals(ReasonCode.EXTENSION_REQUIRED, refused.check().result().reason());
        assertEquals(List.of(untrusted), refusedEntries, "the one local-untrusted entry is recorded");

        HttpCaller acting = verifyingCaller();
        HttpCaller.Received accepted;
        List<InfluenceEntry> acceptedEntries;
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = acting.stampFromContext("GET", ORDERS, NO_BODY);
            accepted = acting.recordToContext(sent, 200, attestation(sent, "hello", List.of(label)), utf8("hello"));
            acceptedEntries = RequestContext.added();
        }
        assertFalse(accepted.refused());
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.PRIVATE, "http:orders", hash, label.cid(), "alice")),
                acceptedEntries, "the label's entry is recorded");
    }

    // A caller that does not act on influence cannot read the labels, and the response says it requires them.
    @Test
    void aResponseRefusedAtCheck9cIsRefusedAndAddsOneLocalUntrusted() {
        HttpCaller caller = HttpCaller.builder("gateway", gatewayStamper()).bundle(policy.bundles().get("gateway"))
                .verifier(gatewayVerifier(ExtensionSettings.NONE)).build();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());
        String header = attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.PRIVATE, "alice")));

        HttpCaller.Received received = caller.check(sent, 200, header, utf8("hello"));

        assertEquals(ReasonCode.EXTENSION_REQUIRED, received.check().result().reason());
        assertTrue(received.refused());
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(200, utf8("hello")), null, null)), received.influence());
    }

    @Test
    void aRefusal403AddsOneLocalUntrusted() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        HttpCaller.Received received = caller.check(sent, 403, null, utf8("{\"reason\":\"REPLAY\"}"));

        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(403, utf8("{\"reason\":\"REPLAY\"}")), null, null)), received.influence());
        assertFalse(received.refused(), "no attestation is not a refused extension");
    }

    @Test
    void anUnattestedResponseAddsOneLocalUntrusted() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        HttpCaller.Received received = caller.check(sent, 200, null, utf8("hello"));

        assertEquals(ReasonCode.CHAIN_MISSING, received.check().result().reason());
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(200, utf8("hello")), null, null)), received.influence());
        assertFalse(received.refused());
    }

    @Test
    void aCallerWithNoVerifierAddsOneLocalUntrusted() {
        HttpCaller caller = gatewayCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        HttpCaller.Received received = caller.check(sent, 200,
                attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.PUBLIC, null))), utf8("hello"));

        assertNull(received.check());
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(200, utf8("hello")), null, null)), received.influence());
        assertFalse(received.refused());
    }

    @Test
    void theResponsesTraceLineNamesTheClassesItAdded() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        caller.check(sent, 200, attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.PRIVATE, "alice"),
                ContentLabel.fresh(InfluenceClass.THIRD_PARTY, null), ContentLabel.fresh(InfluenceClass.PRIVATE,
                        "bob"))), utf8("hello"));

        assertEquals(List.of("PAZTPORT_TRACE response rid=rid-1 from=orders reason=OK receiver=gateway ✓"
                + " labels=private,third-party"), traceLines());
    }

    // The fallback entry of a response that was not believed has no label behind it, so it names no class.
    @Test
    void aSilentOrFailedResponsesTraceLineNamesNoLabels() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound silent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());
        caller.check(silent, 200, respondWith(silent, "hello", Block.EMPTY), utf8("hello"));
        HttpCaller.Outbound failed = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());
        caller.check(failed, 502, null, utf8("bad gateway"));

        assertEquals(List.of(
                "PAZTPORT_TRACE response rid=rid-1 from=orders reason=OK receiver=gateway ✓ labels=-",
                "PAZTPORT_TRACE response rid=rid-1 from=orders reason=CHAIN_MISSING receiver=gateway ✗"
                        + " labels=-"), traceLines());
    }

    // A responder's own local-untrusted label is a label, so its class is named, unlike the fallback entry.
    @Test
    void aLabelledLocalUntrustedResponsesTraceLineNamesIt() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        HttpCaller.Received received = caller.check(sent, 200,
                attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.LOCAL_UNTRUSTED, null))),
                utf8("hello"));

        assertEquals(InfluenceClass.LOCAL_UNTRUSTED, received.influence().get(0).cls());
        assertEquals(List.of("PAZTPORT_TRACE response rid=rid-1 from=orders reason=OK receiver=gateway ✓"
                + " labels=local-untrusted"), traceLines());
    }

    /**
     * A response's labels reach the write rule. The scope has read third-party content; a response labels its answer
     * private to alice; a guarded public write to bob must then be denied, which the owner-aware rule needs the label
     * for. Run through the real verifier and caller with a hand-built responder (a receiver cannot be wired into this
     * test's scope), so this is the caller half of the case.
     */
    @Test
    void aPrivateLabelOfAnotherOwnerReachesTheWriteRule() {
        ContentLabel alices = ContentLabel.fresh(InfluenceClass.PRIVATE, "alice");
        HttpCaller caller = verifyingCaller();
        ReasonCode toBob;
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.actOn(ACTS_ON_INFLUENCE);
            RequestContext.addInfluence(WEB);
            HttpCaller.Outbound sent = caller.stampFromContext("GET", ORDERS, NO_BODY);
            caller.recordToContext(sent, 200, attestation(sent, "hello", List.of(alices)), utf8("hello"));
            toBob = new PublicWrites("mailer").decide("bob");
        }

        assertEquals(ReasonCode.INFLUENCE_DENIED, toBob);
    }

    @Test
    void aResponseThatFailsItsAttestationIsOneUntrustedEntry() {
        HttpCaller caller = verifyingCaller();
        List<InfluenceEntry> recorded;
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = caller.stampFromContext("GET", ORDERS, NO_BODY);
            caller.recordToContext(sent, 200,
                    attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.PRIVATE, "alice"))),
                    utf8("hellx"));
            recorded = RequestContext.added();
        }

        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(200, utf8("hellx")), null, null)),
                recorded, "labels the stamp does not commit to are not believed");
        assertEquals(List.of(
                "PAZTPORT_TRACE response rid=rid-1 from=orders reason=BINDING_MISMATCH receiver=gateway ✗ labels=-"),
                traceLines());
    }

    @Test
    void anUnattestedErrorIsOneUntrustedEntry() {
        HttpCaller caller = verifyingCaller();
        List<InfluenceEntry> recorded;
        try (RequestContext.Scope scope = RequestContext.open()) {
            caller.recordToContext(caller.stampFromContext("GET", ORDERS, NO_BODY), 500, null, utf8("boom"));
            recorded = RequestContext.added();
        }

        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(500, utf8("boom")), null, null)),
                recorded);
        assertEquals(List.of(
                "PAZTPORT_TRACE response rid=rid-1 from=orders reason=CHAIN_MISSING receiver=gateway ✗ labels=-"),
                traceLines());
    }

    @Test
    void withoutAVerifierEveryResponseIsOneUntrustedEntry() {
        HttpCaller caller = gatewayCaller();
        List<InfluenceEntry> recorded;
        HttpWire.ResponseCheck check;
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = caller.stampFromContext("GET", ORDERS, NO_BODY);
            check = caller.recordToContext(sent, 200,
                    attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.PUBLIC, null))),
                    utf8("hello")).check();
            recorded = RequestContext.added();
        }

        assertNull(check, "nothing was checked");
        assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                HttpWire.resultHash(200, utf8("hello")), null, null)),
                recorded, "an attestation nobody checked counts for nothing");
        assertEquals(List.of("PAZTPORT_TRACE response rid=rid-1 from=orders reason=- receiver=gateway ✗ labels=-"),
                traceLines());
    }

    @Test
    void outsideAScopeNothingIsRecordedOrCarried() {
        // A scheduled job or a startup runner: no request, so no scope, on a thread that is reused.
        AtomicInteger rids = new AtomicInteger();
        Stamper stamper = new Stamper("gateway", "gw-1", gateway, true,
                () -> "rid-" + rids.incrementAndGet(), () -> 1000L);
        HttpCaller caller = HttpCaller.builder("gateway", stamper).bundle(policy.bundles().get("gateway"))
                .verifier(gatewayVerifier()).build();
        RequestContext.addInfluence(MINE); // written by unscoped code; must not be signed either

        for (int i = 0; i < 2; i++) {
            HttpCaller.Outbound sent = caller.stampFromContext("GET", ORDERS, NO_BODY);
            Block nothingAdded = Influence.block(List.of(), List.of());
            assertEquals(List.of(nothingAdded), blocksOf(sent.headers()));
            assertEquals(nothingAdded.commit(), chainOf(sent.headers()).get(0).ext());
            caller.recordToContext(sent, 200,
                    attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.PRIVATE, "alice"))),
                    utf8("hello"));
        }

        assertEquals(List.of(MINE), RequestContext.added(), "neither response was recorded");
        assertEquals(2, traceLines().size());
        assertTrue(traceLines().stream().allMatch(l -> l.contains(" reason=OK ")),
                "both verified, so there was something to leak: " + traceLines());
    }

    // The function answers what a response contributes and leaves recording it to the binding.
    @Test
    void checkAnswersTheEntriesAndRecordsNothing() {
        HttpCaller caller = verifyingCaller();
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = caller.stampFromContext("GET", ORDERS, NO_BODY);

            HttpCaller.Received received = caller.check(sent, 502, null, utf8("bad gateway"));

            assertEquals(ReasonCode.CHAIN_MISSING, received.check().result().reason());
            assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                    HttpWire.resultHash(502, utf8("bad gateway")), null, null)), received.influence());
            assertEquals(List.of(), RequestContext.added(), "nothing is recorded by the function");
        }
    }

    // --- The two layers do not mix ---

    // Inside a scope the binding cannot tell whose work a call the function stamped was, so it refuses it rather
    // than drop what its response adds, before the check, which leaves the response's nonce for check to take.
    @Test
    void aCallNotStampedFromTheContextIsRefusedInsideAScope() {
        ContentLabel web = ContentLabel.fresh(InfluenceClass.THIRD_PARTY, null);
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound early = caller.stampFromContext("GET", ORDERS, NO_BODY); // before the scope opened
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());
            String attested = attestation(sent, "hello", List.of(web));

            IllegalStateException e = assertThrows(IllegalStateException.class,
                    () -> caller.recordToContext(sent, 200, attested, utf8("hello")));
            assertThrows(IllegalStateException.class,
                    () -> caller.recordToContext(early, 500, null, utf8("boom")));

            assertTrue(e.getMessage().contains("not stamped from the request's context"), e.getMessage());
            assertTrue(e.getMessage().contains("check"), e.getMessage());
            assertEquals(List.of(), traceLines(), "refused before anything is checked or logged");
            assertEquals(List.of(), RequestContext.added(), "nor recorded");
            assertEquals(ReasonCode.OK, caller.check(sent, 200, attested, utf8("hello")).check().result().reason(),
                    "the response's nonce is still unspent");
        }
    }

    @Test
    void aCallStampedFromTheContextIsRecordedToIt() {
        HttpCaller caller = verifyingCaller();
        try (RequestContext.Scope scope = RequestContext.open()) {
            HttpCaller.Outbound sent = caller.stampFromContext("GET", ORDERS, NO_BODY);

            assertDoesNotThrow(() -> caller.recordToContext(sent, 502, null, utf8("bad gateway")));

            assertEquals(List.of(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:orders",
                    HttpWire.resultHash(502, utf8("bad gateway")), null, null)), RequestContext.added());
        }
    }

    // The call's scope is the request it was made for: once that has closed, what its response adds belongs to no
    // request, and recording it would leak it to this thread's next unit of work or credit it to a later request.
    @Test
    void aCallStampedInAScopeThatHasClosedIsRefusedOutsideAnyScope() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent;
        String attested;
        try (RequestContext.Scope a = RequestContext.open()) {
            sent = caller.stampFromContext("GET", ORDERS, NO_BODY);
            attested = attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.THIRD_PARTY, null)));
        }

        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> caller.recordToContext(sent, 200, attested, utf8("hello")));

        assertTrue(e.getMessage().contains("scope that has ended"), e.getMessage());
        assertEquals(List.of(), traceLines(), "refused before anything is checked or logged");
        assertEquals(List.of(), RequestContext.added(), "nor recorded to the thread outside any scope");
        assertEquals(ReasonCode.OK, caller.check(sent, 200, attested, utf8("hello")).check().result().reason(),
                "the response's nonce is still unspent");
    }

    @Test
    void aCallStampedInAScopeThatHasClosedIsRefusedInALaterScope() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent;
        String attested;
        try (RequestContext.Scope a = RequestContext.open()) {
            sent = caller.stampFromContext("GET", ORDERS, NO_BODY);
            attested = attestation(sent, "hello", List.of(ContentLabel.fresh(InfluenceClass.THIRD_PARTY, null)));
        }
        try (RequestContext.Scope b = RequestContext.open()) {
            IllegalStateException e = assertThrows(IllegalStateException.class,
                    () -> caller.recordToContext(sent, 200, attested, utf8("hello")));

            assertTrue(e.getMessage().contains("scope that has ended"), e.getMessage());
            assertEquals(List.of(), traceLines(), "refused before anything is checked or logged");
            assertEquals(List.of(), RequestContext.added(), "nor credited to the later scope");
            assertEquals(ReasonCode.OK, caller.check(sent, 200, attested, utf8("hello")).check().result().reason(),
                    "the response's nonce is still unspent");
        }
    }

    @Test
    void outsideAScopeACallTheFunctionStampedIsCheckedAndNotRecorded() {
        HttpCaller caller = verifyingCaller();
        HttpCaller.Outbound sent = caller.stamp("GET", ORDERS, NO_BODY, null, null, List.of());

        HttpWire.ResponseCheck check = assertDoesNotThrow(
                () -> caller.recordToContext(sent, 502, null, utf8("bad gateway"))).check();

        assertEquals(ReasonCode.CHAIN_MISSING, check.result().reason());
        assertEquals(List.of(), RequestContext.added());
        assertEquals(List.of(
                "PAZTPORT_TRACE response rid=rid-1 from=orders reason=CHAIN_MISSING receiver=gateway ✗ labels=-"),
                traceLines());
    }

    // --- What is sent is what is bound ---

    @Test
    void anEmptyRawPathIsBoundAsASlash() {
        HttpCaller caller = gatewayCaller();
        assertEquals(RequestBinding.compute("GET", "/", NO_BODY),
                caller.stampFromContext("GET", URI.create("http://search"), NO_BODY).sent().chain().get(0).bind());
        assertEquals(RequestBinding.compute("GET", "/?q=1", NO_BODY),
                caller.stampFromContext("GET", URI.create("http://search?q=1"), NO_BODY).sent().chain().get(0)
                        .bind());
        assertEquals(RequestBinding.compute("GET", "/", NO_BODY),
                caller.stampFromContext("GET", URI.create("http://search/"), NO_BODY).sent().chain().get(0).bind());
    }

    @Test
    void theClientSendsASlashForAnEmptyPathSoThatIsWhatIsBound() throws Exception {
        // RFC 9112 section 3.2.1: a request line's target is never empty; a client sends "/" for an empty path.
        // The receiver below recomputes the binding from the request line it actually got.
        List<String> targets = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            targets.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath()
                    + (exchange.getRequestURI().getRawQuery() == null ? ""
                            : "?" + exchange.getRequestURI().getRawQuery()));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        server.start();
        try (HttpClient client = HttpClient.newHttpClient()) {
            String base = "http://localhost:" + server.getAddress().getPort();
            for (String suffix : List.of("", "?q=1")) {
                URI uri = URI.create(base + suffix);
                HttpCaller.Outbound sent = gatewayCaller().stampFromContext("GET", uri, NO_BODY);
                client.send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.discarding());
                String line = targets.get(targets.size() - 1);
                String target = line.substring(line.indexOf(' ') + 1);
                assertEquals("/" + suffix, target);
                assertEquals(RequestBinding.compute("GET", target, NO_BODY), sent.sent().chain().get(0).bind());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aNullOrEmptyMethodIsRefusedBeforeAnythingIsSigned() {
        HttpCaller caller = gatewayCaller();
        URI uri = URI.create("http://search/x");
        assertThrows(IllegalArgumentException.class, () -> caller.stamp(null, uri, NO_BODY, null, null, List.of()));
        assertThrows(IllegalArgumentException.class, () -> caller.stamp("", uri, NO_BODY, null, null, List.of()));
        assertThrows(IllegalArgumentException.class, () -> caller.stampFromContext(null, uri, NO_BODY));
        assertThrows(IllegalArgumentException.class, () -> caller.stampFromContext("", uri, NO_BODY));
    }
}
