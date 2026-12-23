// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.event.AttestationEvent;
import org.paztport.core.influence.ContentLabel;
import org.paztport.core.influence.Influence;
import org.paztport.core.influence.InfluenceClass;
import org.paztport.core.influence.InfluenceEntry;
import org.paztport.core.intent.Intent;
import org.paztport.core.intent.IntentFacts;
import org.paztport.core.internal.JsonFields;
import org.paztport.core.internal.JsonReader;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.internal.JsonWriter;
import org.paztport.core.policy.Keyring;
import org.paztport.core.policy.OperationTable;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.stamp.Bindings;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Chains;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.stamp.Stamper;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.HandOver;
import org.paztport.core.verify.InMemoryNonceCache;
import org.paztport.core.verify.NonceCache;
import org.paztport.core.verify.Peer;
import org.paztport.core.verify.PinnedKeyring;
import org.paztport.core.verify.PinnedRoot;
import org.paztport.core.verify.ReasonCode;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.core.verify.Verifier;
import org.paztport.core.verify.VerifyResult;
import org.paztport.http.event.EventPublisher;
import org.paztport.http.wire.HttpWire;
import org.paztport.http.wire.PaztportHeaders;
import org.paztport.http.wire.RequestBinding;
import org.slf4j.LoggerFactory;

/**
 * The receiver's decision on one request, with no web framework: what it refuses and with which body, what the
 * handler starts from, which events and trace lines it gives, and when and over what it attests. The servlet half
 * (the body cache, the scope around the handler, the wrapper that holds the body for {@link Accepted#attest}, the
 * async path and the control-plane skip) is the starter's, and is tested there.
 */
class HttpReceiverTest {

    /** The validity window of the fixture roots and keyrings: 2100-01-01, beyond any clock here. */
    private static final long NOT_AFTER = 4_102_444_800_000L;

    private static final long NOW = 1_000_000L;
    private static final byte[] TO_PAYMENT = "{\"amount\":100}".getBytes(StandardCharsets.UTF_8);
    private static final byte[] PAID = "paid".getBytes(StandardCharsets.UTF_8);
    private static final InfluenceEntry WEB = new InfluenceEntry(InfluenceClass.THIRD_PARTY, "web:a", "h1", null, null);
    private static final InfluenceEntry MINE = new InfluenceEntry(InfluenceClass.PRIVATE, "db:a", "h2", null, "alice");
    /** Payment's settings where it verifies: it acts on influence, so it is handed the items under it. */
    private static final ExtensionSettings ACTS_ON_INFLUENCE = ExtensionSettings.of(Set.of(Influence.NAME), null);

    private final SigningKey gateway = SigningKey.generate();
    private final SigningKey orders = SigningKey.generate();
    private final SigningKey payment = SigningKey.generate();
    private final PolicyBuilder.Result policy = PolicyBuilder.build(
            List.of(List.of("gateway", "orders", "payment"), List.of("gateway", "orders")), 4, NOT_AFTER,
            SigningKey.generate());

    private final CollectingPublisher events = new CollectingPublisher();
    private final ListAppender<ILoggingEvent> traces = new ListAppender<>();
    private final Logger traceLog = (Logger) LoggerFactory.getLogger("PAZTPORT_TRACE");
    private final ListAppender<ILoggingEvent> warnings = new ListAppender<>();
    private final Logger receiverLog = (Logger) LoggerFactory.getLogger(HttpReceiver.class);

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
    }

    @AfterEach
    void releaseReceiverLog() {
        receiverLog.detachAppender(warnings);
        receiverLog.setLevel(null);
        receiverLog.setAdditive(true);
    }

    private Verifier paymentVerifier() {
        return paymentVerifier(new InMemoryNonceCache());
    }

    private Verifier paymentVerifier(NonceCache nonces) {
        return paymentVerifier(nonces, ACTS_ON_INFLUENCE);
    }

    private Verifier paymentVerifier(NonceCache nonces, ExtensionSettings settings) {
        long notAfter = policy.signedRoot().notAfter();
        return new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", gateway.verifyKey(), "orders",
                        orders.verifyKey())), notAfter)),
                List.of(new PinnedRoot(policy.signedRoot().rootBytes(), policy.signedRoot().rootId(), notAfter)),
                notAfter, Set.of("gateway"), "",
                nonces, () -> NOW, 5000, 5000, settings));
    }

    /** A cache that cannot answer, as a shared store that is down. */
    private static final NonceCache DOWN = new NonceCache() {
        @Override
        public boolean seenBefore(String key, long now) {
            throw new IllegalStateException("store at 10.1.2.3 down");
        }

        @Override
        public long ttlMs() {
            return 10_000;
        }
    };

    /** Payment verifying requests under the mode, with no stamp key, so it never attests. */
    private HttpReceiver verifying(ReceivedRequestListener listener) {
        return HttpReceiver.builder("payment").verifier(paymentVerifier()).verifyRequests(true).publisher(events)
                .listener(listener).build();
    }

    /** A hop that neither verifies requests nor holds a verifier or a stamp key. */
    private static HttpReceiver plain() {
        return HttpReceiver.builder("payment").build();
    }

    private Stamper paymentStamper() {
        return new Stamper("payment", "pay-1", payment, false, () -> "x", () -> NOW);
    }

    /** Payment verifying requests and holding a stamp key, so it attests what it answers to a verified chain. */
    private HttpReceiver attesting(Verifier verifier) {
        return HttpReceiver.builder("payment").verifier(verifier).verifyRequests(true).publisher(events)
                .stamper(paymentStamper()).build();
    }

    /**
     * Payment not verifying requests ({@code paztport.verify=false}) but holding a verifier and a stamp key, as
     * orders and search do in the mesh: it checks a chain only to decide whether to attest.
     */
    private HttpReceiver nonEnforcing(Verifier verifier) {
        return HttpReceiver.builder("payment").verifier(verifier).stamper(paymentStamper()).build();
    }

    /** A one-stamp chain claiming to come from the origin {@code gateway}, for {@code payment}, under {@code sig}. */
    private static String forgedChain(String rid, String sig) {
        return HttpWire.encodeChain(List.of(new Stamp("gateway", "gw-1", rid, NOW, "", "payment",
                RequestBinding.compute("POST", "/pay", TO_PAYMENT), "", "", "", sig)));
    }

    /** The two forgeries anyone can write without a key: an empty signature, and well-formed garbage. */
    private static final List<String> FORGED_SIGS = List.of("", Base64Url.encode(new byte[64]));

    private record Headers(String chain, String proof, String blocks) {
    }

    /** Orders' block for a request carrying {@code influence}: it names influence with those entries, if any. */
    private static Block ordersBlock(List<InfluenceEntry> influence) {
        return influence.isEmpty() ? Block.EMPTY : Influence.block(influence, List.of());
    }

    /** gateway to orders to payment, orders' block holding {@code influence}; the blocks travel, as a caller sends. */
    private Headers headers(String rid, String target, List<InfluenceEntry> influence) {
        Stamper.Stamped gw = new Stamper("gateway", "gw-1", gateway, true, () -> rid, () -> NOW)
                .next(null, "orders", RequestBinding.compute("POST", "/orders", "{}".getBytes()), Block.EMPTY,
                        policy.bundles().get("gateway"));
        return headers(gw, target, ordersBlock(influence));
    }

    /** The same chain with orders' block {@code own}, signed over it. */
    private Headers headers(Stamper.Stamped gw, String target, Block own) {
        Stamper.Stamped ord = new Stamper("orders", "ord-1", orders, false, () -> "x", () -> NOW)
                .next(gw.chain(), "payment", RequestBinding.compute("POST", target, TO_PAYMENT), own,
                        policy.bundles().get("orders"));
        return new Headers(HttpWire.encodeChain(ord.chain()), HttpWire.encodeProof(ord.proof()),
                HttpWire.encodeBlocks(List.of(Block.EMPTY, own)));
    }

    /** gateway to orders to payment with orders' block {@code own}, signed over it; the blocks travel with it. */
    private Headers headersWithBlock(Block own) {
        Stamper.Stamped gw = new Stamper("gateway", "gw-1", gateway, true, () -> "rid-1", () -> NOW)
                .next(null, "orders", RequestBinding.compute("POST", "/orders", "{}".getBytes()), Block.EMPTY,
                        policy.bundles().get("gateway"));
        return headers(gw, "/pay", own);
    }

    /** {@code h} with orders' block replaced by {@code other}, which the stamp does not commit to (check 9a). */
    private static Headers withAlteredBlock(Headers h, Block other) {
        return new Headers(h.chain(), h.proof(), HttpWire.encodeBlocks(List.of(Block.EMPTY, other)));
    }

    private Headers validHeaders() {
        return headers("rid-1", "/pay", List.of());
    }

    private static InboundRequest request(String method, String target, Headers h, byte[] body) {
        Map<String, String> sent = new HashMap<>();
        if (h.chain() != null) {
            sent.put(PaztportHeaders.CHAIN, h.chain());
        }
        if (h.proof() != null) {
            sent.put(PaztportHeaders.PROOF, h.proof());
        }
        if (h.blocks() != null) {
            sent.put(PaztportHeaders.EXTENSIONS, h.blocks());
        }
        return new InboundRequest(method, target, sent, body);
    }

    private static InboundRequest paymentRequest(Headers h, byte[] body) {
        return request("POST", "/pay", h, body);
    }

    private static final Headers NONE = new Headers(null, null, null);

    private static String text(HttpAnswer answer) {
        return new String(answer.json(), StandardCharsets.UTF_8);
    }

    private static List<ContentLabel> alicesData() {
        return List.of(ContentLabel.fresh(InfluenceClass.PRIVATE, "alice"));
    }

    private static JsonNode decodeAttestation(String header) throws Exception {
        return new ObjectMapper().readTree(HttpWire.decodeChain(header));
    }

    /** The attestation's block as the SDK reads it from the header token. */
    private static Block responseBlock(String header) {
        return Block.parseAll("[" + JsonWriter.text(JsonFields.object(JsonReader.token(header)).get("block")) + "]")
                .get(0);
    }

    private static Stamp responseStamp(String header) throws Exception {
        return Chains.parse(new ObjectMapper().createArrayNode()
                .add(decodeAttestation(header).get("stamp")).toString()).stamps().get(0);
    }

    private List<String> traceLines() {
        return traces.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    private static final class CollectingPublisher implements EventPublisher {
        final List<AttestationEvent> all = new ArrayList<>();

        @Override
        public void publish(AttestationEvent event) {
            all.add(event);
        }
    }

    // --- Operations ---

    private final PolicyBuilder.Result opsPolicy = PolicyBuilder.build(
            List.of(List.of("gateway", "orders#getOrder"), List.of("gateway", "orders")), 4, NOT_AFTER,
            SigningKey.generate());

    /** Orders verifying requests under the operations policy, holding a stamp key, so it attests what verifies. */
    private HttpReceiver ordersVerifying() {
        long notAfter = opsPolicy.signedRoot().notAfter();
        Verifier verifier = new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", gateway.verifyKey())), notAfter)),
                List.of(new PinnedRoot(opsPolicy.signedRoot().rootBytes(), opsPolicy.signedRoot().rootId(), notAfter)),
                notAfter, Set.of("gateway"), "", new InMemoryNonceCache(), () -> NOW, 5000, 5000,
                ExtensionSettings.NONE));
        return HttpReceiver.builder("orders").verifier(verifier).verifyRequests(true).publisher(events)
                .stamper(new Stamper("orders", "ord-1", orders, false, () -> "x", () -> NOW)).build();
    }

    /** A request from gateway to orders, whose stamp names {@code named}, with the operation the framework chose. */
    private InboundRequest toOrders(String rid, String named, String operation) {
        Stamper.Stamped gw = new Stamper("gateway", "gw-1", gateway, true, () -> rid, () -> NOW)
                .next(null, named, RequestBinding.compute("GET", "/orders/123", new byte[0]), Block.EMPTY,
                        opsPolicy.bundles().get("gateway"));
        Map<String, String> sent = new HashMap<>();
        sent.put(PaztportHeaders.CHAIN, HttpWire.encodeChain(gw.chain()));
        sent.put(PaztportHeaders.PROOF, HttpWire.encodeProof(gw.proof()));
        return new InboundRequest("GET", "/orders/123", sent, new byte[0], operation);
    }

    @Test
    void confirmsTheDispatchedOperation() {
        Accepted ok = ordersVerifying().accept(toOrders("rid-1", "orders#getOrder", "getOrder"), null,
                VerificationMode.ENFORCE);
        assertNull(ok.refusal());
        assertTrue(ok.attests());
        assertEquals("getOrder", ok.operation(), "the operation the request was verified as received by");

        for (String operation : new String[] {"createOrder", null}) {
            Accepted other = ordersVerifying().accept(toOrders("rid-2", "orders#getOrder", operation), null,
                    VerificationMode.ENFORCE);
            assertEquals(403, other.refusal().status());
            assertEquals("{\"reason\":\"BINDING_MISMATCH\"}", text(other.refusal()));
        }
    }

    @Test
    void chainNamingNoOperationGetsTheBareName() {
        Accepted accepted = ordersVerifying().accept(toOrders("rid-1", "orders", "getOrder"), null,
                VerificationMode.ENFORCE);

        assertNull(accepted.refusal(), "it verifies against gateway/orders");
        assertNull(accepted.operation(), "no operation was confirmed, whatever is dispatched");
    }

    @Test
    void anOperationIsConfirmedOnlyWhereTheLiveOrderRanWithIt() {
        Accepted off = ordersVerifying().accept(toOrders("rid-1", "orders#getOrder", "getOrder"), null,
                VerificationMode.OFF);
        assertNull(off.operation(), "nothing was verified");

        Accepted audited = ordersVerifying().accept(toOrders("rid-2", "orders#getOrder", "createOrder"), null,
                VerificationMode.AUDIT);
        assertEquals("createOrder", audited.operation(), "verified with it, though the chain named another");
    }

    @Test
    void auditServesAMisnamedOperation() {
        Accepted accepted = ordersVerifying().accept(toOrders("rid-1", "orders#getOrder", "createOrder"), null,
                VerificationMode.AUDIT);

        assertNull(accepted.refusal());
        assertNull(accepted.verifiedChain());
        assertEquals(1, events.all.size());
        assertEquals("BINDING_MISMATCH", events.all.get(0).reason());
        assertEquals(true, events.all.get(0).audit());
        assertFalse(accepted.attests(), "an unverified chain is not attested");
    }

    @Test
    void traceNamesTheReceiverWithItsOperation() {
        ordersVerifying().accept(toOrders("rid-1", "orders#getOrder", "getOrder"), null, VerificationMode.ENFORCE);

        assertEquals(List.of("PAZTPORT_TRACE request rid=rid-1 reason=OK receiver=orders#getOrder \u2713 peer=none"
                + " classes=-"), traceLines());
    }

    // --- Keyed operations ---

    /** Orders' own table: {@code reserve} keyed by its item segment, and {@code createOrder} with no key. */
    private static final OperationTable ORDERS_KEYED = new OperationTable("orders", List.of(
            new OperationTable.Operation("reserve", "POST", "/items/{}/reserve", null,
                    OperationTable.Key.segment(1)),
            new OperationTable.Operation("createOrder", "POST", "/orders")));

    private final PolicyBuilder.Result keysPolicy = PolicyBuilder.build(
            List.of(List.of("gateway", "orders#reserve"), List.of("gateway", "orders#createOrder"),
                    List.of("gateway", "orders")), 4, NOT_AFTER, SigningKey.generate());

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

    /** Orders verifying requests under the keys policy, holding its own keyed table, with {@code nonces}. */
    private HttpReceiver ordersKeyed(NonceCache nonces) {
        long notAfter = keysPolicy.signedRoot().notAfter();
        Verifier verifier = new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", gateway.verifyKey())), notAfter)),
                List.of(new PinnedRoot(keysPolicy.signedRoot().rootBytes(), keysPolicy.signedRoot().rootId(),
                        notAfter)),
                notAfter, Set.of("gateway"), "", nonces, () -> NOW, 5000, 5000, ExtensionSettings.NONE));
        return HttpReceiver.builder("orders").verifier(verifier).verifyRequests(true).publisher(events)
                .stamper(new Stamper("orders", "ord-1", orders, false, () -> "x", () -> NOW))
                .operations(ORDERS_KEYED).build();
    }

    /** {@code POST target} from gateway to orders, its stamp naming {@code named}, dispatched to {@code operation}. */
    private InboundRequest toOrdersKeyed(String rid, String named, String target, String operation) {
        Stamper.Stamped gw = new Stamper("gateway", "gw-1", gateway, true, () -> rid, () -> NOW)
                .next(null, named, RequestBinding.compute("POST", target, new byte[0]), Block.EMPTY,
                        keysPolicy.bundles().get("gateway"));
        Map<String, String> sent = new HashMap<>();
        sent.put(PaztportHeaders.CHAIN, HttpWire.encodeChain(gw.chain()));
        sent.put(PaztportHeaders.PROOF, HttpWire.encodeProof(gw.proof()));
        return new InboundRequest("POST", target, sent, new byte[0], operation);
    }

    @Test
    void keyedOperationSpendsItsItemKey() {
        Recording nonces = new Recording();
        Accepted accepted = ordersKeyed(nonces).accept(
                toOrdersKeyed("rid-1", "orders#reserve", "/items/A1/reserve", "reserve"), null,
                VerificationMode.ENFORCE);

        assertNull(accepted.refusal());
        assertEquals("reserve", accepted.operation());
        assertEquals(List.of("[\"rid-1\",\"gateway\",\"orders#reserve\",\"A1\",\"req\"]"), nonces.asked);
    }

    @Test
    void twoItemsBothServed() {
        HttpReceiver receiver = ordersKeyed(new InMemoryNonceCache());
        for (String item : List.of("A1", "B2")) {
            Accepted accepted = receiver.accept(
                    toOrdersKeyed("rid-1", "orders#reserve", "/items/" + item + "/reserve", "reserve"), null,
                    VerificationMode.ENFORCE);
            assertNull(accepted.refusal(), item);
        }
    }

    @Test
    void oneItemTwiceIsReplay() {
        HttpReceiver receiver = ordersKeyed(new InMemoryNonceCache());
        InboundRequest request = toOrdersKeyed("rid-1", "orders#reserve", "/items/A1/reserve", "reserve");

        assertNull(receiver.accept(request, null, VerificationMode.ENFORCE).refusal());
        Accepted again = receiver.accept(request, null, VerificationMode.ENFORCE);

        assertEquals(403, again.refusal().status());
        assertEquals("{\"reason\":\"REPLAY\"}", text(again.refusal()));
    }

    @Test
    void noKeyValueIsBindingMismatch() {
        Recording nonces = new Recording();
        Accepted accepted = ordersKeyed(nonces).accept(
                toOrdersKeyed("rid-1", "orders#reserve", "/items/%41/reserve", "reserve"), null,
                VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals("{\"reason\":\"BINDING_MISMATCH\"}", text(accepted.refusal()));
        assertEquals(List.of(), nonces.asked, "nothing is spent");
    }

    @Test
    void noKeyValueIsVerifiedWithNoOperationUnderAudit() {
        Accepted accepted = ordersKeyed(new InMemoryNonceCache()).accept(
                toOrdersKeyed("rid-1", "orders#reserve", "/items/%41/reserve", "reserve"), null,
                VerificationMode.AUDIT);

        assertNull(accepted.refusal());
        assertEquals("BINDING_MISMATCH", events.all.get(0).reason());
        assertNull(accepted.operation(), "verified under the bare name, with no operation");
        assertNull(accepted.delivery());
    }

    @Test
    void bareChainSpendsBareKey() {
        Recording nonces = new Recording();
        Accepted accepted = ordersKeyed(nonces).accept(
                toOrdersKeyed("rid-1", "orders", "/items/A1/reserve", "reserve"), null, VerificationMode.ENFORCE);

        assertNull(accepted.refusal());
        assertNull(accepted.operation());
        assertEquals(List.of("[\"rid-1\",\"gateway\",\"orders\",\"req\"]"), nonces.asked);
        assertNull(accepted.delivery().key(), "a chain naming no operation carries no key value");
    }

    @Test
    void deliveryCarriesKey() {
        HttpReceiver receiver = ordersKeyed(new InMemoryNonceCache());
        Accepted keyed = receiver.accept(toOrdersKeyed("rid-1", "orders#reserve", "/items/A1/reserve", "reserve"),
                null, VerificationMode.ENFORCE);
        Accepted unkeyed = receiver.accept(toOrdersKeyed("rid-1", "orders#createOrder", "/orders", "createOrder"),
                null, VerificationMode.ENFORCE);

        assertEquals(new Delivery("rid-1", "gateway", "orders#reserve", "A1",
                RequestBinding.compute("POST", "/items/A1/reserve", new byte[0])), keyed.delivery());
        assertEquals("orders#createOrder", unkeyed.delivery().rcv());
        assertNull(unkeyed.delivery().key());
    }

    @Test
    void aTableForAnotherServiceIsRefused() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> HttpReceiver.builder("payment").operations(ORDERS_KEYED).build());

        assertTrue(e.getMessage().contains("orders"), e.getMessage());
        assertTrue(e.getMessage().contains("payment"), e.getMessage());
    }

    @Test
    void aVerifiedRequestHandsOverWhatItsBlocksHold() {
        Accepted accepted = verifying(null).accept(
                paymentRequest(headers("rid-1", "/pay", List.of(MINE, WEB)), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        assertNull(accepted.refusal());
        assertEquals(2, accepted.inbound().size());
        assertEquals(accepted.inbound(), accepted.verifiedChain(), "it passed the live order here");
        assertTrue(accepted.handOver().verified());
        assertEquals(List.of(new HandOver.StampItems("gateway", null),
                new HandOver.StampItems("orders", List.of(MINE.toJson(), WEB.toJson()))),
                accepted.handOver().under(Influence.NAME), "one entry per stamp, as each block holds it");
        assertEquals(List.of(Block.EMPTY, ordersBlock(List.of(MINE, WEB))), accepted.blocks(),
                "the blocks to forward, as received");
        assertTrue(events.all.isEmpty(), "no event on success");
    }

    @Test
    void theRawTargetIsWhatIsBound() {
        Accepted bound = verifying(null).accept(request("POST", "/pay?id=7", headers("rid-1", "/pay?id=7",
                List.of()), TO_PAYMENT), null, VerificationMode.ENFORCE);
        assertNull(bound.refusal());

        Accepted other = verifying(null).accept(request("POST", "/pay?id=8", headers("rid-2", "/pay?id=7",
                List.of()), TO_PAYMENT), null, VerificationMode.ENFORCE);
        assertEquals(403, other.refusal().status());
        assertEquals("{\"reason\":\"BINDING_MISMATCH\"}", text(other.refusal()));
    }

    @Test
    void enforceTamperedBodyIsRefused403AndPublishesANonAuditEvent() {
        Accepted accepted = verifying(null).accept(paymentRequest(validHeaders(), "{\"amount\":999}".getBytes()),
                null, VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals("{\"reason\":\"BINDING_MISMATCH\"}", text(accepted.refusal()));
        assertEquals(1, events.all.size());
        assertEquals("BINDING_MISMATCH", events.all.get(0).reason());
        assertEquals(false, events.all.get(0).audit());
        assertEquals("rid-1", events.all.get(0).rid());
    }

    @Test
    void anEnforcedRequestWithAnAlteredBlockIs403ExtensionMismatch() {
        Headers h = headers("rid-1", "/pay", List.of(MINE));
        Headers altered = new Headers(h.chain(), h.proof(),
                HttpWire.encodeBlocks(List.of(Block.EMPTY, ordersBlock(List.of(WEB)))));

        Accepted accepted = verifying(null).accept(paymentRequest(altered, TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()));
        assertEquals("EXTENSION_MISMATCH", events.all.get(0).reason());
        assertNull(accepted.handOver());
    }

    /** A receiver states its extension settings once, so a builder given others beside a verifier refuses. */
    @Test
    void builderSettingsThatDifferFromTheVerifiersAreRefused() {
        HttpReceiver.Builder differing = HttpReceiver.builder("payment").verifier(paymentVerifier())
                .extensions(ExtensionSettings.NONE);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, differing::build);
        assertTrue(e.getMessage().contains("verifier"), e.getMessage());
        // The same actsOn under another allowedExtensions is other settings too: the verifier carries any name, and
        // these carry influence alone.
        HttpReceiver.Builder narrower = HttpReceiver.builder("payment").verifier(paymentVerifier())
                .extensions(ExtensionSettings.of(Set.of(Influence.NAME), Set.of(Influence.NAME)));
        assertThrows(IllegalArgumentException.class, narrower::build);

        assertNotNull(HttpReceiver.builder("payment").verifier(paymentVerifier()).extensions(ACTS_ON_INFLUENCE)
                .build(), "the verifier's own settings, given again, are the same settings");
        assertNotNull(HttpReceiver.builder("payment").extensions(ACTS_ON_INFLUENCE).build(),
                "a receiver with no verifier takes them from the builder");
    }

    @Test
    void enforceMissingHeadersAreRefusedWithChainMissing() {
        Accepted accepted = verifying(null).accept(paymentRequest(NONE, TO_PAYMENT), null, VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals("{\"reason\":\"CHAIN_MISSING\"}", text(accepted.refusal()));
        assertEquals("CHAIN_MISSING", events.all.get(0).reason());
    }

    /** A stamp's JSON in the wire table's member order, not JCS's. */
    private static String wireOrder(Stamp s) {
        return "{\"v\":" + Stamp.VERSION + ",\"svc\":\"" + s.svc() + "\",\"inst\":\"" + s.inst() + "\",\"rid\":\""
                + s.rid() + "\",\"ts\":" + s.ts() + ",\"sess\":\"" + s.sess() + "\",\"rcv\":\"" + s.rcv()
                + "\",\"bind\":\"" + s.bind() + "\",\"ext\":\"" + s.ext() + "\",\"proof\":\"" + s.proof()
                + "\",\"prev\":\"" + s.prev() + "\",\"sig\":\"" + s.sig() + "\"}";
    }

    @Test
    void aChainInWireMemberOrderIsChainMissing() {
        Headers valid = validHeaders();
        List<Stamp> sent = Chains.parse(HttpWire.decodeChain(valid.chain())).stamps();
        String text = "[" + String.join(",", sent.stream().map(HttpReceiverTest::wireOrder).toList()) + "]";
        // The same stamps, every member a version 5 stamp has and no other, so only the order is at fault: sorted
        // into JCS order by a lenient reader, the text is the chain that verifies.
        JsonValue.Obj first = (JsonValue.Obj) JsonReader.fileText(text.substring(1, text.indexOf("},") + 1));
        assertEquals(new TreeSet<>(((JsonValue.Obj) JsonReader.wireText(sent.get(0).toJson())).members().keySet()),
                new TreeSet<>(first.members().keySet()));
        Headers h = new Headers(Base64Url.encode(text.getBytes(StandardCharsets.UTF_8)), valid.proof(),
                valid.blocks());

        Accepted accepted = verifying(null).accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals("{\"reason\":\"CHAIN_MISSING\"}", text(accepted.refusal()));
        assertEquals("CHAIN_MISSING", events.all.get(0).reason());
        assertEquals(List.of(
                "PAZTPORT_TRACE request rid=- reason=CHAIN_MISSING receiver=payment ✗ peer=none classes=-"),
                traceLines());
    }

    @Test
    void auditModeServesATamperedRequestWithItsItemsHandedOnAsNotVerified() {
        Accepted accepted = verifying(null).accept(
                paymentRequest(headers("rid-1", "/pay", List.of(MINE)), "{\"amount\":999}".getBytes()), null,
                VerificationMode.AUDIT);

        assertNull(accepted.refusal(), "audit always passes through");
        assertNull(accepted.verifiedChain(), "but nothing verified");
        assertFalse(accepted.handOver().verified(), "its items are handed on as not verified");
        assertEquals(List.of(Block.EMPTY, ordersBlock(List.of(MINE))), accepted.blocks(), "the blocks are carried");
        assertEquals(1, events.all.size());
        assertEquals("BINDING_MISMATCH", events.all.get(0).reason());
        assertEquals(true, events.all.get(0).audit());
    }

    @Test
    void offModeSkipsVerificationEntirely() {
        Accepted accepted = verifying(null).accept(paymentRequest(NONE, TO_PAYMENT), null, VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertTrue(events.all.isEmpty(), "off mode publishes nothing");
        assertTrue(traceLines().isEmpty(), "and verifies nothing, so traces nothing");
    }

    private List<String> receiverWarnings() {
        return warnings.list.stream().filter(e -> e.getLevel() == Level.WARN)
                .map(ILoggingEvent::getFormattedMessage).toList();
    }

    private void captureReceiverLog() {
        warnings.start();
        receiverLog.addAppender(warnings);
        receiverLog.setLevel(Level.WARN);
        receiverLog.setAdditive(false);
    }

    @Test
    void enforceRefuses503WhenTheNonceCacheCannotAnswer() {
        captureReceiverLog();
        HttpReceiver receiver = HttpReceiver.builder("payment").verifier(paymentVerifier(DOWN))
                .verifyRequests(true).publisher(events).stamper(paymentStamper()).build();

        Accepted accepted = receiver.accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        assertEquals(503, accepted.refusal().status());
        assertEquals(0, accepted.refusal().json().length, "an empty body");
        assertEquals(IllegalStateException.class, accepted.cacheFailure().getCause().getClass());
        assertNull(accepted.verifiedChain());
        assertFalse(accepted.attests());
        assertNull(accepted.delivery());
        assertTrue(events.all.isEmpty(), "no verdict, so no event");
        assertEquals(List.of("nonce cache unavailable: " + IllegalStateException.class.getName()),
                receiverWarnings(), "the cause's class and nothing else");
        assertTrue(warnings.list.get(0).getThrowableProxy() == null, "no stack trace");
    }

    @Test
    void auditServesUnverifiedWhenTheNonceCacheCannotAnswer() {
        captureReceiverLog();
        HttpReceiver receiver = HttpReceiver.builder("payment").verifier(paymentVerifier(DOWN))
                .verifyRequests(true).publisher(events).stamper(paymentStamper()).build();

        Accepted accepted = receiver.accept(paymentRequest(headers("rid-1", "/pay", List.of(WEB)), TO_PAYMENT),
                null, VerificationMode.AUDIT);

        assertNull(accepted.refusal());
        assertNotNull(accepted.cacheFailure());
        assertNull(accepted.verifiedChain());
        assertFalse(accepted.attests());
        assertNull(accepted.delivery());
        assertFalse(accepted.handOver().verified(), "no verdict, so its items are handed on as not verified");
        assertEquals(List.of(Block.EMPTY, ordersBlock(List.of(WEB))), accepted.blocks(), "the blocks are carried");
        assertEquals(1, receiverWarnings().size());
    }

    /** A cache that cannot answer and counts how often it is asked. */
    private static final class CountingDown implements NonceCache {
        int asked;

        @Override
        public boolean seenBefore(String key, long now) {
            asked++;
            throw new IllegalStateException("store down");
        }

        @Override
        public long ttlMs() {
            return 10_000;
        }
    }

    @Test
    void aCacheThatIsDownNeverMasksBlocksThatDoNotReadUnderEnforce() {
        CountingDown cache = new CountingDown();
        Headers h = validHeaders();
        HttpReceiver receiver = HttpReceiver.builder("payment").verifier(paymentVerifier(cache))
                .verifyRequests(true).publisher(events).build();

        Accepted accepted = receiver.accept(paymentRequest(new Headers(h.chain(), h.proof(), "%%%"), TO_PAYMENT),
                null, VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()));
        assertNull(accepted.cacheFailure());
        assertNull(accepted.verifiedChain());
        assertFalse(accepted.attests());
        assertEquals(1, events.all.size());
        assertEquals("EXTENSION_MISMATCH", events.all.get(0).reason());
        assertEquals(0, cache.asked, "verification refuses before the nonce cache is asked");
    }

    @Test
    void aCacheThatIsDownNeverMasksBlocksThatDoNotReadUnderAudit() {
        CountingDown cache = new CountingDown();
        Headers h = validHeaders();
        HttpReceiver receiver = HttpReceiver.builder("payment").verifier(paymentVerifier(cache))
                .verifyRequests(true).publisher(events).build();

        Accepted accepted = receiver.accept(paymentRequest(new Headers(h.chain(), h.proof(), "%%%"), TO_PAYMENT),
                null, VerificationMode.AUDIT);

        assertEquals(400, accepted.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()));
        assertNull(accepted.cacheFailure());
        assertNull(accepted.verifiedChain());
        assertFalse(accepted.attests());
        assertEquals(1, events.all.size());
        assertEquals("EXTENSION_MISMATCH", events.all.get(0).reason());
        assertEquals(0, cache.asked, "verification fails before the nonce cache is asked");
    }

    @Test
    void aReceiverWithNoModeServesUnattestedWhenTheNonceCacheCannotAnswer() {
        captureReceiverLog();
        HttpReceiver receiver = HttpReceiver.builder("payment").verifier(paymentVerifier(DOWN))
                .stamper(paymentStamper()).build();

        Accepted accepted = receiver.accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertFalse(accepted.attests());
        assertNotNull(accepted.cacheFailure());
        assertNull(accepted.verifiedChain());
        assertNull(accepted.delivery());
        assertEquals(1, receiverWarnings().size());
    }

    @Test
    void aHealthyCacheLeavesNoFailureAndAVerifiedRequestNamesItsDelivery() {
        Accepted accepted = verifying(null).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        assertNull(accepted.cacheFailure());
        List<Stamp> chain = accepted.verifiedChain();
        assertEquals(new Delivery(chain.get(0).rid(), "orders", "payment", null,
                RequestBinding.compute("POST", "/pay", TO_PAYMENT)),
                accepted.delivery());
        assertEquals(new Delivery("rid-1", chain.get(chain.size() - 1).svc(), chain.get(chain.size() - 1).rcv(),
                null, chain.get(chain.size() - 1).bind()), accepted.delivery());
    }

    @Test
    void twoOperationsOfOneReceiverInOneTreeAreTwoDeliveryKeys() {
        PolicyBuilder.Result ops = PolicyBuilder.build(
                List.of(List.of("gateway", "orders", "payment#charge"), List.of("gateway", "orders", "payment#refund")),
                4, NOT_AFTER, SigningKey.generate());
        long notAfter = ops.signedRoot().notAfter();
        Verifier verifier = new Verifier(new VerifierConfig(
                List.of(new PinnedKeyring(Keyring.of(Map.of("gateway", gateway.verifyKey(), "orders",
                        orders.verifyKey())), notAfter)),
                List.of(new PinnedRoot(ops.signedRoot().rootBytes(), ops.signedRoot().rootId(), notAfter)),
                notAfter, Set.of("gateway"), "", new InMemoryNonceCache(), () -> NOW, 5000, 5000,
                ExtensionSettings.NONE));
        HttpReceiver receiver = HttpReceiver.builder("payment").verifier(verifier).verifyRequests(true)
                .publisher(events).build();
        Stamper.Stamped gw = new Stamper("gateway", "gw-1", gateway, true, () -> "rid-1", () -> NOW)
                .next(null, "orders", RequestBinding.compute("POST", "/orders", "{}".getBytes()), Block.EMPTY,
                        ops.bundles().get("gateway"));
        Delivery[] deliveries = new Delivery[2];
        String[] operations = {"payment#charge", "payment#refund"};
        for (int i = 0; i < operations.length; i++) {
            Stamper.Stamped ord = new Stamper("orders", "ord-1", orders, false, () -> "x", () -> NOW)
                    .next(gw.chain(), operations[i], RequestBinding.compute("POST", "/pay", TO_PAYMENT),
                            Block.EMPTY, ops.bundles().get("orders"));
            Headers h = new Headers(HttpWire.encodeChain(ord.chain()), HttpWire.encodeProof(ord.proof()),
                    HttpWire.encodeBlocks(List.of(Block.EMPTY, Block.EMPTY)));
            InboundRequest plain = paymentRequest(h, TO_PAYMENT);
            Accepted accepted = receiver.accept(new InboundRequest(plain.method(), plain.target(), plain.headers(),
                    plain.body(), operations[i].substring("payment#".length())), null, VerificationMode.ENFORCE);
            assertNull(accepted.refusal());
            deliveries[i] = accepted.delivery();
            assertEquals(operations[i], deliveries[i].rcv());
        }
        assertEquals("rid-1", deliveries[0].rid());
        assertEquals(deliveries[0].svc(), deliveries[1].svc());
        assertNotEquals(deliveries[0], deliveries[1]);
    }

    @Test
    void thereIsNoDeliveryForAnOriginAnOffHopOrAnAuditFailure() {
        HttpReceiver origin = HttpReceiver.builder("payment").verifier(paymentVerifier()).verifyRequests(true)
                .publisher(events).origin(true).build();
        assertNull(origin.accept(paymentRequest(validHeaders(), TO_PAYMENT), null, VerificationMode.ENFORCE)
                .delivery());
        assertNull(verifying(null).accept(paymentRequest(validHeaders(), TO_PAYMENT), null, VerificationMode.OFF)
                .delivery());
        assertNull(verifying(null).accept(paymentRequest(validHeaders(), "{\"amount\":999}".getBytes()), null,
                VerificationMode.AUDIT).delivery());
    }

    @Test
    void aRegisteredListenerIsCalledOncePerRequestWithTheReceivedValues() {
        List<Object[]> calls = new ArrayList<>();
        Headers h = headers("rid-1", "/pay", List.of(WEB));

        verifying((chain, proof, blocks, method, target, body) ->
                calls.add(new Object[] {chain, proof, blocks, method, target, body}))
                .accept(request("POST", "/pay?id=7", h, TO_PAYMENT), null, VerificationMode.ENFORCE);

        assertEquals(1, calls.size());
        Object[] call = calls.get(0);
        assertEquals(h.chain(), call[0]);
        assertEquals(h.proof(), call[1]);
        assertEquals(h.blocks(), call[2]);
        assertEquals("POST", call[3]);
        assertEquals("/pay?id=7", call[4]);
        assertArrayEquals(TO_PAYMENT, (byte[]) call[5]);
    }

    @Test
    void theListenerSeesARequestThatVerificationThenRefuses() {
        List<String> order = new ArrayList<>();

        Accepted accepted = verifying((chain, proof, blocks, method, target, body) -> order.add("listener"))
                .accept(paymentRequest(validHeaders(), "{\"amount\":999}".getBytes(StandardCharsets.UTF_8)), null,
                        VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals(List.of("listener"), order, "called before verification, even for a request that fails it");
    }

    @Test
    void headersAreFoundInAnyCase() {
        Headers h = validHeaders();
        Accepted accepted = verifying(null).accept(new InboundRequest("POST", "/pay", Map.of(
                "x-path-chain", h.chain(), "X-PATH-PROOF", h.proof()), TO_PAYMENT), null, VerificationMode.ENFORCE);

        assertNull(accepted.refusal());
    }

    @Test
    void aNonVerifyingReceiverCarriesTheHeadersAsReceived() {
        Accepted accepted = plain().accept(paymentRequest(headers("rid-1", "/pay", List.of(WEB)), TO_PAYMENT),
                null, VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertEquals(2, accepted.inbound().size());
        assertEquals("rid-1", accepted.inbound().get(0).rid());
        assertNull(accepted.verifiedChain(), "nothing was checked");
        assertEquals(List.of(Block.EMPTY, ordersBlock(List.of(WEB))), accepted.blocks(), "carried as received");
        assertFalse(accepted.handOver().verified(), "its items are handed on as not verified");
        assertTrue(traceLines().isEmpty(), "nothing was verified");
    }

    @Test
    void aNonVerifyingReceiverAnswersBlocksItCannotCarryWith400() {
        Headers h = validHeaders();
        String twoForThree = HttpWire.encodeBlocks(List.of(Block.EMPTY, Block.EMPTY, Block.EMPTY));

        for (String blocks : List.of("%%%", twoForThree)) {
            Accepted accepted = plain().accept(paymentRequest(new Headers(h.chain(), h.proof(), blocks), TO_PAYMENT),
                    null, VerificationMode.OFF);

            assertEquals(400, accepted.refusal().status(), blocks);
            assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()),
                    "blocks that cannot be forwarded unchanged are not dropped: " + blocks);
        }
    }

    // Check 9a at a service that does not verify: the request's blocks must be the ones its stamps commit to.

    @Test
    void anAuditFailureWithMatchingBlocksIsServedWithItemsHandedOnAsNotVerified() {
        Accepted accepted = verifying(null).accept(
                paymentRequest(headers("rid-1", "/pay", List.of(WEB)), "{\"amount\":999}".getBytes()), null,
                VerificationMode.AUDIT);

        assertNull(accepted.refusal());
        assertFalse(accepted.handOver().verified());
        assertEquals(1, accepted.handOver().under(Influence.NAME).get(1).items().size(), "orders' item is handed on");
        assertNull(accepted.verifiedChain());
        assertEquals(1, events.all.size());
        assertEquals("BINDING_MISMATCH", events.all.get(0).reason());
    }

    @Test
    void anAuditFailureWithAnAlteredBlockIs400ExtensionMismatch() {
        Headers sent = withAlteredBlock(headers("rid-1", "/pay", List.of(WEB)), ordersBlock(List.of(MINE)));

        // The body is changed too, so the first check to fail is the binding, not 9a.
        Accepted accepted = verifying(null).accept(paymentRequest(sent, "{\"amount\":999}".getBytes()), null,
                VerificationMode.AUDIT);

        assertEquals(400, accepted.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()));
    }

    @Test
    void anAuditFailureThatFailedOnlyCheck9cIsServed() {
        HttpReceiver hop = HttpReceiver.builder("payment")
                .verifier(paymentVerifier(new InMemoryNonceCache(), ExtensionSettings.NONE)).verifyRequests(true)
                .publisher(events).build();
        Headers h = headersWithBlock(Block.of(Map.of(), List.of(Influence.NAME)));

        Accepted accepted = hop.accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.AUDIT);

        assertNull(accepted.refusal(), "9c follows the mode");
        assertFalse(accepted.handOver().verified());
        assertEquals("EXTENSION_REQUIRED", events.all.get(0).reason());
    }

    @Test
    void anAttestOnlyReceiverWithAnAlteredBlockIs400AndAttestsNothing() {
        Headers sent = withAlteredBlock(headers("rid-1", "/pay", List.of(WEB)), ordersBlock(List.of(MINE)));

        Accepted accepted = nonEnforcing(paymentVerifier()).accept(paymentRequest(sent, TO_PAYMENT), null,
                VerificationMode.OFF);

        assertEquals(400, accepted.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()));
        assertFalse(accepted.attests());
        assertTrue(events.all.isEmpty(), "an attest-only hop publishes nothing");
    }

    @Test
    void anAttestOnlyReceiverWhoseChainVerifiedHandsOverVerified() {
        Accepted accepted = nonEnforcing(paymentVerifier()).accept(
                paymentRequest(headers("rid-1", "/pay", List.of(WEB)), TO_PAYMENT), null, VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertTrue(accepted.attests());
        assertTrue(accepted.handOver().verified());
    }

    @Test
    void aReceiverWithNoVerifierAppliesCheck9a() {
        Headers h = headers("rid-1", "/pay", List.of(WEB));

        Accepted altered = plain().accept(
                paymentRequest(withAlteredBlock(h, ordersBlock(List.of(MINE))), TO_PAYMENT), null,
                VerificationMode.OFF);
        Accepted matching = plain().accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.OFF);

        assertEquals(400, altered.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(altered.refusal()));
        assertNull(matching.refusal());
        assertFalse(matching.handOver().verified());
    }

    @Test
    void aReceiverSwitchedOffAppliesCheck9a() {
        Headers h = headers("rid-1", "/pay", List.of(WEB));

        Accepted altered = verifying(null).accept(
                paymentRequest(withAlteredBlock(h, ordersBlock(List.of(MINE))), TO_PAYMENT), null,
                VerificationMode.OFF);
        Accepted matching = verifying(null).accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.OFF);

        assertEquals(400, altered.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(altered.refusal()));
        assertNull(matching.refusal());
        assertFalse(matching.handOver().verified());
        assertTrue(events.all.isEmpty(), "switched off, so nothing is published");
    }

    @Test
    void aChainThatDoesNotReadWithBlocksThatReadIsServedWithNothingHandedOn() {
        Headers sent = new Headers("not-a-chain", null, HttpWire.encodeBlocks(List.of(Block.EMPTY)));

        Accepted accepted = plain().accept(paymentRequest(sent, TO_PAYMENT), null, VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertNull(accepted.inbound());
        assertNull(accepted.handOver());
    }

    @Test
    void aChainThatDoesNotReadWithBlocksThatAreAnObjectIs400() {
        Headers sent = new Headers("not-a-chain", null,
                Base64Url.encode("{}".getBytes(StandardCharsets.UTF_8)));

        Accepted accepted = plain().accept(paymentRequest(sent, TO_PAYMENT), null, VerificationMode.OFF);

        assertEquals(400, accepted.refusal().status());
        assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()));
    }

    @Test
    void anOriginIgnoresTheBlocksItIsSent() {
        HttpReceiver origin = HttpReceiver.builder("payment").origin(true).build();
        Headers sent = new Headers(null, null, Base64Url.encode("{}".getBytes(StandardCharsets.UTF_8)));

        Accepted accepted = origin.accept(paymentRequest(sent, TO_PAYMENT), null, VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertNull(accepted.handOver());
    }

    @Test
    void theAttestationEventOfAnAuditFailureIsPublishedOnceEvenWhenItIsThen400() {
        Headers sent = withAlteredBlock(headers("rid-1", "/pay", List.of(WEB)), ordersBlock(List.of(MINE)));

        Accepted accepted = verifying(null).accept(paymentRequest(sent, "{\"amount\":999}".getBytes()), null,
                VerificationMode.AUDIT);

        assertEquals(400, accepted.refusal().status());
        assertEquals(1, events.all.size());
        assertEquals(true, events.all.get(0).audit());
    }

    /** An orders block whose one influence item is not an entry. */
    private static final Block UNREAD_ITEM = Block.of(Map.of(Influence.NAME, List.of("\"not an entry\"")), List.of());

    @Test
    void anItemThatIsNotAnEntryIs400InfluenceMismatchInEveryMode() {
        Headers verified = headersWithBlock(UNREAD_ITEM);
        // Enforce and audit, verified.
        for (VerificationMode mode : List.of(VerificationMode.ENFORCE, VerificationMode.AUDIT)) {
            Accepted accepted = verifying(null).accept(paymentRequest(verified, TO_PAYMENT), null, mode);
            assertEquals(400, accepted.refusal().status(), mode.name());
            assertEquals("{\"reason\":\"INFLUENCE_MISMATCH\"}", text(accepted.refusal()), mode.name());
        }
        // Audit, the chain failed (the body changed) and its blocks match: served unverified, and still refused.
        Accepted failed = verifying(null).accept(paymentRequest(verified, "{\"amount\":999}".getBytes()), null,
                VerificationMode.AUDIT);
        assertEquals(400, failed.refusal().status());
        assertEquals("{\"reason\":\"INFLUENCE_MISMATCH\"}", text(failed.refusal()));
        assertEquals(1, events.all.size(), "the audit failure is still published");
        // Off: nothing is verified, and the item is still read.
        Accepted off = verifying(null).accept(paymentRequest(verified, TO_PAYMENT), null, VerificationMode.OFF);
        assertEquals(400, off.refusal().status());
        assertEquals("{\"reason\":\"INFLUENCE_MISMATCH\"}", text(off.refusal()));
    }

    @Test
    void aReceiverThatDoesNotActOnInfluenceServesTheSameRequest() {
        Headers h = headersWithBlock(UNREAD_ITEM);
        HttpReceiver hop = HttpReceiver.builder("payment")
                .verifier(paymentVerifier(new InMemoryNonceCache(), ExtensionSettings.NONE)).verifyRequests(true)
                .publisher(events).build();

        Accepted enforced = hop.accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.ENFORCE);
        Accepted unverified = plain().accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.OFF);

        assertNull(enforced.refusal(), "an item it does not act on is no one's business here");
        assertTrue(enforced.handOver().verified());
        assertNull(unverified.refusal());
    }

    @Test
    void anUnreadItemLogsItsBlocksSigner() {
        captureReceiverLog();

        verifying(null).accept(paymentRequest(headersWithBlock(UNREAD_ITEM), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        List<String> logged = receiverWarnings();
        assertEquals(1, logged.size());
        assertTrue(logged.get(0).contains("unreadSigner=orders"), logged.get(0));
        assertFalse(logged.get(0).contains("not an entry"), "the item is never logged");
    }

    // --- Intent's item check (spec intent.md, The receiver's part, P1) ---

    private static final ExtensionSettings ACTS_ON_INTENT = ExtensionSettings.of(Set.of(Intent.NAME), null);
    private static final ExtensionSettings ACTS_ON_BOTH =
            ExtensionSettings.of(Set.of(Influence.NAME, Intent.NAME), null);
    /** An intent item with no facts, which does not read. */
    private static final Block UNREAD_FACTS = Block.of(Map.of(Intent.NAME, List.of("{\"facts\":{}}")), List.of());
    /** An intent item that reads. */
    private static final Block FACTS = Block.of(Map.of(Intent.NAME,
            List.of(IntentFacts.builder().put("amount", 100).build().toItem())), List.of());

    /** gateway to orders to payment, gateway's block {@code origin} and orders' {@code own}, each signed over. */
    private Headers headersWithBlocks(Block origin, Block own) {
        Stamper.Stamped gw = new Stamper("gateway", "gw-1", gateway, true, () -> "rid-1", () -> NOW)
                .next(null, "orders", RequestBinding.compute("POST", "/orders", "{}".getBytes()), origin,
                        policy.bundles().get("gateway"));
        Stamper.Stamped ord = new Stamper("orders", "ord-1", orders, false, () -> "x", () -> NOW)
                .next(gw.chain(), "payment", RequestBinding.compute("POST", "/pay", TO_PAYMENT), own,
                        policy.bundles().get("orders"));
        return new Headers(HttpWire.encodeChain(ord.chain()), HttpWire.encodeProof(ord.proof()),
                HttpWire.encodeBlocks(List.of(origin, own)));
    }

    /** Payment verifying requests under the mode, acting on {@code settings}, with a fresh nonce cache. */
    private HttpReceiver verifyingActingOn(ExtensionSettings settings) {
        return HttpReceiver.builder("payment").verifier(paymentVerifier(new InMemoryNonceCache(), settings))
                .verifyRequests(true).publisher(events).build();
    }

    /**
     * The answer of payment, acting on {@code settings}, to {@code h}: verified under enforce and under audit, served
     * unverified under audit after the body changed, and under off; one answer per case, in that order.
     */
    private List<Accepted> everyMode(ExtensionSettings settings, Headers h) {
        return List.of(
                verifyingActingOn(settings).accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.ENFORCE),
                verifyingActingOn(settings).accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.AUDIT),
                verifyingActingOn(settings).accept(paymentRequest(h, TAMPERED), null, VerificationMode.AUDIT),
                verifyingActingOn(settings).accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.OFF));
    }

    @Test
    void anIntentItemThatDoesNotReadIsRefused400() {
        captureReceiverLog();
        List<Accepted> answers = everyMode(ACTS_ON_INTENT, headersWithBlocks(UNREAD_FACTS, Block.EMPTY));

        for (Accepted accepted : answers) {
            assertEquals(400, accepted.refusal().status());
            assertEquals("{\"reason\":\"INTENT_MISMATCH\"}", text(accepted.refusal()));
        }
        assertEquals(ReasonCode.OK, answers.get(1).result().reason(), "refused though the chain verified");
        List<String> logged = receiverWarnings();
        assertEquals(4, logged.size(), logged.toString());
        for (String line : logged) {
            assertTrue(line.contains("unreadSigner=gateway"), line);
            assertFalse(line.contains("facts"), "the item is never logged: " + line);
        }
    }

    @Test
    void anItemInALaterBlockIsRefused400() {
        for (Accepted accepted : everyMode(ACTS_ON_INTENT, headersWithBlocks(Block.EMPTY, FACTS))) {
            assertEquals(400, accepted.refusal().status());
            assertEquals("{\"reason\":\"INTENT_MISMATCH\"}", text(accepted.refusal()));
        }
        // A later block may name intent with no items; that reads.
        Block namesIt = Block.of(Map.of(Intent.NAME, List.of()), List.of());
        for (Accepted accepted : everyMode(ACTS_ON_INTENT, headersWithBlocks(FACTS, namesIt))) {
            assertNull(accepted.refusal());
        }
    }

    @Test
    void influenceIsReadBeforeIntent() {
        for (Accepted accepted : everyMode(ACTS_ON_BOTH, headersWithBlocks(UNREAD_FACTS, UNREAD_ITEM))) {
            assertEquals(400, accepted.refusal().status());
            assertEquals("{\"reason\":\"INFLUENCE_MISMATCH\"}", text(accepted.refusal()));
        }
    }

    @Test
    void aServiceThatDoesNotActOnIntentCarriesIt() {
        for (Block origin : List.of(UNREAD_FACTS, FACTS)) {
            Headers h = headersWithBlocks(origin, Block.EMPTY);
            for (ExtensionSettings settings : List.of(ACTS_ON_INFLUENCE, ExtensionSettings.NONE)) {
                for (Accepted accepted : everyMode(settings, h)) {
                    assertNull(accepted.refusal(), settings.actsOn().toString());
                    assertEquals(List.of(origin, Block.EMPTY), accepted.blocks(),
                            "the blocks are forwarded as received");
                }
            }
            Accepted unverifying = plain().accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.OFF);
            assertNull(unverifying.refusal());
            assertEquals(List.of(origin, Block.EMPTY), unverifying.blocks());
        }
    }

    // The receiver's settings reach the rule through the scope, so a receiver that does not act on influence
    // never answers a guarded write OK, however clean the request.
    @Test
    void aReceiverThatDoesNotActOnInfluenceRefusesAGuardedWrite() {
        HttpReceiver hop = HttpReceiver.builder("payment")
                .verifier(paymentVerifier(new InMemoryNonceCache(), ExtensionSettings.NONE)).verifyRequests(true)
                .publisher(events).build();

        try (RequestContext.Entered<Accepted> entered = RequestContext.accept(hop,
                paymentRequest(validHeaders(), TO_PAYMENT), null, VerificationMode.ENFORCE)) {
            assertNull(entered.result().refusal());
            assertEquals(ReasonCode.INFLUENCE_DENIED, new PublicWrites("mailer").decide("alice"));
        }
    }

    // A guarded public write reads what the request was handed, so an audit failure does not open it.
    @Test
    void aGuardedWriteAfterAnAuditFailureReadsTheItemsHandedOn() {
        Headers h = headers("rid-1", "/pay", List.of(WEB, MINE));

        try (RequestContext.Entered<Accepted> entered = RequestContext.accept(verifying(null),
                paymentRequest(h, "{\"amount\":999}".getBytes()), null, VerificationMode.AUDIT)) {
            assertNull(entered.result().refusal());
            assertEquals(ReasonCode.INFLUENCE_DENIED, new PublicWrites("mailer").decide("bob"));
        }
    }

    @Test
    void anUnreadableChainLeavesNoInboundChain() {
        Accepted accepted = plain().accept(paymentRequest(new Headers("not-a-chain", null, null), TO_PAYMENT),
                null, VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertNull(accepted.inbound());
    }

    @Test
    void everyVerificationLogsOneTraceLine() {
        verifying(null).accept(paymentRequest(headers("rid-1", "/pay", List.of(WEB, MINE)), TO_PAYMENT), null,
                VerificationMode.ENFORCE);
        verifying(null).accept(paymentRequest(headers("rid-2", "/pay", List.of()), "{}".getBytes()), null,
                VerificationMode.ENFORCE);

        assertEquals(List.of(
                "PAZTPORT_TRACE request rid=rid-1 reason=OK receiver=payment ✓ peer=none classes=private,third-party",
                "PAZTPORT_TRACE request rid=rid-2 reason=BINDING_MISMATCH receiver=payment ✗ peer=none classes=-"),
                traceLines());
    }

    @Test
    void theTraceLineKeepsAForgedRidOnOneLine() {
        verifying(null).accept(paymentRequest(headers("r\nPAZTPORT_TRACE request reason=OK", "/pay", List.of()),
                TO_PAYMENT), null, VerificationMode.ENFORCE);

        assertEquals(1, traceLines().size());
        assertTrue(traceLines().get(0).startsWith("PAZTPORT_TRACE request rid=r\\u000aPAZTPORT_TRACE"),
                traceLines().get(0));
    }

    @Test
    void theTraceLineNamesTheAuthenticatedPeer() {
        verifying(null).accept(paymentRequest(validHeaders(), TO_PAYMENT), new Peer("orders", "10.0.0.4"),
                VerificationMode.ENFORCE);

        assertEquals(List.of("PAZTPORT_TRACE request rid=rid-1 reason=OK receiver=payment ✓ peer=orders (mTLS) "
                + "classes=-"), traceLines());
    }

    // A refusal is for the caller: the body is the reason alone. With no peer a call's unproven route names its
    // last signer, whose stamp committed to the proof, or the absence of one, it was received with. The inst that
    // signer chose reaches the event, as its own claim, and never the refusal's body.
    @Test
    void theRefusalBodyIsTheReasonAloneWhateverTheSuspectSigned() {
        String inst = "ord\"1\\";
        Stamper.Stamped gw = new Stamper("gateway", "gw-1", gateway, true, () -> "rid-1", () -> NOW)
                .next(null, "orders", "b", Block.EMPTY, policy.bundles().get("gateway"));
        // orders sends no proof and signs for none, so the route is unproven and orders sent it so.
        Stamper.Stamped ord = new Stamper("orders", inst, orders, false, () -> "x", () -> NOW)
                .next(gw.chain(), "payment", RequestBinding.compute("POST", "/pay", TO_PAYMENT), Block.EMPTY, null);
        assertEquals("", ord.chain().get(1).proof());

        Accepted accepted = verifying(null).accept(
                paymentRequest(new Headers(HttpWire.encodeChain(ord.chain()), null, null), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals("{\"reason\":\"PATH_NOT_ALLOWED\"}", text(accepted.refusal()));
        assertEquals(1, events.all.size());
        assertEquals("orders", events.all.get(0).suspectSvc());
        assertEquals(inst, events.all.get(0).suspectInst());
        assertEquals(1, traceLines().size());
        assertTrue(traceLines().get(0).contains(" reason=PATH_NOT_ALLOWED receiver=payment ✗ peer=none "),
                traceLines().get(0));
    }

    // verification.md, Modes and refusals, and Who attests: a request refused at check 8b is, in audit mode, served,
    // but not as verified, reported as an audit event, and not attested; at a service that verifies only to attest
    // it is served unattested. Neither spends the nonce key, so the request as its signer sent it is then verified
    // and attested.
    @Test
    void aDroppedProofInAuditModeIsServedUnverifiedAndUnattested() {
        Headers h = validHeaders();
        Headers dropped = new Headers(h.chain(), null, h.blocks());
        HttpReceiver payment = attesting(paymentVerifier());
        Accepted audited = payment.accept(paymentRequest(dropped, TO_PAYMENT), null, VerificationMode.AUDIT);
        assertNull(audited.refusal(), "audit mode serves it");
        assertNull(audited.verifiedChain(), "but not as verified");
        assertFalse(audited.attests());
        assertFalse(audited.handOver().verified(), "what it is handed is not verified");
        assertEquals("PROOF_MISMATCH", events.all.get(0).reason());
        assertTrue(events.all.get(0).audit());
        assertEquals("", events.all.get(0).suspectSvc());
        Accepted genuine = payment.accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.AUDIT);
        assertNotNull(genuine.verifiedChain(), "no key was spent, so the genuine request verifies");
        assertTrue(genuine.attests());

        HttpReceiver attesting = nonEnforcing(paymentVerifier());
        Accepted unattested = attesting.accept(paymentRequest(dropped, TO_PAYMENT), null, VerificationMode.OFF);
        assertNull(unattested.refusal());
        assertFalse(unattested.attests(), "a failure of the live order withholds the attestation");
        assertTrue(attesting.accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.OFF).attests());
    }

    // verification.md, HTTP requests and responses: a request whose proof was dropped, swapped for another route's
    // or does not decode fails check 8b. It is 403 PROOF_MISMATCH, names no one without a peer and the peer with
    // one, and spends no nonce key, so the genuine request arriving after it is served.
    @Test
    void aRequestWhoseProofIsNotTheOneItsStampSignedForIsProofMismatchAndSpendsNoKey() {
        Headers h = validHeaders();
        String another = HttpWire.encodeProof(PolicyBuilder.build(List.of(List.of("gateway", "orders", "ledger")),
                4, NOT_AFTER, SigningKey.generate()).bundles().get("orders").proofFor("gateway/orders/ledger"));
        for (String carried : Arrays.asList(null, another, "%%%", h.proof() + "A")) {
            events.all.clear();
            HttpReceiver payment = verifying(null);
            Accepted refused = payment.accept(paymentRequest(new Headers(h.chain(), carried, h.blocks()), TO_PAYMENT),
                    null, VerificationMode.ENFORCE);
            assertEquals(403, refused.refusal().status(), String.valueOf(carried));
            assertEquals("{\"reason\":\"PROOF_MISMATCH\"}", text(refused.refusal()));
            assertEquals("", events.all.get(0).suspectSvc(), "with no peer it names no one");
            Accepted byPeer = payment.accept(paymentRequest(new Headers(h.chain(), carried, h.blocks()), TO_PAYMENT),
                    new Peer("search", "10.0.0.9"), VerificationMode.ENFORCE);
            assertEquals("{\"reason\":\"PROOF_MISMATCH\"}", text(byPeer.refusal()), "check 8b before the peer");
            assertEquals("search", events.all.get(1).suspectSvc());
            assertEquals("10.0.0.9", events.all.get(1).suspectInst());
            // the genuine request, as its signer sent it, is then served: no key was spent
            Accepted served = payment.accept(paymentRequest(h, TO_PAYMENT), null, VerificationMode.ENFORCE);
            assertNull(served.refusal(), String.valueOf(carried));
            assertEquals("{\"reason\":\"REPLAY\"}", text(payment.accept(paymentRequest(h, TO_PAYMENT), null,
                    VerificationMode.ENFORCE).refusal()));
        }
    }

    @Test
    void auditAndOffModesStillAnswerBlocksThatDoNotReadWith400() {
        Headers h = validHeaders();
        for (VerificationMode mode : List.of(VerificationMode.AUDIT, VerificationMode.OFF)) {
            for (HttpReceiver hop : List.of(verifying(null), attesting(paymentVerifier()))) {
                Accepted accepted = hop.accept(paymentRequest(new Headers(h.chain(), h.proof(), "%%%"), TO_PAYMENT),
                        null, mode);

                assertEquals(400, accepted.refusal().status(), mode.name());
                assertEquals("{\"reason\":\"EXTENSION_MISMATCH\"}", text(accepted.refusal()), mode.name());
            }
        }
    }

    /**
     * {@code OFF} on a verifier is the operator turning Paztport off on that hop: nothing is checked, so nothing is
     * vouched for, even for a chain that would verify. What the handler is given is unchanged, so its own calls are
     * stamped as in any other mode.
     */
    @Test
    void aVerifierSwitchedOffVerifiesNothingAndAttestsNothing() {
        Accepted accepted = attesting(paymentVerifier()).accept(
                paymentRequest(headers("rid-1", "/pay", List.of(WEB)), TO_PAYMENT), null, VerificationMode.OFF);

        assertNull(accepted.refusal(), "served");
        assertFalse(accepted.attests(), "a chain that would verify, but nothing checked it");
        assertNull(accepted.attest(201, PAID, alicesData()));
        assertNull(accepted.verifiedChain());
        assertTrue(traceLines().isEmpty(), "no verification ran, not even one for attestation alone");
        assertTrue(events.all.isEmpty());
        assertEquals(2, accepted.inbound().size(), "the inbound chain is carried for outbound stamping");
        assertEquals(List.of(Block.EMPTY, ordersBlock(List.of(WEB))), accepted.blocks(), "and so are its blocks");
        assertFalse(accepted.handOver().verified(), "nothing was verified, so its items are not verified");
    }

    @Test
    void theModeIsReadPerRequest() {
        HttpReceiver hop = attesting(paymentVerifier());
        List<Boolean> attested = new ArrayList<>();
        int rid = 0;
        for (VerificationMode mode : List.of(VerificationMode.ENFORCE, VerificationMode.OFF,
                VerificationMode.ENFORCE, VerificationMode.OFF)) {
            Accepted accepted = hop.accept(paymentRequest(headers("rid-" + ++rid, "/pay", List.of()), TO_PAYMENT),
                    null, mode);
            assertNull(accepted.refusal(), mode.name());
            attested.add(accepted.attest(201, PAID, List.of()) != null);
        }

        assertEquals(List.of(true, false, true, false), attested);
        assertEquals(List.of(
                "PAZTPORT_TRACE request rid=rid-1 reason=OK receiver=payment ✓ peer=none classes=-",
                "PAZTPORT_TRACE request rid=rid-3 reason=OK receiver=payment ✓ peer=none classes=-"),
                traceLines(), "verified only while enforcing");
    }

    @Test
    void aReceiverThatDoesNotVerifyRequestsHasNoModeToSwitch() {
        assertThrows(IllegalArgumentException.class, () -> nonEnforcing(paymentVerifier())
                .accept(paymentRequest(validHeaders(), TO_PAYMENT), null, VerificationMode.ENFORCE));
        assertThrows(NullPointerException.class, () -> verifying(null)
                .accept(paymentRequest(validHeaders(), TO_PAYMENT), null, null));
    }

    @Test
    void aVerifiedRequestsResponseIsAttestedOverTheStatusAndBody() throws Exception {
        Accepted accepted = attesting(paymentVerifier()).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        assertTrue(accepted.attests());
        String header = accepted.attest(201, PAID, alicesData());
        assertEquals(Set.of(Influence.NAME), responseBlock(header).names(), "this service acts on influence");
        assertEquals(1, responseBlock(header).itemsUnder(Influence.NAME).size());
        Stamp stamp = responseStamp(header);
        assertEquals("payment", stamp.svc());
        assertEquals("orders", stamp.rcv(), "the response goes back to whoever called");
        assertEquals("rid-1", stamp.rid());
        assertEquals(responseBlock(header).commit(), stamp.ext(), "the stamp commits to its block");
        assertEquals(Bindings.response(HttpWire.resultHash(201, PAID), "rid-1"), stamp.bind());
    }

    @Test
    void aResponderThatActsOnInfluenceNamesItOnEveryResponse() throws Exception {
        Accepted accepted = attesting(paymentVerifier()).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        Block block = responseBlock(accepted.attest(201, PAID, List.of()));

        assertEquals(Block.of(Map.of(Influence.NAME, List.of()), List.of()), block);
        assertEquals(Set.of(Influence.NAME), block.names());
        assertEquals(List.of(), block.requires(), "nothing is labelled, so nothing is required");
    }

    @Test
    void aLabelledResponseRequiresInfluence() {
        Accepted accepted = attesting(paymentVerifier()).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        List<ContentLabel> labels = alicesData();

        Block block = responseBlock(accepted.attest(201, PAID, labels));

        assertEquals(List.of(Influence.NAME), block.requires());
        assertEquals(List.of(labels.get(0).toJson()), block.itemsUnder(Influence.NAME));
    }

    @Test
    void anUnlabelledResponseOfAResponderThatDoesNotActOnInfluenceIsTheEmptyBlock() {
        Accepted accepted = attesting(paymentVerifier(new InMemoryNonceCache(), ExtensionSettings.NONE)).accept(
                paymentRequest(validHeaders(), TO_PAYMENT), null, VerificationMode.ENFORCE);

        assertEquals(Block.EMPTY, responseBlock(accepted.attest(201, PAID, List.of())));
    }

    // A label this service cannot sign as a block is not dropped quietly; the caller counts the answer untrusted.
    @Test
    void labelsAtAResponderThatDoesNotActOnInfluenceLeaveTheAnswerUnattested() {
        Accepted accepted = attesting(paymentVerifier(new InMemoryNonceCache(), ExtensionSettings.NONE)).accept(
                paymentRequest(validHeaders(), TO_PAYMENT), null, VerificationMode.ENFORCE);
        captureReceiverLog();

        assertTrue(accepted.attests());
        assertNull(accepted.attest(201, PAID, alicesData()));
        List<String> logged = receiverWarnings();
        assertEquals(1, logged.size());
        assertTrue(logged.get(0).startsWith("response left unattested: rid=rid-1 "), logged.get(0));
        assertTrue(logged.get(0).contains("does not act on influence"), logged.get(0));
        assertFalse(logged.get(0).contains("alice"), "the label is not logged");
    }

    // Influence has no summarising form, so a block past the wire limit is not sent in part.
    @Test
    void aResponseBlockPastTheWireLimitLeavesTheAnswerUnattested() {
        Accepted accepted = attesting(paymentVerifier()).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.ENFORCE);
        List<ContentLabel> heavy = List.of(new ContentLabel(InfluenceClass.PRIVATE, "c".repeat(300 * 1024), "alice"));
        captureReceiverLog();

        assertNull(accepted.attest(201, PAID, heavy));
        List<String> logged = receiverWarnings();
        assertEquals(1, logged.size());
        assertTrue(logged.get(0).startsWith("response left unattested: rid=rid-1 "), logged.get(0));
    }

    @Test
    void aVerifiedRequestIsVerifiedOnceForBothTheModeAndTheAttestation() {
        attesting(paymentVerifier()).accept(paymentRequest(validHeaders(), TO_PAYMENT), null, VerificationMode.ENFORCE);

        // A second run would spend the request's nonce again and come back REPLAY.
        assertEquals(List.of("PAZTPORT_TRACE request rid=rid-1 reason=OK receiver=payment ✓ peer=none classes=-"),
                traceLines());
    }

    @Test
    void aServiceThatDoesNotVerifyRequestsAttestsAChainThatVerifiesHere() throws Exception {
        Accepted first = nonEnforcing(paymentVerifier()).accept(
                paymentRequest(headers("rid-1", "/pay", List.of(WEB)), TO_PAYMENT), null, VerificationMode.OFF);
        Accepted second = nonEnforcing(paymentVerifier()).accept(
                paymentRequest(headers("rid-2", "/pay", List.of(WEB)), TO_PAYMENT), null, VerificationMode.OFF);

        Stamp stamp = responseStamp(first.attest(201, PAID, List.of()));
        assertEquals("payment", stamp.svc());
        assertEquals("orders", stamp.rcv());
        assertEquals(first.inbound(), first.verifiedChain(), "verified here, for attestation");
        assertEquals(List.of(
                "PAZTPORT_TRACE request rid=rid-1 reason=OK receiver=payment ✓ peer=none classes=third-party",
                "PAZTPORT_TRACE request rid=rid-2 reason=OK receiver=payment ✓ peer=none classes=third-party"),
                traceLines(), "checked once each, for attestation alone");
        assertTrue(second.handOver().verified(), "it passed the live order here, for attestation");
        assertEquals(List.of(new HandOver.StampItems("gateway", null),
                new HandOver.StampItems("orders", List.of(WEB.toJson()))), second.handOver().under(Influence.NAME));
        assertEquals(2, second.inbound().size());
    }

    /**
     * A response stamp is request-shaped: on a one-stamp chain, it would be a valid origin stamp from this service.
     * So a forged chain, which anyone can write, must never be attested, whether or not the hop enforces.
     */
    @Test
    void aForgedChainIsNeverAttestedButStillServedWhereRequestsAreNotVerified() {
        for (String sig : FORGED_SIGS) {
            for (HttpReceiver hop : List.of(nonEnforcing(paymentVerifier()), attesting(paymentVerifier()))) {
                Accepted accepted = hop.accept(paymentRequest(new Headers(forgedChain("rid-" + sig, sig), null,
                        null), TO_PAYMENT), null, VerificationMode.OFF);

                assertNull(accepted.refusal(), "sig=\"" + sig + "\": not refused");
                assertFalse(accepted.attests(), "sig=\"" + sig + "\": nothing minted");
                assertNull(accepted.attest(201, PAID, List.of()), "sig=\"" + sig + "\"");
                assertNull(accepted.verifiedChain());
            }
        }
        assertTrue(events.all.isEmpty(), "checking for attestation publishes nothing");
        // Only the hop that does not verify requests checks the chain; the one switched off checks nothing.
        assertEquals(2, traceLines().size());
        for (String line : traceLines()) {
            assertTrue(line.contains(" reason=BAD_SIGNATURE receiver=payment ✗ "), line);
        }
    }

    /**
     * The attack this guards against: a compromised service sends the origin a forged one-stamp chain naming
     * another service as its sender. Were it attested, the origin's response stamp would be a genuine origin stamp
     * addressed to that service, ready to start a chain it never sent. The origin attests nothing, so there is no
     * stamp to drive the next hop with.
     */
    @Test
    void anOriginNeverAttestsAForgedChain() {
        Stamper gatewayStamper = new Stamper("gateway", "gw-1", gateway, true, () -> "r", () -> NOW);
        for (String sig : FORGED_SIGS) {
            String forged = HttpWire.encodeChain(List.of(new Stamp("orders", "x", "R", NOW, "", "x", "b",
                    "", "", "", sig)));
            for (Verifier verifier : Arrays.asList(null, paymentVerifier())) {
                Accepted accepted = HttpReceiver.builder("gateway").verifier(verifier).origin(true)
                        .stamper(gatewayStamper).build()
                        .accept(request("GET", "/find", new Headers(forged, null, null), new byte[0]), null,
                                VerificationMode.OFF);

                assertNull(accepted.refusal());
                assertFalse(accepted.attests(), "sig=\"" + sig + "\": nothing minted");
            }
        }
    }

    @Test
    void anOriginNeverAttestsAndStartsFromNothingEvenWhenTheChainVerifies() {
        Stamper ordersAsOrigin = new Stamper("orders", "ord-1", orders, true, () -> "r", () -> NOW);
        for (boolean verify : new boolean[] {true, false}) {
            Accepted accepted = HttpReceiver.builder("payment").verifier(paymentVerifier()).verifyRequests(verify)
                    .origin(true).publisher(events).stamper(ordersAsOrigin).build()
                    .accept(paymentRequest(headers("rid-" + verify, "/pay", List.of(MINE)), TO_PAYMENT), null,
                            verify ? VerificationMode.ENFORCE : VerificationMode.OFF);

            assertNull(accepted.refusal(), "verify=" + verify);
            assertNull(accepted.inbound(), "verify=" + verify + ": an origin starts a new tree");
            assertNull(accepted.verifiedChain(), "verify=" + verify);
            assertNull(accepted.blocks(), "verify=" + verify + ": nor the blocks it was sent");
            assertNull(accepted.handOver(), "verify=" + verify + ": and is handed nothing");
            assertFalse(accepted.attests(), "verify=" + verify);
        }
        assertEquals(List.of("PAZTPORT_TRACE request rid=rid-true reason=OK receiver=payment ✓ peer=none "
                + "classes=private"), traceLines(), "verified under the mode, and not again for attestation");
    }

    @Test
    void anOriginIgnoresBlocksThatDoNotRead() {
        Headers h = validHeaders();

        Accepted accepted = HttpReceiver.builder("payment").origin(true).build()
                .accept(paymentRequest(new Headers(h.chain(), h.proof(), "%%%"), TO_PAYMENT), null,
                        VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertNull(accepted.blocks(), "an origin carries none, so none is dropped");
    }

    @Test
    void aServiceWithAStampKeyButNoVerifierNeverAttests() {
        Accepted accepted = nonEnforcing(null).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertFalse(accepted.attests(), "it cannot know the chain is good");
    }

    @Test
    void verifyingRequestsNeedsAVerifierAndAPublisher() {
        assertThrows(IllegalArgumentException.class,
                () -> HttpReceiver.builder("payment").verifyRequests(true).publisher(events).build());
        assertThrows(IllegalArgumentException.class,
                () -> HttpReceiver.builder("payment").verifyRequests(true).verifier(paymentVerifier()).build());
    }

    @Test
    void aPeerWhoseCertificateNamesNoServiceIsShownQuoted() {
        String line = HttpReceiver.traceLine("rid-1", new VerifyResult(ReasonCode.PEER_MISMATCH, "", "10.0.0.9", null),
                "payment", new Peer("", "10.0.0.9"), List.of());

        assertEquals("PAZTPORT_TRACE request rid=rid-1 reason=PEER_MISMATCH receiver=payment ✗ peer=\"\" (mTLS) "
                + "classes=-", line);
    }

    @Test
    void anAuditFailureIsServedButNotAttested() {
        Accepted accepted = attesting(paymentVerifier()).accept(
                paymentRequest(validHeaders(), "{\"amount\":999}".getBytes(StandardCharsets.UTF_8)), null,
                VerificationMode.AUDIT);

        assertNull(accepted.refusal(), "audit passes the request through");
        assertFalse(accepted.attests(), "but vouches for nothing it answered");
    }

    @Test
    void aRefusalIsNotAttested() {
        Accepted accepted = attesting(paymentVerifier()).accept(
                paymentRequest(validHeaders(), "{\"amount\":999}".getBytes(StandardCharsets.UTF_8)), null,
                VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertFalse(accepted.attests());
        assertNull(accepted.attest(403, accepted.refusal().json(), List.of()));
    }

    @Test
    void withoutAnInboundChainThereIsNothingToAttestOnto() {
        Accepted accepted = nonEnforcing(paymentVerifier()).accept(paymentRequest(NONE, TO_PAYMENT), null,
                VerificationMode.OFF);

        assertNull(accepted.refusal());
        assertFalse(accepted.attests());
    }

    @Test
    void aRidTheResponseBindingCannotCarryIsLeftUnattestedWithAWarning() {
        ListAppender<ILoggingEvent> warnings = new ListAppender<>();
        Logger receiverLog = (Logger) LoggerFactory.getLogger(HttpReceiver.class);
        warnings.start();
        receiverLog.addAppender(warnings);
        receiverLog.setLevel(Level.WARN);
        receiverLog.setAdditive(false);
        try {
            // Signed and verified, but a newline cannot be a response's call id.
            Accepted accepted = attesting(paymentVerifier()).accept(
                    paymentRequest(headers("r\nx", "/pay", List.of()), TO_PAYMENT), null, VerificationMode.ENFORCE);

            assertTrue(accepted.attests());
            assertNull(accepted.attest(201, PAID, List.of()));
            assertEquals(1, warnings.list.size());
            String warning = warnings.list.get(0).getFormattedMessage();
            assertTrue(warning.startsWith("response left unattested: rid=r\\u000ax "), warning);
        } finally {
            receiverLog.detachAppender(warnings);
            receiverLog.setLevel(null);
            receiverLog.setAdditive(true);
        }
    }

    @Test
    void theAnswerHandsOutCopiesOfItsBody() {
        Accepted accepted = verifying(null).accept(paymentRequest(NONE, TO_PAYMENT), null, VerificationMode.ENFORCE);

        accepted.refusal().json()[0] = 'x';

        assertEquals("{\"reason\":\"CHAIN_MISSING\"}", text(accepted.refusal()));
        assertNotNull(HttpAnswer.refusal(403, ReasonCode.UNSAFE_SESSION));
        assertEquals("{\"reason\":\"UNSAFE_SESSION\"}", text(HttpAnswer.refusal(403, ReasonCode.UNSAFE_SESSION)));
    }

    private static final byte[] TAMPERED = "{\"amount\":999}".getBytes(StandardCharsets.UTF_8);

    @Test
    void enforceReportsTheResultItServedOn() {
        Accepted accepted = verifying(null).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.ENFORCE);

        assertNull(accepted.refusal());
        assertEquals(ReasonCode.OK, accepted.result().reason());
    }

    @Test
    void enforceReportsTheResultItRefusedFor() {
        Accepted missing = verifying(null).accept(paymentRequest(NONE, TO_PAYMENT), null, VerificationMode.ENFORCE);
        Accepted tampered = verifying(null).accept(paymentRequest(validHeaders(), TAMPERED), null,
                VerificationMode.ENFORCE);

        assertNotNull(missing.refusal());
        assertEquals(ReasonCode.CHAIN_MISSING, missing.result().reason());
        assertNotNull(tampered.refusal());
        assertEquals(ReasonCode.BINDING_MISMATCH, tampered.result().reason());
    }

    // Under enforce the verification runs first, so blocks that do not read fail it: the 403, not the 400.
    @Test
    void enforceRefusesBlocksThatDoNotReadAsItsVerificationFailure() {
        Headers h = validHeaders();

        Accepted accepted = verifying(null).accept(
                paymentRequest(new Headers(h.chain(), h.proof(), "%%%"), TO_PAYMENT), null, VerificationMode.ENFORCE);

        assertEquals(403, accepted.refusal().status());
        assertEquals(ReasonCode.EXTENSION_MISMATCH, accepted.result().reason());
    }

    @Test
    void auditReportsTheResultOfARequestItServes() {
        Accepted good = verifying(null).accept(paymentRequest(validHeaders(), TO_PAYMENT), null,
                VerificationMode.AUDIT);
        Accepted bad = verifying(null).accept(paymentRequest(validHeaders(), TAMPERED), null,
                VerificationMode.AUDIT);

        assertNull(bad.refusal());
        assertEquals(ReasonCode.OK, good.result().reason());
        assertEquals(ReasonCode.BINDING_MISMATCH, bad.result().reason());
    }

    @Test
    void auditReportsTheResultOfARequestItRefusesForBlocksThatDoNotRead() {
        Headers h = validHeaders();

        Accepted accepted = verifying(null).accept(
                paymentRequest(new Headers(h.chain(), h.proof(), "%%%"), TO_PAYMENT), null, VerificationMode.AUDIT);

        assertEquals(400, accepted.refusal().status());
        assertEquals(ReasonCode.EXTENSION_MISMATCH, accepted.result().reason());
    }

    @Test
    void anOriginThatVerifiesReportsItsResult() {
        Accepted accepted = HttpReceiver.builder("payment").verifier(paymentVerifier()).verifyRequests(true)
                .origin(true).publisher(events).build()
                .accept(paymentRequest(NONE, TO_PAYMENT), null, VerificationMode.AUDIT);

        assertEquals(ReasonCode.CHAIN_MISSING, accepted.result().reason());
    }

    @Test
    void attestationAloneReportsItsResult() {
        Accepted good = nonEnforcing(paymentVerifier()).accept(
                paymentRequest(headers("rid-1", "/pay", List.of(WEB)), TO_PAYMENT), null, VerificationMode.OFF);
        Accepted forged = nonEnforcing(paymentVerifier()).accept(
                paymentRequest(new Headers(forgedChain("rid-2", ""), null, null), TO_PAYMENT), null,
                VerificationMode.OFF);

        assertEquals(ReasonCode.OK, good.result().reason());
        assertEquals(ReasonCode.BAD_SIGNATURE, forged.result().reason());
    }

    @Test
    void nothingIsReportedWhereNothingWasVerified() {
        Headers valid = validHeaders();
        Headers unreadable = new Headers(valid.chain(), valid.proof(), "%%%");

        assertNull(verifying(null).accept(paymentRequest(valid, TO_PAYMENT), null, VerificationMode.OFF).result(),
                "switched off");
        assertNull(attesting(paymentVerifier()).accept(paymentRequest(valid, TO_PAYMENT), null,
                VerificationMode.OFF).result(), "switched off, with a stamp key");
        assertNull(plain().accept(paymentRequest(valid, TO_PAYMENT), null, VerificationMode.OFF).result(),
                "a hop that verifies nothing");
        assertNull(HttpReceiver.builder("payment").build()
                .accept(paymentRequest(valid, TO_PAYMENT), null, VerificationMode.OFF).result());
        assertNull(HttpReceiver.builder("payment").verifier(paymentVerifier()).stamper(paymentStamper())
                .origin(true).build().accept(paymentRequest(valid, TO_PAYMENT), null, VerificationMode.OFF).result(),
                "an origin that does not verify");
        assertNull(nonEnforcing(paymentVerifier()).accept(paymentRequest(NONE, TO_PAYMENT), null,
                VerificationMode.OFF).result(), "no chain, so nothing ran");
        Accepted refused = verifying(null).accept(paymentRequest(unreadable, TO_PAYMENT), null,
                VerificationMode.OFF);
        assertEquals(400, refused.refusal().status());
        assertNull(refused.result(), "blocks that do not read, with nothing verified");
    }
}
