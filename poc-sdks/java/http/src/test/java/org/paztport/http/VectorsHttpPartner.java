// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.paztport.http.VectorsHttpRules.ACTS_ON_INFLUENCE;
import static org.paztport.http.VectorsHttpRules.NOW;
import static org.paztport.http.VectorsHttpRules.OWNED;
import static org.paztport.http.VectorsHttpRules.RID;
import static org.paztport.http.VectorsHttpRules.STEERED;
import static org.paztport.http.VectorsHttpRules.arr;
import static org.paztport.http.VectorsHttpRules.obj;
import static org.paztport.http.VectorsHttpRules.textList;
import static org.paztport.http.VectorsHttpRules.textSet;
import static org.paztport.http.VectorsHttpRules.texts;
import static org.paztport.http.VectorsHttpRules.utf8;
import static org.paztport.http.VectorsHttpV5Export.entries;
import static org.paztport.http.VectorsHttpV5Export.entriesJson;
import static org.paztport.http.VectorsHttpV5Export.handOverJson;
import static org.paztport.http.VectorsHttpV5Export.hex;
import static org.paztport.http.VectorsHttpV5Export.putSettings;
import static org.paztport.http.VectorsHttpV5Export.settings;
import static org.paztport.http.VectorsHttpV5Export.tree;
import static org.paztport.http.VectorsHttpV5Export.unhex;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import org.paztport.core.RawEd25519;
import org.paztport.core.Vectors;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.influence.BoundaryInfluence;
import org.paztport.core.influence.Influence;
import org.paztport.core.influence.InfluenceClass;
import org.paztport.core.influence.InfluenceEntry;
import org.paztport.core.internal.JsonReader;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.internal.JsonWriter;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.MerkleProof;
import org.paztport.core.session.Requirement;
import org.paztport.core.session.SessionReply;
import org.paztport.core.session.SessionRequest;
import org.paztport.core.session.Sessions;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.stamp.Stamper;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.InMemoryNonceCache;
import org.paztport.core.verify.ReasonCode;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.http.VectorsHttpRules.Chains;
import org.paztport.http.VectorsHttpRules.Fixtures;
import org.paztport.http.VectorsHttpRules.Material;
import org.paztport.http.VectorsHttpRules.Sent;
import org.paztport.http.VectorsHttpRules.Service;
import org.paztport.http.boundary.BoundaryClient;
import org.paztport.http.boundary.BoundaryHooks;
import org.paztport.http.boundary.RequirementUnmetException;
import org.paztport.http.wire.HttpWire;
import org.paztport.http.wire.PaztportHeaders;
import org.paztport.http.wire.RequestBinding;

/**
 * The partner's and the egress's kinds in the {@code rules} section of {@code http-v5.json}. A partner case is a
 * script run against one {@link PartnerSessions} and its {@link PartnerReceiver}, with the handshake served by
 * {@link HttpSessions#serve} and each call entered through {@link RequestContext#accept}; its clock is set to each
 * step's time. A partner chooses each session's id from a fresh nonce of its own, so a case names its sessions
 * ({@code as}) and a call's boundary stamp is signed when the step runs, in the session it names. An egress case
 * enters one request at the egress and posts through {@link BoundaryClient} to a scripted partner on a loopback
 * port, which records what it receives.
 */
final class VectorsHttpPartner {

    static final byte[] CHARGE = "{\"charge\":100}".getBytes(StandardCharsets.UTF_8);
    static final List<String> DISABLED = List.of("POST /refund", "GET /statements/{id}");
    /** The egress's boundary key, as {@code boundaryInfluence} derives it. */
    static final byte[] BOUNDARY_KEY =
            Crypto.sha256("paztport-http-v3-vector-boundary-key".getBytes(StandardCharsets.UTF_8));

    private VectorsHttpPartner() {
    }

    // --- Partner scripts ---

    /** A partner on {@code material} that acts on influence and carries any name, pinning the shop. */
    private static ObjectNode partner(String material, int maxSessionsPerPeer, long sessionIdleMs) {
        ObjectNode p = obj();
        p.put("material", material);
        p.set("pinned", texts("shop-policy"));
        p.set("clientOrigins", texts("payment"));
        p.set("unsafeDisabled", texts(DISABLED.toArray(String[]::new)));
        p.put("maxSessionsPerPeer", maxSessionsPerPeer);
        p.put("sessionIdleMs", sessionIdleMs);
        p.put("callMaxAgeMs", VerifierConfig.CALL_MAX_AGE_MS);
        // The partner's own default: its builder holds a run to the call window unless told otherwise.
        p.put("runMaxAgeMs", VerifierConfig.CALL_MAX_AGE_MS);
        p.put("nonceTtlMs", VerifierConfig.NONCE_TTL_MS);
        putSettings(p, ACTS_ON_INFLUENCE);
        p.put("start", NOW);
        return p;
    }

    private static ObjectNode partner() {
        return partner("psp", PartnerSessions.DEFAULT_MAX_SESSIONS_PER_PEER, PartnerSessions.DEFAULT_SESSION_IDLE_MS);
    }

    static JsonNode of(String label) {
        return obj().put("of", label);
    }

    static JsonNode id(String literal) {
        return obj().put("id", literal);
    }

    /** An {@code X-Path-Session} value a call sends as written, which may name no session at all. */
    static JsonNode header(String value) {
        return obj().put("header", value);
    }

    /** A block as a case holds it, its items in the vectors' member order. */
    private static JsonNode blockJson(Block block) {
        return tree(block.toJson());
    }

    /** A block a case holds, read back as the SDK reads one. */
    private static Block block(JsonNode n) {
        return Block.parseAll("[" + Vectors.text(n) + "]").get(0);
    }

    /** One script, built step by step; each call stamped for the partner gets a rid of its own. */
    private static final class Script {

        final ObjectNode c = obj();
        final ArrayNode steps;
        final Material shop;
        private int rids;

        Script(String name, ObjectNode partner, Material shop) {
            c.put("name", name);
            c.set("partner", partner);
            this.steps = c.putArray("steps");
            this.shop = shop;
        }

        Script handshake(long at, String peer, String request, String as, ObjectNode expected) {
            return handshake(at, peer, request, null, as, expected);
        }

        Script handshakeBody(long at, String peer, byte[] body, ObjectNode expected) {
            return handshake(at, peer, null, body, null, expected);
        }

        private Script handshake(long at, String peer, String request, byte[] body, String as, ObjectNode expected) {
            ObjectNode s = steps.addObject();
            s.put("at", at);
            ObjectNode h = s.putObject("handshake");
            text(h, "peer", peer);
            text(h, "request", request);
            text(h, "body", body == null ? null : hex(body));
            text(s, "as", as);
            s.set("expected", expected);
            return this;
        }

        /** The rid the next boundary stamp gets. */
        String nextRid() {
            return "rid-b-" + (rids + 1);
        }

        /**
         * A boundary stamp from payment, in {@code sess}, over {@code body}, committing to {@code block} and to the
         * boundary route's proof, the one every stamped call here is sent with.
         */
        ObjectNode stamp(long at, JsonNode sess, String key, byte[] body, Block block) {
            return stamp(at, sess, key, body, block,
                    MerkleProof.commit(shop.proofs().get(VectorsHttpRules.BOUNDARY_ROUTE)));
        }

        /** As above, its {@code proof} the text {@code proof}: a commitment, or "" for a stamp that commits to none. */
        ObjectNode stamp(long at, JsonNode sess, String key, byte[] body, Block block, String proof) {
            ObjectNode st = obj();
            st.put("svc", "payment");
            st.put("inst", "pay-1");
            st.put("rid", nextRid());
            rids++;
            st.put("ts", at - 100);
            st.set("sess", sess);
            st.put("rcv", "psp");
            st.put("proof", proof);
            st.put("key", key);
            st.put("body", hex(body));
            st.set("block", blockJson(block));
            return st;
        }

        /** {@link VectorsHttpRules#OWNED} as the egress sends it on the next call: blinded for that call's rid. */
        List<InfluenceEntry> ownedSent() {
            return sent(OWNED, nextRid());
        }

        /** The next call's boundary block, naming influence with {@link #ownedSent()}. */
        Block owned() {
            return Influence.block(ownedSent(), List.of());
        }

        /**
         * {@code POST /charge} naming {@code session}, carrying a boundary stamp from payment made in that session,
         * or in {@code s1} when the call names none, and the block it commits to, {@link #owned()}.
         */
        ObjectNode charge(long at, String peer, JsonNode session) {
            return charge(at, peer, session, owned());
        }

        /** As {@link #charge(long, String, JsonNode)}, carrying and committing to {@code block}. */
        ObjectNode charge(long at, String peer, JsonNode session, Block block) {
            return call(peer, session, "POST", "/charge", "/charge", CHARGE,
                    stamp(at, session == null ? of("s1") : session, "payment", CHARGE, block),
                    shop.proofHeader(VectorsHttpRules.BOUNDARY_ROUTE), HttpWire.encodeBlocks(List.of(block)));
        }

        ObjectNode call(String peer, JsonNode session, String method, String target, String routePattern,
                byte[] body, ObjectNode stamp, String proofHeader, String extensionsHeader) {
            ObjectNode call = obj();
            text(call, "peer", peer);
            call.set("session", session == null ? NullNode.instance : session);
            call.put("method", method);
            call.put("target", target);
            call.put("routePattern", routePattern);
            call.put("body", hex(body));
            call.set("stamp", stamp == null ? NullNode.instance : stamp);
            text(call, "proofHeader", proofHeader);
            text(call, "extensionsHeader", extensionsHeader);
            return call;
        }

        Script call(long at, ObjectNode call, ObjectNode expected) {
            ObjectNode s = steps.addObject();
            s.put("at", at);
            s.set("call", call);
            s.set("expected", expected);
            return this;
        }

        Script charge(long at, String peer, JsonNode session, ObjectNode expected) {
            return call(at, charge(at, peer, session), expected);
        }

        /**
         * {@link #charge(long, String, JsonNode)} served in an attested session: handed the entries it carries, and
         * a trusted record allowed, since they are private and public content with owners.
         */
        Script chargeAttested(long at, String peer, JsonNode session) {
            List<InfluenceEntry> carried = ownedSent();
            return call(at, charge(at, peer, session, Influence.block(carried, List.of())), attested(carried, true));
        }
    }

    private static void text(ObjectNode o, String name, String value) {
        if (value == null) {
            o.putNull(name);
        } else {
            o.put(name, value);
        }
    }

    /** A handshake that opened a session at a partner that acts on influence, as every partner here but one does. */
    static ObjectNode opened(String status) {
        return opened(status, List.of(Influence.NAME));
    }

    /** A handshake that opened a session: its status, and the extensions the reply lists, the partner's actsOn. */
    static ObjectNode opened(String status, List<String> extensions) {
        ObjectNode e = obj();
        e.put("status", 200);
        e.putNull("error");
        e.put("sessionStatus", status);
        e.set("disabled", status.equals("unsafe") ? texts(DISABLED.toArray(String[]::new)) : arr());
        e.set("extensions", texts(extensions.toArray(String[]::new)));
        return e;
    }

    static ObjectNode handshakeError(String code) {
        ObjectNode e = obj();
        e.put("status", 400);
        e.put("error", code);
        e.putNull("sessionStatus");
        e.putNull("disabled");
        e.putNull("extensions");
        return e;
    }

    /**
     * A call served in an attested session: what the partner is handed under influence, from the one boundary stamp,
     * {@code items} (null where its block does not name influence), and whether a trusted record may be written.
     */
    static ObjectNode attested(List<InfluenceEntry> items, boolean trusted) {
        ObjectNode e = obj();
        e.putNull("refusal");
        e.put("attested", true);
        e.set("handedOn", VectorsHttpRules.handed(VectorsHttpRules.stamp("payment", items)));
        e.put("trustedRecord", trusted);
        return e;
    }

    /** As {@link #attested(List, boolean)}, for a call that also asks about a guarded public write: its reason. */
    static ObjectNode attested(List<InfluenceEntry> items, ReasonCode publicWrite, boolean trusted) {
        ObjectNode e = obj();
        e.putNull("refusal");
        e.put("attested", true);
        e.set("handedOn", VectorsHttpRules.handed(VectorsHttpRules.stamp("payment", items)));
        e.put("publicWrite", publicWrite.name());
        e.put("trustedRecord", trusted);
        return e;
    }

    /** A call served in an unsafe session: nothing handed on, and no trusted record. */
    static ObjectNode unsafe() {
        ObjectNode e = obj();
        e.putNull("refusal");
        e.put("attested", false);
        e.putNull("handedOn");
        e.put("trustedRecord", false);
        return e;
    }

    /** As {@link #unsafe()}, for a call that also asks about a guarded public write: its reason. */
    static ObjectNode unsafe(ReasonCode publicWrite) {
        ObjectNode e = obj();
        e.putNull("refusal");
        e.put("attested", false);
        e.putNull("handedOn");
        e.put("publicWrite", publicWrite.name());
        e.put("trustedRecord", false);
        return e;
    }

    /**
     * A call served in an attested session at a partner that acts on no extension: it is handed nothing under any
     * name, {@code publicWrite} is the reason a guarded public write gets where the call asks (null where it does
     * not), and no trusted record may be written.
     */
    static ObjectNode attestedActingOnNothing(ReasonCode publicWrite) {
        ObjectNode e = obj();
        e.putNull("refusal");
        e.put("attested", true);
        e.set("handedOn", obj());
        if (publicWrite != null) {
            e.put("publicWrite", publicWrite.name());
        }
        e.put("trustedRecord", false);
        return e;
    }

    /** A refused call: nothing handed on, and no handler to ask. */
    static ObjectNode refused(int status, ReasonCode reason) {
        ObjectNode e = obj();
        e.set("refusal", VectorsHttpV5Export.refusal(status, reason));
        e.put("attested", false);
        e.putNull("handedOn");
        e.putNull("trustedRecord");
        return e;
    }

    static ObjectNode refused(ReasonCode reason) {
        return refused(403, reason);
    }

    /** sessions.md, over HTTP: a call names its session, which must be one its own peer opened. */
    static ArrayNode sessionHeader(Fixtures fx) {
        Material shop = fx.material("shop");
        ArrayNode a = arr();
        Script none = new Script("no header is an unsafe session, and nothing it carries is believed", partner(),
                shop).handshake(NOW, "shop", "shop", "s1", opened("attested"));
        a.add(none.call(NOW + 1_000, none.charge(NOW + 1_000, "shop", null), unsafe()).c);
        a.add(new Script("the session this peer opened", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .chargeAttested(NOW + 1_000, "shop", of("s1")).c);
        a.add(new Script("an id that names no session", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .charge(NOW + 1_000, "shop", id("bm8tc3VjaC1zZXNzaW9u"), refused(ReasonCode.SESSION_UNKNOWN)).c);
        a.add(new Script("another peer's session", partner(), shop)
                .handshake(NOW, "clinic", "shop", "c1", opened("attested"))
                .charge(NOW + 1_000, "shop", of("c1"), refused(ReasonCode.SESSION_UNKNOWN)).c);
        a.add(new Script("the same name under another issuer", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .charge(NOW + 1_000, "shop-other-ca", of("s1"), refused(ReasonCode.SESSION_UNKNOWN)).c);
        a.add(new Script("no client certificate", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .charge(NOW + 1_000, null, of("s1"), refused(ReasonCode.SESSION_UNKNOWN)).c);
        a.add(new Script("a certificate that names no single service", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .charge(NOW + 1_000, "unnamed", of("s1"), refused(ReasonCode.SESSION_UNKNOWN)).c);
        a.add(new Script("an unsafe session believes nothing the call carries", partner(), shop)
                .handshake(NOW, "shop", "no-root", "u1", opened("unsafe"))
                .charge(NOW + 1_000, "shop", of("u1"), unsafe()).c);
        // The case above with blocks other than the stamp commits to: nothing is verified, check 9a included.
        Script unchecked = new Script("an unsafe session applies no check to the blocks the call carries", partner(),
                shop).handshake(NOW, "shop", "no-root", "u1", opened("unsafe"));
        List<InfluenceEntry> steeredSent = sent(STEERED, unchecked.nextRid());
        ObjectNode steered = unchecked.charge(NOW + 1_000, "shop", of("u1"));
        steered.put("extensionsHeader", HttpWire.encodeBlocks(List.of(Influence.block(steeredSent, List.of()))));
        a.add(unchecked.call(NOW + 1_000, steered, unsafe()).c);
        Script other = new Script("a stamp made in another session", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .handshake(NOW, "shop", "shop", "s2", opened("attested"));
        ObjectNode call = other.charge(NOW + 1_000, "shop", of("s2"));
        ((ObjectNode) call.get("stamp")).set("sess", of("s1"));
        a.add(other.call(NOW + 1_000, call, refused(ReasonCode.SESSION_UNKNOWN)).c);
        // The first case's call, with X-Path-Session present but holding only spaces and tabs: a value is read without
        // HTTP's optional whitespace, and one left empty is an absent header (wire.md, Paztport's headers).
        Script blank = new Script("a header of spaces and tabs is no header: an unsafe session, and nothing it"
                + " carries is believed", partner(), shop).handshake(NOW, "shop", "shop", "s1", opened("attested"));
        ObjectNode blankCall = blank.charge(NOW + 1_000, "shop", null);
        blankCall.set("session", header(" \t "));
        a.add(blank.call(NOW + 1_000, blankCall, unsafe()).c);
        return a;
    }

    /** sessions.md, over HTTP: sessions by id, at most N per peer, the least recently used evicted. */
    static ArrayNode sessionRegistry(Fixtures fx) {
        Material shop = fx.material("shop");
        ArrayNode a = arr();
        a.add(new Script("a peer's least recently used session is evicted", partner("psp", 2, 900_000), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .handshake(NOW + 1_000, "shop", "shop", "s2", opened("attested"))
                .chargeAttested(NOW + 2_000, "shop", of("s1"))
                .handshake(NOW + 3_000, "shop", "shop", "s3", opened("attested"))
                .charge(NOW + 4_000, "shop", of("s2"), refused(ReasonCode.SESSION_UNKNOWN))
                .chargeAttested(NOW + 5_000, "shop", of("s1"))
                .chargeAttested(NOW + 6_000, "shop", of("s3")).c);
        a.add(new Script("replicas that share a certificate are one peer", partner("psp", 2, 900_000), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .handshake(NOW + 1_000, "shop-replica", "shop", "s2", opened("attested"))
                .handshake(NOW + 2_000, "shop", "shop", "s3", opened("attested"))
                .charge(NOW + 3_000, "shop", of("s1"), refused(ReasonCode.SESSION_UNKNOWN))
                .chargeAttested(NOW + 4_000, "shop", of("s2")).c);
        a.add(new Script("another peer's handshakes evict none of this peer's", partner("psp", 2, 900_000), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .handshake(NOW + 1_000, "clinic", "shop", "c1", opened("attested"))
                .handshake(NOW + 2_000, "clinic", "shop", "c2", opened("attested"))
                .handshake(NOW + 3_000, "clinic", "shop", "c3", opened("attested"))
                .chargeAttested(NOW + 4_000, "shop", of("s1")).c);
        a.add(new Script("a handshake replaces no session", partner("psp", 2, 900_000), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .handshake(NOW + 1_000, "shop", "shop", "s2", opened("attested"))
                .chargeAttested(NOW + 2_000, "shop", of("s1"))
                .chargeAttested(NOW + 3_000, "shop", of("s2")).c);
        a.add(new Script("an idle session expires, and a call starts its idle period again",
                partner("psp", 2, 60_000), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .chargeAttested(NOW + 30_000, "shop", of("s1"))
                .chargeAttested(NOW + 89_000, "shop", of("s1"))
                .charge(NOW + 150_000, "shop", of("s1"), refused(ReasonCode.SESSION_UNKNOWN)).c);
        a.add(new Script("a handshake that opens no session changes none", partner("psp", 1, 900_000), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .handshake(NOW + 1_000, "shop", "short-nonce", null, handshakeError(HttpSessions.NO_SESSION))
                .chargeAttested(NOW + 2_000, "shop", of("s1")).c);
        return a;
    }

    /** sessions.md, over HTTP: the handshake endpoint's errors, and the peer it needs. */
    static ArrayNode handshakeErrors(Fixtures fx) {
        Material shop = fx.material("shop");
        // Each body is the shop's request in JCS member order but for the one flaw its case names, so that flaw is what
        // the reader refuses.
        JsonValue.Obj request = (JsonValue.Obj) JsonReader.wire(fx.handshake("shop"));
        byte[] stringRoot = jcs(with(request, "clientRoot", new JsonValue.Str("root")));
        byte[] nullWindow = jcs(with(request, "clientKeyringNotAfter", new JsonValue.Null()));
        byte[] unsigned = jcs(without(request, "clientKeyringSig"));
        byte[] noRingWindow = jcs(without(request, "clientKeyringNotAfter"));
        byte[] noRootWindow = jcs(with(request, "clientRoot",
                without((JsonValue.Obj) request.get("clientRoot"), "notAfter")));
        byte[] notANode = jcs(with(with(request, "clientKeyring", badNameKeyring(shop)), "clientKeyringSig",
                new JsonValue.Str(badNameKeyringSig(fx, shop))));
        // sessions.md, The request: a key that is a malformed key text refuses the request, as a key of an earlier
        // wire version, which names no suite, is; and a client root sig that is not canonical base64url opens no
        // session, there being no bytes to hash into a session id.
        String policyKey = ((JsonValue.Str) request.get("clientPolicyKey")).value();
        byte[] barePolicyKey = jcs(with(request, "clientPolicyKey",
                new JsonValue.Str(policyKey.substring(policyKey.indexOf('.') + 1))));
        Map<String, JsonValue> ring = new LinkedHashMap<>(((JsonValue.Obj) request.get("clientKeyring")).members());
        String ordersKey = ((JsonValue.Str) ring.get("orders")).value();
        ring.put("orders", new JsonValue.Str(ordersKey.substring(ordersKey.indexOf('.') + 1)));
        byte[] bareRingKey = jcs(with(request, "clientKeyring", new JsonValue.Obj(ring)));
        JsonValue.Obj root = (JsonValue.Obj) request.get("clientRoot");
        String rootSig = ((JsonValue.Str) root.get("sig")).value();
        // The same text but for its last character, whose unused bits are then not zero.
        String notCanonical = rootSig.substring(0, rootSig.length() - 1) + (rootSig.endsWith("B") ? "D" : "B");
        byte[] notCanonicalRootSig = jcs(with(request, "clientRoot",
                with(root, "sig", new JsonValue.Str(notCanonical))));
        ArrayNode a = arr();
        a.add(new Script("a body that is not JSON", partner(), shop)
                .handshakeBody(NOW, "shop", utf8("this is not JSON"), handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a JSON array", partner(), shop)
                .handshakeBody(NOW, "shop", utf8("[]"), handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a client root that is a string", partner(), shop)
                .handshakeBody(NOW, "shop", stringRoot, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a keyring window that is null", partner(), shop)
                .handshakeBody(NOW, "shop", nullWindow, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a keyring signature that is missing", partner(), shop)
                .handshakeBody(NOW, "shop", unsigned, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a keyring window that is missing", partner(), shop)
                .handshakeBody(NOW, "shop", noRingWindow, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a client root window that is missing", partner(), shop)
                .handshakeBody(NOW, "shop", noRootWindow, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a keyring name that is not a route node", partner(), shop)
                .handshakeBody(NOW, "shop", notANode, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a nonce of 15 bytes", partner(), shop)
                .handshake(NOW, "shop", "short-nonce", null, handshakeError(HttpSessions.NO_SESSION)).c);
        a.add(new Script("a clientPolicyKey that is a malformed key text", partner(), shop)
                .handshakeBody(NOW, "shop", barePolicyKey, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a clientKeyring value that is a malformed key text", partner(), shop)
                .handshakeBody(NOW, "shop", bareRingKey, handshakeError(HttpSessions.INVALID_PARAMS)).c);
        a.add(new Script("a client root sig that is not canonical base64url", partner(), shop)
                .handshakeBody(NOW, "shop", notCanonicalRootSig, handshakeError(HttpSessions.NO_SESSION)).c);
        // The length of a root's sig is not looked at: one of 63 bytes is a signature that does not verify, so the
        // session opens, unsafe (sessions.md, The session id).
        a.add(new Script("a client root signature of 63 bytes opens an unsafe session", partner(), shop)
                .handshake(NOW, "shop", "short-root-sig", "u1", opened("unsafe")).c);
        a.add(new Script("no client certificate", partner(), shop)
                .handshake(NOW, null, "shop", null, handshakeError(HttpSessions.NO_SESSION)).c);
        a.add(new Script("a certificate that names no single service", partner(), shop)
                .handshake(NOW, "unnamed", "shop", null, handshakeError(HttpSessions.NO_SESSION)).c);
        a.add(new Script("a request that opens an attested session", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested")).c);
        // The case above at a partner that acts on no extension: its reply lists what it acts on, none.
        ObjectNode actsOnNothing = partner();
        putSettings(actsOnNothing, ExtensionSettings.NONE);
        a.add(new Script("a partner that acts on no extension lists none", actsOnNothing, shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested", List.of())).c);
        a.add(new Script("a request with no client root opens an unsafe session", partner(), shop)
                .handshake(NOW, "shop", "no-root", "u1", opened("unsafe")).c);
        // wire.md, Suites, and sessions.md, Status: a pinned client key in a suite the partner does not implement
        // reads, and nothing verifies under it, whichever suite's line the client signed over. The partner pins the
        // shop's policy key under the suite name mldsa44 and the request names that key, so the pin matches and
        // only the suite stands between the request and an attested session. By hand: each opens, unsafe.
        ObjectNode pinsOther = partner();
        pinsOther.set("pinned", texts("shop-policy-mldsa44"));
        a.add(new Script("a pinned client key in a suite not implemented, the request signed over the ed25519 line,"
                + " opens an unsafe session", pinsOther, shop)
                .handshake(NOW, "shop", "relabelled-pin", "u1", opened("unsafe")).c);
        a.add(new Script("a pinned client key in a suite not implemented, the request signed over that suite's line,"
                + " opens an unsafe session", pinsOther.deepCopy(), shop)
                .handshake(NOW, "shop", "relabelled-pin-own-line", "u1", opened("unsafe")).c);
        return a;
    }

    /** The shop's keyring with one more service, named {@code a/b}: a name that is not a route node. */
    private static Map<String, String> badNameServices(Material shop) {
        Map<String, String> services = new TreeMap<>(shop.keyring().services());
        services.put("a/b", services.values().iterator().next());
        return services;
    }

    private static JsonValue.Obj badNameKeyring(Material shop) {
        Map<String, JsonValue> members = new LinkedHashMap<>();
        badNameServices(shop).forEach((name, key) -> members.put(name, new JsonValue.Str(key)));
        return new JsonValue.Obj(members);
    }

    /** The shop policy key's signature over that keyring: genuine, so only the name rule refuses the request. */
    private static String badNameKeyringSig(Fixtures fx, Material shop) {
        return Base64Url.encode(RawEd25519.sign(fx.privateKey("shop-policy"),
                KeyringFile.signingBytes(shop.policyKey(), badNameServices(shop), shop.keyring().notAfter())));
    }

    private static byte[] jcs(JsonValue.Obj o) {
        return JsonWriter.wire(o);
    }

    /** {@code o} with its member {@code name} set to {@code value}, added or replaced. */
    private static JsonValue.Obj with(JsonValue.Obj o, String name, JsonValue value) {
        Map<String, JsonValue> members = new LinkedHashMap<>(o.members());
        members.put(name, value);
        return new JsonValue.Obj(members);
    }

    /** {@code o} without its member {@code name}. */
    private static JsonValue.Obj without(JsonValue.Obj o, String name) {
        Map<String, JsonValue> members = new LinkedHashMap<>(o.members());
        members.remove(name);
        return new JsonValue.Obj(members);
    }

    /** verification.md, at a partner: a session's calls once its material expires, and the partner's own lapse. */
    static ArrayNode sessionExpiry(Fixtures fx) {
        Material shop = fx.material("shop");
        long expires = VectorsHttpRules.EXPIRES;
        ArrayNode a = arr();
        a.add(new Script("a session's calls once the client's material has expired", partner(), shop)
                .handshake(NOW, "shop", "shop-expiring", "s1", opened("attested"))
                .chargeAttested(NOW + 1_000, "shop", of("s1"))
                .chargeAttested(expires, "shop", of("s1"))
                .charge(expires + 1, "shop", of("s1"), refused(ReasonCode.POLICY_EXPIRED)).c);
        a.add(new Script("a handshake once the client's material has expired is unsafe", partner(), shop)
                .handshake(expires + 1, "shop", "shop-expiring", "u1", opened("unsafe")).c);
        a.add(new Script("the partner's own lapse makes new sessions unsafe, not earlier ones",
                partner("psp-expiring", PartnerSessions.DEFAULT_MAX_SESSIONS_PER_PEER,
                        PartnerSessions.DEFAULT_SESSION_IDLE_MS), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"))
                .handshake(expires + 1, "shop", "shop", "u1", opened("unsafe"))
                .chargeAttested(expires + 2, "shop", of("s1"))
                .charge(expires + 3, "shop", of("u1"), unsafe()).c);
        return a;
    }

    /**
     * influence.md, trusted records, at the boundary: an attested call qualifies only when its one stamp names
     * influence and holds no third-party or local-untrusted content, nor does what the handler reads once it is
     * accepted. Each stamp's block holds what the egress sends, the entries blinded for that call, as the partner
     * receives them; what the handler reads is the partner's own.
     */
    static ArrayNode partnerTrustedRecord(Fixtures fx) {
        Material shop = fx.material("shop");
        List<InfluenceEntry> thirdParty = Influence.normalise(List.of(
                new InfluenceEntry(InfluenceClass.THIRD_PARTY, "ticket:t-1", "h-ticket-1", "cid-ticket-1", null)));
        List<InfluenceEntry> untrusted = Influence.normalise(List.of(
                new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:search", "h-search-1", null, null)));
        List<InfluenceEntry> publicRead = Influence.normalise(List.of(
                new InfluenceEntry(InfluenceClass.PUBLIC, "http:faq", "h-faq-1", null, null)));
        ArrayNode a = arr();
        a.add(trustedScript("third-party content in the stamp", shop, thirdParty, List.of(), false));
        a.add(trustedScript("local-untrusted content in the stamp", shop, untrusted, List.of(), false));
        a.add(trustedScript("a clean call, then a third-party read", shop, OWNED, thirdParty, false));
        a.add(trustedScript("a clean call, then a local-untrusted read", shop, OWNED, untrusted, false));
        a.add(trustedScript("private and public content with owners, and a public read", shop, OWNED, publicRead,
                true));
        // The every-stamp rule over the one stamp the partner sees: influence named with nothing, beside not named.
        a.add(trustedScript("influence named with nothing, and a public read", shop, List.of(), publicRead, true));
        a.add(trustedScript("a boundary block that does not name influence, and a public read", shop, null,
                publicRead, false));
        a.add(ownerAwareScript(shop));
        a.add(unsafeWriteScript(shop, publicRead));
        a.add(actingOnNothingScript(shop, publicRead));
        return a;
    }

    /**
     * influence.md, Blinded influence, at the partner: it applies the owner-aware rule to the entries the boundary
     * block holds, the destination owner from its own records. Two calls carry third-party content beside alice's
     * private data; a guarded public write to bob's destination is denied, and to alice's allowed, so the rule reads
     * the owner rather than refusing any untrusted content. Neither may write a trusted record.
     */
    private static ObjectNode ownerAwareScript(Material shop) {
        Script s = new Script("third-party content beside alice's private data, written publicly to bob's"
                + " destination, then to alice's", partner(), shop).handshake(NOW, "shop", "shop", "s1",
                        opened("attested"));
        List<InfluenceEntry> toBobSent = sent(STEERED, s.nextRid());
        ObjectNode toBob = s.charge(NOW + 1_000, "shop", of("s1"), Influence.block(toBobSent, List.of()));
        toBob.put("destinationOwner", VectorsHttpRules.DESTINATION_OWNER);
        s.call(NOW + 1_000, toBob, attested(toBobSent, ReasonCode.INFLUENCE_DENIED, false));
        List<InfluenceEntry> toAliceSent = sent(STEERED, s.nextRid());
        ObjectNode toAlice = s.charge(NOW + 2_000, "shop", of("s1"), Influence.block(toAliceSent, List.of()));
        toAlice.put("destinationOwner", "alice");
        return s.call(NOW + 2_000, toAlice, attested(toAliceSent, ReasonCode.OK, false)).c;
    }

    /**
     * influence.md, What the rules read, in an unsafe session: nothing is handed on, and a guarded public write asked
     * about is decided by the owner-aware rule over what the handler read. A handler that read third-party content
     * beside alice's private data is denied a write to bob's destination, though its call carried only alice's and
     * public content; one that read a public page is allowed it, though its call carried the third-party content.
     * Neither may write a trusted record.
     */
    private static ObjectNode unsafeWriteScript(Material shop, List<InfluenceEntry> publicRead) {
        Script s = new Script("an unsafe session: a public write is judged on what the handler read, third-party"
                + " content beside alice's private data to bob's destination, then a public page", partner(), shop)
                .handshake(NOW, "shop", "no-root", "u1", opened("unsafe"));
        ObjectNode readSteered = s.charge(NOW + 1_000, "shop", of("u1"),
                Influence.block(sent(OWNED, s.nextRid()), List.of()));
        readSteered.set("read", entriesJson(STEERED));
        readSteered.put("destinationOwner", VectorsHttpRules.DESTINATION_OWNER);
        s.call(NOW + 1_000, readSteered, unsafe(ReasonCode.INFLUENCE_DENIED));
        ObjectNode readPublic = s.charge(NOW + 2_000, "shop", of("u1"),
                Influence.block(sent(STEERED, s.nextRid()), List.of()));
        readPublic.set("read", entriesJson(publicRead));
        readPublic.put("destinationOwner", VectorsHttpRules.DESTINATION_OWNER);
        return s.call(NOW + 2_000, readPublic, unsafe(ReasonCode.OK)).c;
    }

    /**
     * influence.md, Entries and The owner-aware rule, at a partner that acts on no extension: an attested call is
     * handed nothing, so a guarded public write is denied and no trusted record may be written, where a partner
     * acting on influence would allow both (the case "private and public content with owners, and a public read",
     * and alice's destination). It reads no item, so a call whose block holds an item that is not an entry is served.
     */
    private static ObjectNode actingOnNothingScript(Material shop, List<InfluenceEntry> publicRead) {
        ObjectNode actsOnNothing = partner();
        putSettings(actsOnNothing, ExtensionSettings.NONE);
        Script s = new Script("a partner that acts on no extension allows no guarded write or trusted record, and"
                + " reads no item", actsOnNothing, shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested", List.of()));
        ObjectNode owned = s.charge(NOW + 1_000, "shop", of("s1"),
                Influence.block(sent(OWNED, s.nextRid()), List.of()));
        owned.set("read", entriesJson(publicRead));
        owned.put("destinationOwner", "alice");
        s.call(NOW + 1_000, owned, attestedActingOnNothing(ReasonCode.INFLUENCE_DENIED));
        return s.call(NOW + 2_000, s.charge(NOW + 2_000, "shop", of("s1"),
                Block.of(Map.of(Influence.NAME, List.of("\"not an entry\"")), List.of())),
                attestedActingOnNothing(null)).c;
    }

    /**
     * One attested session from peer shop and a call in it whose stamp's block names influence with what the egress
     * sends for {@code stamped}, or names nothing where it is null, then {@code read}.
     */
    private static ObjectNode trustedScript(String name, Material shop, List<InfluenceEntry> stamped,
            List<InfluenceEntry> read, boolean trusted) {
        Script s = new Script(name, partner(), shop).handshake(NOW, "shop", "shop", "s1", opened("attested"));
        List<InfluenceEntry> received = stamped == null ? null : sent(stamped, s.nextRid());
        ObjectNode call = s.charge(NOW + 1_000, "shop", of("s1"),
                received == null ? Block.EMPTY : Influence.block(received, List.of()));
        if (!read.isEmpty()) {
            call.set("read", entriesJson(read));
        }
        return s.call(NOW + 1_000, call, attested(received, trusted)).c;
    }

    /** verification.md, what a refusal carries, at the boundary: the partner's refusals, the unsafe gate's included. */
    static ArrayNode boundaryRefusals(Fixtures fx) {
        Material shop = fx.material("shop");
        String proof = shop.proofHeader(VectorsHttpRules.BOUNDARY_ROUTE);
        ArrayNode a = arr();
        Script forged = new Script("a stamp signed with another key", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        Block forgedBlock = forged.owned();
        a.add(forged.call(NOW + 1_000, forged.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                forged.stamp(NOW + 1_000, of("s1"), "gateway", CHARGE, forgedBlock), proof,
                HttpWire.encodeBlocks(List.of(forgedBlock))), refused(ReasonCode.BAD_SIGNATURE)).c);
        Script altered = new Script("a body altered in transit", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        Block alteredBlock = altered.owned();
        a.add(altered.call(NOW + 1_000, altered.call("shop", of("s1"), "POST", "/charge", "/charge",
                utf8("{\"charge\":999}"), altered.stamp(NOW + 1_000, of("s1"), "payment", CHARGE, alteredBlock), proof,
                HttpWire.encodeBlocks(List.of(alteredBlock))), refused(ReasonCode.BINDING_MISMATCH)).c);
        // The stamp commits to the entries of alice's order and a public page; the header carries a third-party
        // ticket beside alice's order, both as the egress sends them on this call.
        Script other = new Script("a block other than the stamp commits to", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        Block otherBlock = Influence.block(sent(STEERED, other.nextRid()), List.of());
        a.add(other.call(NOW + 1_000, other.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                other.stamp(NOW + 1_000, of("s1"), "payment", CHARGE, other.owned()), proof,
                HttpWire.encodeBlocks(List.of(otherBlock))), refused(ReasonCode.EXTENSION_MISMATCH)).c);
        Script unreadable = new Script("blocks that cannot be read: a partner has no audit mode", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        a.add(unreadable.call(NOW + 1_000, unreadable.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                unreadable.stamp(NOW + 1_000, of("s1"), "payment", CHARGE, unreadable.owned()), proof,
                "not*base64url"), refused(ReasonCode.EXTENSION_MISMATCH)).c);
        // The first call of the next case, its block holding an item that is not an entry, which the stamp commits to.
        Script item = new Script("an item that is not an entry", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        a.add(item.call(NOW + 1_000, item.charge(NOW + 1_000, "shop", of("s1"),
                Block.of(Map.of(Influence.NAME, List.of("\"not an entry\"")), List.of())),
                refused(400, ReasonCode.INFLUENCE_MISMATCH)).c);
        // verification.md, At a partner: the boundary stamp's proof commits to the proof received (check 8b).
        // Answers by hand: each is 403 PROOF_MISMATCH, and a call refused there spends no key, so the call as the
        // egress sent it, arriving after it, is served.
        Script uncommitted = new Script("a boundary stamp that commits to no proof, sent with the boundary proof",
                partner(), shop).handshake(NOW, "shop", "shop", "s1", opened("attested"));
        Block uncommittedBlock = uncommitted.owned();
        a.add(uncommitted.call(NOW + 1_000, uncommitted.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                uncommitted.stamp(NOW + 1_000, of("s1"), "payment", CHARGE, uncommittedBlock, ""), proof,
                HttpWire.encodeBlocks(List.of(uncommittedBlock))), refused(ReasonCode.PROOF_MISMATCH)).c);
        Script elsewhere = new Script("a boundary stamp that commits to another route's proof", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        Block elsewhereBlock = elsewhere.owned();
        a.add(elsewhere.call(NOW + 1_000, elsewhere.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                elsewhere.stamp(NOW + 1_000, of("s1"), "payment", CHARGE, elsewhereBlock,
                        MerkleProof.commit(shop.proofs().get(VectorsHttpRules.MESH_ROUTE))), proof,
                HttpWire.encodeBlocks(List.of(elsewhereBlock))), refused(ReasonCode.PROOF_MISMATCH)).c);
        Script dropped = new Script("the boundary proof dropped on the way, then the call as the egress sent it",
                partner(), shop).handshake(NOW, "shop", "shop", "s1", opened("attested"));
        List<InfluenceEntry> droppedSent = dropped.ownedSent();
        Block droppedBlock = Influence.block(droppedSent, List.of());
        ObjectNode committing = dropped.stamp(NOW + 1_000, of("s1"), "payment", CHARGE, droppedBlock);
        a.add(dropped.call(NOW + 1_000, dropped.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                        committing, null, HttpWire.encodeBlocks(List.of(droppedBlock))),
                        refused(ReasonCode.PROOF_MISMATCH))
                .call(NOW + 1_500, dropped.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                        committing.deepCopy(), proof, HttpWire.encodeBlocks(List.of(droppedBlock))),
                        attested(droppedSent, true)).c);
        // The stamp holds "" and no proof arrives, so check 8b holds; the route payment/psp is then not proven
        // (check 12). By hand: 403 PATH_NOT_ALLOWED.
        Script unproven = new Script("a boundary stamp that commits to no proof, sent with no proof", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        Block unprovenBlock = unproven.owned();
        a.add(unproven.call(NOW + 1_000, unproven.call("shop", of("s1"), "POST", "/charge", "/charge", CHARGE,
                unproven.stamp(NOW + 1_000, of("s1"), "payment", CHARGE, unprovenBlock, ""), null,
                HttpWire.encodeBlocks(List.of(unprovenBlock))), refused(ReasonCode.PATH_NOT_ALLOWED)).c);
        // Check 8b comes before the peer check (10). The clinic's intake service opened this session with the
        // shop's material and sends payment's boundary stamp in it: with the proof dropped the call is
        // PROOF_MISMATCH, and as the egress stamped it, proof and all, it is PEER_MISMATCH, since the peer is not
        // the stamp's signer. By hand.
        Script stranger = new Script("the boundary proof dropped, sent by a peer that is not the stamp's signer:"
                + " PROOF_MISMATCH before PEER_MISMATCH", partner(), shop)
                .handshake(NOW, "clinic", "shop", "c1", opened("attested"));
        Block strangerBlock = stranger.owned();
        ObjectNode strangerStamp = stranger.stamp(NOW + 1_000, of("c1"), "payment", CHARGE, strangerBlock);
        a.add(stranger.call(NOW + 1_000, stranger.call("clinic", of("c1"), "POST", "/charge", "/charge", CHARGE,
                        strangerStamp, null, HttpWire.encodeBlocks(List.of(strangerBlock))),
                        refused(ReasonCode.PROOF_MISMATCH))
                .call(NOW + 1_500, stranger.call("clinic", of("c1"), "POST", "/charge", "/charge", CHARGE,
                        strangerStamp.deepCopy(), proof, HttpWire.encodeBlocks(List.of(strangerBlock))),
                        refused(ReasonCode.PEER_MISMATCH)).c);
        Script twice = new Script("the same call twice", partner(), shop)
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        List<InfluenceEntry> twiceSent = twice.ownedSent();
        ObjectNode call = twice.charge(NOW + 1_000, "shop", of("s1"));
        a.add(twice.call(NOW + 1_000, call, attested(twiceSent, true))
                .call(NOW + 1_500, call, refused(ReasonCode.REPLAY)).c);
        Script gated = new Script("endpoints switched off for unsafe sessions", partner(), shop)
                .handshake(NOW, "shop", "no-root", "u1", opened("unsafe"))
                .handshake(NOW, "shop", "shop", "s1", opened("attested"));
        gated.call(NOW + 1_000, gated.call("shop", of("u1"), "POST", "/refund", "/refund", CHARGE, null, null, null),
                refused(ReasonCode.UNSAFE_SESSION));
        gated.call(NOW + 2_000, gated.call("shop", of("u1"), "HEAD", "/statements/7", "/statements/{id}", new byte[0],
                null, null, null), refused(ReasonCode.UNSAFE_SESSION));
        gated.call(NOW + 3_000, gated.call("shop", null, "POST", "/refund", "/refund", CHARGE, null, null, null),
                refused(ReasonCode.UNSAFE_SESSION));
        gated.call(NOW + 4_000, gated.call("shop", of("u1"), "POST", "/charge", "/charge", CHARGE, null, null, null),
                unsafe());
        List<InfluenceEntry> gatedSent = gated.ownedSent();
        Block gatedBlock = Influence.block(gatedSent, List.of());
        gated.call(NOW + 5_000, gated.call("shop", of("s1"), "POST", "/refund", "/refund", CHARGE,
                gated.stamp(NOW + 5_000, of("s1"), "payment", CHARGE, gatedBlock), proof,
                HttpWire.encodeBlocks(List.of(gatedBlock))), attested(gatedSent, true));
        a.add(gated.c);
        return a;
    }

    // --- Running a partner script ---

    static ArrayNode runScript(JsonNode c, Fixtures fx) {
        JsonNode p = c.get("partner");
        AtomicLong clock = new AtomicLong(p.get("start").asLong());
        Material m = fx.material(p.get("material").asText());
        Set<String> pinned = new LinkedHashSet<>();
        p.get("pinned").forEach(k -> pinned.add(fx.publicKey(k.asText())));
        PartnerSessions sessions = PartnerSessions.builder()
                .ownRoot(m.root()).ownKeyring(m.keyring()).ownPolicyKey(m.policyKey())
                .ownService(m.entry()).ownServiceKey(fx.privateKey(m.entry())).ownReplyCert(m.replyCert())
                .pinnedClientKeys(pinned).clientOrigins(textSet(p.get("clientOrigins")))
                .unsafeDisabled(textList(p.get("unsafeDisabled")))
                .nonces(new InMemoryNonceCache(p.get("nonceTtlMs").asLong())).clock(clock::get)
                .callMaxAgeMs(p.get("callMaxAgeMs").asLong()).runMaxAgeMs(p.get("runMaxAgeMs").asLong())
                .maxSessionsPerPeer(p.get("maxSessionsPerPeer").asInt()).sessionIdleMs(p.get("sessionIdleMs").asLong())
                .extensions(settings(p))
                .build();
        PartnerReceiver receiver = new PartnerReceiver(sessions, m.entry());
        Map<String, String> opened = new HashMap<>();
        ArrayNode out = arr();
        for (JsonNode step : c.get("steps")) {
            clock.set(step.get("at").asLong());
            out.add(step.has("handshake") ? handshake(step, fx, sessions, opened)
                    : call(step.get("call"), fx, sessions, receiver, m.entry(), opened));
        }
        return out;
    }

    private static ObjectNode handshake(JsonNode step, Fixtures fx, PartnerSessions sessions,
            Map<String, String> opened) {
        JsonNode h = step.get("handshake");
        byte[] body = h.get("request").isNull() ? unhex(h.get("body")) : fx.handshake(h.get("request").asText());
        HttpAnswer answer;
        try {
            answer = HttpSessions.serve(new ByteArrayInputStream(body), fx.peer(h.get("peer")), sessions);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        JsonNode json = tree(new String(answer.json(), StandardCharsets.UTF_8));
        ObjectNode e = obj();
        e.put("status", answer.status());
        if (answer.status() == 200) {
            if (!step.get("as").isNull()) {
                opened.put(step.get("as").asText(), json.get("sess").asText());
            }
            e.putNull("error");
            e.set("sessionStatus", json.get("status"));
            e.set("disabled", json.get("disabled"));
            e.set("extensions", json.get("extensions"));
        } else {
            e.set("error", json.get("error"));
            e.putNull("sessionStatus");
            e.putNull("disabled");
            e.putNull("extensions");
        }
        return e;
    }

    /**
     * The session id a reference names: one a handshake opened, a literal id, or none; or the {@code X-Path-Session}
     * value a call sends as written, which the partner reads.
     */
    private static String sessionId(JsonNode ref, Map<String, String> opened) {
        if (ref.isNull()) {
            return null;
        }
        if (ref.has("id")) {
            return ref.get("id").asText();
        }
        if (ref.has("header")) {
            return ref.get("header").asText();
        }
        String sess = opened.get(ref.get("of").asText());
        if (sess == null) {
            throw new IllegalStateException("no session was opened as " + ref.get("of").asText());
        }
        return sess;
    }

    private static ObjectNode call(JsonNode call, Fixtures fx, PartnerSessions sessions, PartnerReceiver receiver,
            String entry, Map<String, String> opened) {
        String method = call.get("method").asText();
        String target = call.get("target").asText();
        Map<String, String> headers = new TreeMap<>();
        String sess = sessionId(call.get("session"), opened);
        if (sess != null) {
            headers.put(PaztportHeaders.SESSION, sess);
        }
        JsonNode st = call.get("stamp");
        if (!st.isNull()) {
            Stamp stamp = Stamp.sign(st.get("svc").asText(), st.get("inst").asText(), st.get("rid").asText(),
                    st.get("ts").asLong(), sessionId(st.get("sess"), opened), st.get("rcv").asText(),
                    RequestBinding.compute(method, target, unhex(st.get("body"))), block(st.get("block")).commit(),
                    st.get("proof").asText(), "", fx.privateKey(st.get("key").asText()));
            headers.put(PaztportHeaders.CHAIN, HttpWire.encodeChain(List.of(stamp)));
        }
        if (!call.get("proofHeader").isNull()) {
            headers.put(PaztportHeaders.PROOF, call.get("proofHeader").asText());
        }
        if (!call.get("extensionsHeader").isNull()) {
            headers.put(PaztportHeaders.EXTENSIONS, call.get("extensionsHeader").asText());
        }
        InboundRequest request = new InboundRequest(method, target, headers, unhex(call.get("body")));
        ObjectNode e = obj();
        try (RequestContext.Entered<PartnerAccepted> entered = RequestContext.accept(receiver, request,
                fx.peer(call.get("peer")))) {
            PartnerAccepted a = entered.result();
            HttpAnswer refusal = a.refusal();
            // As an adapter does: an unsafe session's switched-off endpoints are refused before the handler runs.
            if (refusal == null && !a.attested()
                    && sessions.unsafeEndpoints().refuses(method, call.get("routePattern").asText())) {
                refusal = UnsafeEndpoints.refusal();
            }
            if (refusal == null) {
                e.putNull("refusal");
            } else {
                ObjectNode r = e.putObject("refusal");
                r.put("status", refusal.status());
                r.put("body", hex(refusal.json()));
            }
            e.put("attested", refusal == null && a.attested());
            e.set("handedOn", handOverJson(refusal == null ? a.handOver() : null));
            // A call that names a destination owner asks about a guarded public write too.
            boolean asksWrite = call.has("destinationOwner");
            if (refusal == null) {
                if (call.has("read")) {
                    RequestContext.addInfluence(entries(call.get("read")).toArray(InfluenceEntry[]::new));
                }
                PublicWrites writes = new PublicWrites(entry);
                if (asksWrite) {
                    e.put("publicWrite", writes.decide(call.get("destinationOwner").asText()).name());
                }
                e.put("trustedRecord", writes.shapedOnlyByTrusted());
            } else {
                if (asksWrite) {
                    e.putNull("publicWrite");
                }
                e.putNull("trustedRecord");
            }
        }
        return e;
    }

    // --- The egress ---

    /**
     * The egress, payment, which calls the partner's entry psp; its boundary key is {@link #BOUNDARY_KEY}. It acts on
     * influence and requires nothing of the partner unless a case says otherwise.
     */
    private static ObjectNode egressConfig() {
        ObjectNode e = obj();
        e.put("svc", "payment");
        e.put("inst", "pay-1");
        e.put("material", "shop");
        e.put("partner", "psp");
        e.put("partnerPolicyKey", "psp-policy");
        e.put("boundaryKey", Base64Url.encode(BOUNDARY_KEY));
        e.put("sessionIdleMs", 600_000);
        putSettings(e, ACTS_ON_INFLUENCE);
        e.set("requires", arr());
        e.put("continueWithout", false);
        return e;
    }

    /** The request the egress was handed, entered at payment as a receiver case enters it. */
    private static ObjectNode inbound(Service service, String mode, Sent sent, Chains ch) {
        ObjectNode c = VectorsHttpRules.receiverCase("inbound", service, mode, ch.request(sent));
        c.remove(List.of("name", "uses", "read", "destinationOwner"));
        return c;
    }

    /**
     * An egress case: the default egress handed {@code inbound} (null for none) posts {@code posts} times to a
     * partner that answers its full handshakes with {@code handshakes} in turn, the replacement with
     * {@code replacement}, its replies listing no extension, and its calls with {@code answers} in turn.
     */
    private static ObjectNode egressCase(String name, JsonNode inbound, List<String> handshakes, String replacement,
            List<ObjectNode> answers, int posts) {
        ObjectNode c = obj();
        c.put("name", name);
        c.set("egress", egressConfig());
        c.set("inbound", inbound == null ? NullNode.instance : inbound);
        ObjectNode script = c.putObject("partnerScript");
        script.set("handshakes", texts(handshakes.toArray(String[]::new)));
        script.put("replacement", replacement);
        script.set("extensions", arr());
        ArrayNode calls = script.putArray("calls");
        answers.forEach(calls::add);
        ArrayNode p = c.putArray("posts");
        for (int i = 0; i < posts; i++) {
            ObjectNode post = p.addObject();
            post.put("path", "/charge");
            post.put("body", hex(CHARGE));
        }
        return c;
    }

    /** {@code c} with its egress requiring {@code required} of the partner, going on without them with the switch. */
    private static ObjectNode requiring(ObjectNode c, boolean continueWithout, String... required) {
        ObjectNode e = (ObjectNode) c.get("egress");
        e.set("requires", texts(required));
        e.put("continueWithout", continueWithout);
        return c;
    }

    /** {@code c} with every reply of its partner listing {@code names}, sorted, as the extensions it acts on. */
    private static ObjectNode listing(ObjectNode c, String... names) {
        ((ObjectNode) c.get("partnerScript")).set("extensions", texts(names));
        return c;
    }

    private static ObjectNode answer(int status, byte[] body) {
        ObjectNode a = obj();
        a.put("status", status);
        a.put("body", hex(body));
        return a;
    }

    private static ObjectNode posted(String outcome, Integer status, Boolean attested) {
        ObjectNode p = obj();
        p.put("outcome", outcome);
        if (status == null) {
            p.putNull("status");
            p.putNull("attested");
        } else {
            p.put("status", status);
            p.put("attested", attested);
        }
        return p;
    }

    private static ObjectNode handshakeReceived(boolean clientRoot) {
        ObjectNode r = obj();
        r.putObject("handshake").put("clientRoot", clientRoot);
        return r;
    }

    /**
     * A call received in the session the {@code session}-th thing received opened, carrying the boundary stamp over
     * {@code block}, the proof and the block; or, where {@code block} is null, the session id alone.
     */
    private static ObjectNode callReceived(int session, Block block, Material shop) {
        ObjectNode r = obj();
        ObjectNode call = r.putObject("call");
        call.put("method", "POST");
        call.put("path", "/charge");
        call.put("body", hex(CHARGE));
        call.put("session", session);
        if (block == null) {
            call.putNull("stamps");
            call.putNull("stampSession");
            call.putNull("proof");
            call.putNull("blocks");
            return r;
        }
        ObjectNode stamp = call.putArray("stamps").addObject();
        stamp.put("v", 5);
        stamp.put("svc", "payment");
        stamp.put("inst", "pay-1");
        stamp.put("rid", RID);
        stamp.put("ts", NOW);
        stamp.put("rcv", "psp");
        stamp.put("bind", RequestBinding.compute("POST", "/charge", CHARGE));
        stamp.put("ext", block.commit());
        // The boundary stamp commits to the proof the egress sends with it, the boundary route's.
        stamp.put("proof", MerkleProof.commit(shop.proofs().get(VectorsHttpRules.BOUNDARY_ROUTE)));
        stamp.put("prev", "");
        call.put("stampSession", session);
        call.set("proof", tree(shop.proofs().get(VectorsHttpRules.BOUNDARY_ROUTE).toJson()));
        call.set("blocks", tree(Block.toJson(List.of(block))));
        return r;
    }

    /** The boundary block naming influence with {@code held} blinded, requiring {@code requires} of the partner. */
    private static Block blinded(List<InfluenceEntry> held, String... requires) {
        return Influence.block(sent(held, RID), List.of(requires));
    }

    /**
     * What the egress, payment, sends the partner psp for {@code held} on the call with rid {@code rid}: one entry per
     * class and owner, blinded under {@link #BOUNDARY_KEY} (influence.md, Blinded influence).
     */
    private static List<InfluenceEntry> sent(List<InfluenceEntry> held, String rid) {
        return BoundaryInfluence.reduce(held, BOUNDARY_KEY, rid, "psp", "payment");
    }

    private static InfluenceEntry fromPartner(int status, byte[] body) {
        return new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:psp", HttpWire.resultHash(status, body), null,
                null);
    }

    private static ObjectNode egressExpected(List<ObjectNode> posts, List<ObjectNode> received,
            List<InfluenceEntry> added) {
        ObjectNode e = obj();
        ArrayNode p = e.putArray("posts");
        posts.forEach(p::add);
        ArrayNode r = e.putArray("received");
        received.forEach(r::add);
        e.set("added", entriesJson(added));
        return e;
    }

    /** sessions.md, between organisations: what the egress signs and sends, and when it sends nothing. */
    static ArrayNode egress(Fixtures fx, Chains ch) {
        Material shop = fx.material("shop");
        byte[] ok = utf8("{\"ok\":true}");
        ObjectNode verified = inbound(Service.PAYMENT, "enforce", ch.owned, ch);
        List<InfluenceEntry> afterOk = List.of(fromPartner(200, ok));
        List<ObjectNode> okOnce = List.of(answer(200, ok));
        ArrayNode a = arr();
        a.add(egressCase("attested: one boundary stamp, and the influence blinded", verified, List.of("attested"),
                "unsafe", okOnce, 1).set("expected", egressExpected(List.of(posted("answered", 200, true)),
                        List.of(handshakeReceived(true), callReceived(0, blinded(OWNED), shop)), afterOk)));
        a.add(egressCase("unsafe: the session id and nothing else", verified, List.of("unsafe"), "unsafe", okOnce, 1)
                .set("expected", egressExpected(List.of(posted("answered", 200, false)),
                        List.of(handshakeReceived(true), callReceived(0, null, shop)), afterOk)));
        a.add(egressCase("a handshake answered 404 is followed by the replacement", verified, List.of("notFound"),
                "unsafe", okOnce, 1).set("expected", egressExpected(List.of(posted("answered", 200, false)),
                        List.of(handshakeReceived(true), handshakeReceived(false), callReceived(1, null, shop)),
                        afterOk)));
        a.add(egressCase("a reply under a key other than the pinned one is followed by the replacement", verified,
                List.of("wrongKey"), "unsafe", okOnce, 1).set("expected", egressExpected(
                        List.of(posted("answered", 200, false)),
                        List.of(handshakeReceived(true), handshakeReceived(false), callReceived(1, null, shop)),
                        afterOk)));
        a.add(egressCase("the replacement's session is unsafe whatever its reply says", verified,
                List.of("notFound"), "attested", okOnce, 1).set("expected", egressExpected(
                        List.of(posted("answered", 200, false)),
                        List.of(handshakeReceived(true), handshakeReceived(false), callReceived(1, null, shop)),
                        afterOk)));
        byte[] unknown = utf8("{\"reason\":\"SESSION_UNKNOWN\"}");
        // The second call's block carries what was handed on and the first reply, which this service added.
        List<InfluenceEntry> heldSecond = new ArrayList<>(OWNED);
        heldSecond.add(fromPartner(403, unknown));
        a.add(egressCase("SESSION_UNKNOWN drops the session, and the next call opens another", verified,
                List.of("attested", "attested"), "unsafe", List.of(answer(403, unknown), answer(200, ok)), 2)
                .set("expected", egressExpected(
                        List.of(posted("answered", 403, true), posted("answered", 200, true)),
                        List.of(handshakeReceived(true), callReceived(0, blinded(OWNED), shop),
                                handshakeReceived(true), callReceived(2, blinded(heldSecond), shop)),
                        List.of(fromPartner(403, unknown), fromPartner(200, ok)))));
        a.add(egressCase("a replacement answered 404 too: the call fails, and nothing of it is sent", verified,
                List.of("notFound"), "notFound", List.of(), 1).set("expected", egressExpected(
                        List.of(posted("failed", null, null)),
                        List.of(handshakeReceived(true), handshakeReceived(false)), List.of())));
        // The partner is scripted to answer nothing, so any handshake or call from these fails the replay.
        List<ObjectNode> nothing = List.of(posted("refused", null, null));
        a.add(egressCase("a chain that failed in audit mode: nothing is sent", inbound(Service.PAYMENT, "audit",
                ch.forged, ch), List.of(), "unsafe", List.of(), 1)
                .set("expected", egressExpected(nothing, List.of(), List.of())));
        a.add(egressCase("a hop that is off: nothing is sent", inbound(Service.PAYMENT, "off", ch.clean, ch),
                List.of(), "unsafe", List.of(), 1).set("expected", egressExpected(nothing, List.of(), List.of())));
        a.add(egressCase("a service with no verifier: nothing is sent", inbound(Service.NO_VERIFIER, null, ch.owned,
                ch), List.of(), "unsafe", List.of(), 1).set("expected", egressExpected(nothing, List.of(),
                        List.of())));
        a.add(egressCase("an origin: nothing is sent", inbound(new Service("payment", "pay-1", true, true), null,
                ch.owned, ch), List.of(), "unsafe", List.of(), 1)
                .set("expected", egressExpected(nothing, List.of(), List.of())));
        a.add(egressCase("outside any request: nothing is sent", null, List.of(), "unsafe", List.of(), 1)
                .set("expected", egressExpected(nothing, List.of(), List.of())));

        // sessions.md, A client that requires extensions, for the egress (Between organisations, step 6).
        List<ObjectNode> withheld = List.of(posted("withheld", null, null));
        a.add(listing(requiring(egressCase("a requirement the reply lists: calls, the boundary block requiring it",
                verified, List.of("attested"), "unsafe", okOnce, 1), false, Influence.NAME), Influence.NAME)
                .set("expected", egressExpected(List.of(posted("answered", 200, true)),
                        List.of(handshakeReceived(true), callReceived(0, blinded(OWNED, Influence.NAME), shop)),
                        afterOk)));
        a.add(requiring(egressCase("a requirement the reply does not list: no call, and no replacement", verified,
                List.of("attested"), "unsafe", List.of(), 1), false, Influence.NAME)
                .set("expected", egressExpected(withheld, List.of(handshakeReceived(true)), List.of())));
        a.add(listing(requiring(egressCase("a requirement of two names the reply lists one of: no call", verified,
                List.of("attested"), "unsafe", List.of(), 1), false, VectorsHttpRules.EXAMPLE, Influence.NAME),
                Influence.NAME).set("expected", egressExpected(withheld, List.of(handshakeReceived(true)),
                        List.of())));
        a.add(listing(requiring(egressCase("the switch, after a reply that lists one of two required names: calls,"
                + " requiring that one", verified, List.of("attested"), "unsafe", okOnce, 1), true,
                VectorsHttpRules.EXAMPLE, Influence.NAME), Influence.NAME)
                .set("expected", egressExpected(List.of(posted("answered", 200, true)),
                        List.of(handshakeReceived(true), callReceived(0, blinded(OWNED, Influence.NAME), shop)),
                        afterOk)));
        a.add(requiring(egressCase("an unsafe reply to an egress with a requirement: no call", verified,
                List.of("unsafe"), "unsafe", List.of(), 1), false, Influence.NAME)
                .set("expected", egressExpected(withheld, List.of(handshakeReceived(true)), List.of())));
        a.add(requiring(egressCase("an unsafe reply, and the switch: the session id and nothing else", verified,
                List.of("unsafe"), "unsafe", okOnce, 1), true, Influence.NAME)
                .set("expected", egressExpected(List.of(posted("answered", 200, false)),
                        List.of(handshakeReceived(true), callReceived(0, null, shop)), afterOk)));
        a.add(requiring(egressCase("the replacement's session, to an egress with a requirement: no call", verified,
                List.of("notFound"), "unsafe", List.of(), 1), false, Influence.NAME)
                .set("expected", egressExpected(withheld, List.of(handshakeReceived(true), handshakeReceived(false)),
                        List.of())));

        // influence.md, Blinded influence: the block names influence only where every internal stamp does.
        a.add(egressCase("an internal stamp whose block does not name influence: the boundary block names nothing",
                inbound(Service.PAYMENT, "enforce", ch.unnamedOrigin, ch), List.of("attested"), "unsafe", okOnce, 1)
                .set("expected", egressExpected(List.of(posted("answered", 200, true)),
                        List.of(handshakeReceived(true), callReceived(0, Block.EMPTY, shop)), afterOk)));
        a.add(egressCase("every internal stamp naming influence, with none held: the block names it with []",
                inbound(Service.PAYMENT, "enforce", ch.clean, ch), List.of("attested"), "unsafe", okOnce, 1)
                .set("expected", egressExpected(List.of(posted("answered", 200, true)),
                        List.of(handshakeReceived(true), callReceived(0, blinded(List.of()), shop)), afterOk)));
        ObjectNode silent = egressCase("an egress that does not act on influence: the block names nothing", verified,
                List.of("attested"), "unsafe", okOnce, 1);
        putSettings((ObjectNode) silent.get("egress"), ExtensionSettings.NONE);
        a.add(silent.set("expected", egressExpected(List.of(posted("answered", 200, true)),
                List.of(handshakeReceived(true), callReceived(0, Block.EMPTY, shop)), afterOk)));
        return a;
    }

    /** Runs one egress case against a scripted partner, and answers in the shape of its {@code expected}. */
    static ObjectNode runEgress(JsonNode c, Fixtures fx) {
        JsonNode cfg = c.get("egress");
        JsonNode inbound = c.get("inbound");
        long now = inbound.isNull() ? NOW : inbound.get("now").asLong();
        Material shop = fx.material(cfg.get("material").asText());
        String svc = cfg.get("svc").asText();
        ArrayNode posts = arr();
        ObjectNode e = obj();
        try (ScriptedPartner partner = ScriptedPartner.start(fx, c.get("partnerScript"), shop.keyring());
                BoundaryClient egress = BoundaryHooks.millis(BoundaryHooks.nanos(BoundaryClient.builder()
                        .stamper(new Stamper(svc, cfg.get("inst").asText(), fx.privateKey(svc), false,
                                () -> "unused", () -> now))
                        .bundle(shop.bundle(svc)).ownRoot(shop.root()).ownKeyring(shop.keyring())
                        .ownPolicyKey(shop.policyKey()).partner(cfg.get("partner").asText()).partnerUrl(partner.url())
                        .pinnedPartnerKey(fx.publicKey(cfg.get("partnerPolicyKey").asText()))
                        .blindingKey(Base64Url.decode(cfg.get("boundaryKey").asText()))
                        .extensions(settings(cfg))
                        .requires(Requirement.of(textSet(cfg.get("requires")), cfg.get("continueWithout").asBoolean()))
                        .http(HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                                .connectTimeout(Duration.ofSeconds(5))
                                .sslContext(StubPartner.fixtureContext("payment")).build())
                        .sessionIdleMs(cfg.get("sessionIdleMs").asLong()), () -> 0L), () -> now)
                        .build()) {
            List<InfluenceEntry> added = List.of();
            if (inbound.isNull()) {
                post(egress, c.get("posts"), posts);
            } else {
                try (RequestContext.Entered<Accepted> entered = RequestContext.accept(
                        VectorsHttpRules.receiver(inbound, fx), VectorsHttpRules.inbound(inbound.get("request")),
                        VectorsHttpRules.peer(inbound.get("peer")), VectorsHttpRules.mode(inbound.get("mode")))) {
                    if (entered.result().refusal() != null) {
                        throw new IllegalStateException(c.get("name").asText() + ": the egress refused the request");
                    }
                    post(egress, c.get("posts"), posts);
                    added = RequestContext.added();
                }
            }
            e.set("posts", posts);
            e.set("received", partner.received(c.get("name").asText()));
            e.set("added", entriesJson(added));
        }
        return e;
    }

    private static void post(BoundaryClient egress, JsonNode posts, ArrayNode out) {
        for (JsonNode p : posts) {
            try {
                BoundaryClient.Response r = egress.post(p.get("path").asText(), unhex(p.get("body")));
                out.add(posted("answered", r.status(), r.attested()));
            } catch (RequirementUnmetException e) {
                out.add(posted("withheld", null, null));
            } catch (IllegalStateException e) {
                out.add(posted(BoundaryHooks.NO_VERIFIED_CHAIN.equals(e.getMessage()) ? "refused" : "failed", null,
                        null));
            }
        }
    }

    /**
     * A partner reduced to a script, on a loopback port over HTTPS with the fixture certificate: each handshake with a
     * client root takes the next answer from {@code handshakes} ({@code attested} or {@code unsafe}, a genuine reply
     * in the entry-key form from the {@code psp} material; {@code notFound}, a 404; {@code wrongKey}, a reply in the
     * policy-key form signed by and naming {@code stranger-policy}); one with none is answered as
     * {@code replacement} says, signed genuinely; every reply lists {@code extensions}; each call takes the next of
     * {@code calls}. It records everything it receives, and the session id each reply issued. A handshake or call the
     * script has no answer for is answered 500 and fails the replay, as does a boundary stamp whose signature does not
     * verify under the egress's keyring key for its {@code svc}, over the {@code sess} it carries.
     */
    static final class ScriptedPartner implements AutoCloseable {

        private record Received(String method, String path, Map<String, String> headers, byte[] body,
                Boolean clientRoot, String issued) {
        }

        private final Fixtures fx;
        private final Material psp;
        private final KeyringFile egressKeyring;
        private final List<String> beyondScript = new ArrayList<>();
        private final Deque<String> handshakes = new ArrayDeque<>();
        private final String replacement;
        private final List<String> extensions;
        private final Deque<JsonNode> calls = new ArrayDeque<>();
        private final List<Received> received = new ArrayList<>();
        private final HttpsServer server;
        private final ExecutorService executor = Executors.newSingleThreadExecutor();

        static ScriptedPartner start(Fixtures fx, JsonNode script, KeyringFile egressKeyring) {
            try {
                return new ScriptedPartner(fx, script, egressKeyring);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        private ScriptedPartner(Fixtures fx, JsonNode script, KeyringFile egressKeyring) throws IOException {
            this.fx = fx;
            this.psp = fx.material("psp");
            this.egressKeyring = egressKeyring;
            script.get("handshakes").forEach(h -> handshakes.add(h.asText()));
            this.replacement = script.get("replacement").asText();
            this.extensions = textList(script.get("extensions"));
            script.get("calls").forEach(calls::add);
            server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.setHttpsConfigurator(new HttpsConfigurator(StubPartner.fixtureContext("payment")));
            server.setExecutor(executor);
            server.createContext("/", this::handle);
            server.start();
        }

        URI url() {
            return URI.create("https://127.0.0.1:" + server.getAddress().getPort());
        }

        private synchronized void handle(HttpExchange exchange) throws IOException {
            try (exchange) {
                byte[] body = exchange.getRequestBody().readAllBytes();
                Map<String, String> headers = new HashMap<>();
                exchange.getRequestHeaders().forEach((k, v) -> headers.put(k.toLowerCase(), v.get(0)));
                String path = exchange.getRequestURI().getRawPath();
                if (!path.equals(HttpSessions.PATH)) {
                    received.add(new Received(exchange.getRequestMethod(), path, headers, body, null, null));
                    JsonNode a = calls.poll();
                    if (a == null) {
                        beyondScript.add("a call to " + path);
                        send(exchange, 500, new byte[0]);
                        return;
                    }
                    send(exchange, a.get("status").asInt(), unhex(a.get("body")));
                    return;
                }
                SessionRequest req = SessionRequest.parse(body);
                boolean root = req.clientRoot() != null;
                String answer = root ? handshakes.poll() : replacement;
                if (answer == null) {
                    received.add(new Received("POST", path, headers, body, root, null));
                    beyondScript.add("a handshake");
                    send(exchange, 500, new byte[0]);
                    return;
                }
                if ("notFound".equals(answer)) {
                    received.add(new Received("POST", path, headers, body, root, null));
                    send(exchange, 404, new byte[0]);
                    return;
                }
                String nonce = Sessions.newNonce();
                String sess = Sessions.deriveSessionId(root ? req.clientRoot().sig() : null, psp.root().sig(),
                        req.nonce(), nonce, req.clientPolicyKey(), req.clientKeyring());
                SessionReply reply;
                if ("wrongKey".equals(answer)) {
                    reply = Sessions.signReply(new SessionReply(psp.root(), fx.publicKey("stranger-policy"),
                            psp.keyring().services(), null, null, null, nonce, sess, "attested", List.of(),
                            extensions, null), fx.privateKey("stranger-policy"));
                } else {
                    reply = Sessions.signReply(new SessionReply(psp.root(), psp.policyKey(), psp.keyring().services(),
                            psp.keyring().sig(), psp.keyring().notAfter(), psp.replyCert(), nonce, sess, answer,
                            answer.equals("unsafe") ? DISABLED : List.of(), extensions, null),
                            fx.privateKey(psp.entry()));
                }
                received.add(new Received("POST", path, headers, body, root, sess));
                send(exchange, 200, utf8(reply.toJson()));
            }
        }

        private static void send(HttpExchange exchange, int status, byte[] body) throws IOException {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        }

        /**
         * What it received, each call's session named by the position of the handshake whose reply issued it; fails
         * the case {@code name} when something came that the script had no answer for, or a boundary stamp's
         * signature does not verify.
         */
        synchronized ArrayNode received(String name) {
            assertEquals(List.of(), beyondScript, name + ": received beyond the partner's script");
            ArrayNode out = arr();
            for (Received r : received) {
                if (r.clientRoot() != null) {
                    out.add(handshakeReceived(r.clientRoot()));
                    continue;
                }
                ObjectNode call = obj();
                call.put("method", r.method());
                call.put("path", r.path());
                call.put("body", hex(r.body()));
                index(call, "session", r.headers().get(PaztportHeaders.SESSION.toLowerCase()));
                String chain = r.headers().get(PaztportHeaders.CHAIN.toLowerCase());
                if (chain == null) {
                    call.putNull("stamps");
                    call.putNull("stampSession");
                } else {
                    ArrayNode stamps = (ArrayNode) tree(HttpWire.decodeChain(chain));
                    VectorsHttpRules.stamps(stamps).forEach(s -> assertTrue(signedBySvc(s),
                            name + ": a boundary stamp's signature does not verify under " + s.svc() + "'s key"));
                    String made = stamps.get(0).get("sess").asText();
                    stamps.forEach(s -> ((ObjectNode) s).remove(List.of("sess", "sig")));
                    call.set("stamps", stamps);
                    index(call, "stampSession", made);
                }
                String proof = r.headers().get(PaztportHeaders.PROOF.toLowerCase());
                call.set("proof", proof == null ? NullNode.instance : tree(HttpWire.decodeProof(proof)));
                String blocks = r.headers().get(PaztportHeaders.EXTENSIONS.toLowerCase());
                call.set("blocks", blocks == null ? NullNode.instance : tree(HttpWire.decodeBlocks(blocks)));
                ObjectNode o = obj();
                o.set("call", call);
                out.add(o);
            }
            return out;
        }

        /** Whether {@code stamp}'s signature, over its own fields, verifies under its signer's key in the keyring. */
        private boolean signedBySvc(Stamp stamp) {
            String key = egressKeyring.services().get(stamp.svc());
            return key != null && stamp.verifiesUnder(VerifyKey.parse(key));
        }

        /** The position of the handshake whose reply issued {@code sess}, or null when none did. */
        private void index(ObjectNode o, String name, String sess) {
            for (int i = 0; i < received.size(); i++) {
                if (sess != null && sess.equals(received.get(i).issued())) {
                    o.put(name, i);
                    return;
                }
            }
            o.putNull(name);
        }

        @Override
        public void close() {
            server.stop(0);
            executor.shutdownNow();
        }
    }

    // --- Replaying ---

    static void assertAll(JsonNode rules, Fixtures fx) {
        for (String kind : List.of("sessionHeader", "sessionRegistry", "handshakeErrors", "sessionExpiry",
                "boundaryRefusals", "partnerTrustedRecord")) {
            for (JsonNode c : rules.get(kind)) {
                ArrayNode actual = runScript(c, fx);
                JsonNode steps = c.get("steps");
                assertEquals(steps.size(), actual.size(), kind + ": " + c.get("name").asText());
                for (int i = 0; i < steps.size(); i++) {
                    assertEquals(steps.get(i).get("expected"), actual.get(i),
                            kind + ": " + c.get("name").asText() + ", step " + i);
                }
            }
        }
        for (JsonNode c : rules.get("egress")) {
            assertEquals(c.get("expected"), runEgress(c, fx), "egress: " + c.get("name").asText());
        }
    }
}
