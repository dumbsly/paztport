// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.session;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.internal.JsonReader;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.internal.JsonWriter;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.SignedRoot;

class SessionsTest {

    private static final long NOW = 1_767_225_600_000L;
    /** The roots' and keyrings' window, 2028-01-01: unlike any certificate's, so a test can rewrite one. */
    private static final long NOT_AFTER = 1_830_297_600_000L;
    private static final long MAX_SAFE = (1L << 53) - 1;

    private final SigningKey clientPolicy = SigningKey.generate();
    private final SigningKey serverPolicy = SigningKey.generate();
    private final String clientKey = key(clientPolicy);
    private final String serverKey = key(serverPolicy);
    private final Map<String, String> clientRing = Map.of("session", "mldsa44.AAAA");
    private final SignedRoot clientRoot =
            SignedRoot.sign(Crypto.sha256("c".getBytes()), "v1", NOT_AFTER, clientPolicy);
    private final SignedRoot serverRoot =
            SignedRoot.sign(Crypto.sha256("s".getBytes()), "v1", NOT_AFTER, serverPolicy);
    private final KeyringFile clientKeyring = KeyringFile.sign(clientRing, clientKey,
            NOT_AFTER, clientPolicy);
    private final KeyringFile serverKeyring = KeyringFile.sign(Map.of("pay", "mldsa44.AAAB"), serverKey,
            NOT_AFTER, serverPolicy);

    private static String key(SigningKey pair) {
        return pair.verifyKey().text();
    }

    private SessionRequest request(SignedRoot root) {
        return SessionRequest.of(root, clientKey, clientKeyring, Sessions.newNonce());
    }

    /** The server's status for {@code req} at {@code NOW}: its own root and keyring, the client's key pinned. */
    private String status(SessionRequest req) {
        return Sessions.status(req, serverRoot, serverKeyring, serverPolicy.verifyKey(), Set.of(clientKey), NOW);
    }

    private SessionReply reply(SessionRequest req, SignedRoot root, String status) {
        return reply(req, root, status, List.of());
    }

    private SessionReply reply(SessionRequest req, SignedRoot root, String status, List<String> extensions) {
        String nonce = Sessions.newNonce();
        String sess = Sessions.deriveSessionId(req.clientRoot() == null ? null : req.clientRoot().sig(),
                root == null ? null : root.sig(), req.nonce(), nonce, req.clientPolicyKey(), req.clientKeyring());
        // The policy-key form: no keyring signature or certificate, signed by the policy key.
        return Sessions.signReply(new SessionReply(root, serverKey, Map.of("pay", "mldsa44.AAAB"), null, null, null,
                nonce, sess, status, status.equals("attested") ? List.of() : List.of("send"), extensions, null),
                serverPolicy);
    }

    /** A message's JSON value, read from its wire text as the SDK reads it, so a test can alter it. */
    private static JsonValue.Obj tree(String json) {
        return (JsonValue.Obj) JsonReader.wireText(json);
    }

    private static JsonValue.Obj wire(SessionReply r) {
        return tree(r.toJson());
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

    private static JsonValue.Obj member(JsonValue.Obj o, String name) {
        return (JsonValue.Obj) o.get(name);
    }

    /** The values of other types a member that must be an integer is given. */
    private static final List<JsonValue> NOT_INTEGERS = List.of(new JsonValue.Str("x"), new JsonValue.Null(),
            new JsonValue.Bool(true), new JsonValue.Obj(Map.of()), new JsonValue.Arr(List.of()));

    /** The numbers no reader reads, each in place of {@link #NOT_AFTER}'s digits. */
    private static final List<String> NOT_PROTOCOL_INTEGERS =
            List.of("1.5", "-1", String.valueOf(MAX_SAFE + 1), NOT_AFTER + ".0", "1.8302976e12");

    /** {@code o}'s JCS text, signed again with {@code key} as a reply is: over every member but {@code sig}. */
    private static String signed(JsonValue.Obj o, SigningKey key) {
        JsonValue.Obj body = without(o, "sig");
        return JsonWriter.text(with(body, "sig", new JsonValue.Str(Base64Url.encode(
                key.sign("paztport-session-reply\n", JsonWriter.wire(body))))));
    }

    /** The client's check of a reply held as a value, so a test can alter it first. */
    private static ReplyCheck check(JsonValue reply, SessionRequest req, String pin, String entry, long now) {
        return check(JsonWriter.text(reply), req, pin, entry, now);
    }

    /** The check of a reply's text or bytes by a client that requires nothing. */
    private static ReplyCheck check(String reply, SessionRequest req, String pin, String entry, long now) {
        return Sessions.checkReply(reply, req, pin, entry, now, Requirement.NONE);
    }

    private static ReplyCheck check(byte[] reply, SessionRequest req, String pin, String entry, long now) {
        return Sessions.checkReply(reply, req, pin, entry, now, Requirement.NONE);
    }

    private static SessionRequest parse(JsonValue request) {
        return SessionRequest.parse(JsonWriter.text(request));
    }

    @Test
    void attestedRoundTrip() {
        SessionRequest req = request(clientRoot);
        assertEquals("attested", status(req));
        assertTrue(Sessions.opensSession(req));

        SessionReply reply = reply(req, serverRoot, "attested");
        assertEquals(ReplyCheck.ATTESTED, check(wire(reply), req, serverKey, "pay", NOW));
        assertEquals(Sessions.deriveSessionId(clientRoot.sig(), serverRoot.sig(), req.nonce(), reply.nonce(), clientKey,
                clientRing), reply.sess());
        // the request survives its own wire form
        assertEquals(req, SessionRequest.parse(req.toJson()));
    }

    @Test
    void unsafeWhen() {
        Set<String> pinned = Set.of(clientKey);
        VerifyKey own = serverPolicy.verifyKey();
        assertEquals("unsafe", status(request(null)), "null client root");
        assertEquals("unsafe", Sessions.status(request(clientRoot), serverRoot, serverKeyring, own,
                Set.of(key(serverPolicy)), NOW), "unpinned");
        assertEquals("unsafe", Sessions.status(request(clientRoot), serverRoot, serverKeyring, own, Set.of(), NOW),
                "empty pins");
        SessionRequest good = request(clientRoot);
        SessionRequest wrongSig = new SessionRequest(clientRoot, clientKey, clientRing,
                Base64Url.encode(new byte[64]), NOT_AFTER, good.nonce());
        assertEquals("unsafe", status(wrongSig), "wrong keyring sig");
        assertEquals("unsafe", Sessions.status(good, null, serverKeyring, own, pinned, NOW), "no server root");
        assertEquals("attested", status(good));
    }

    @Test
    void checkReplyOutcomes() {
        SessionRequest req = request(clientRoot);
        SessionReply attested = reply(req, serverRoot, "attested");

        assertEquals(ReplyCheck.MALFORMED_REPLY, check(new JsonValue.Str("nope"), req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(without(wire(attested), "status"), req, serverKey, "pay",
                NOW));
        assertEquals(ReplyCheck.PIN_MISMATCH, check(wire(attested), req, key(clientPolicy), "pay", NOW));

        JsonValue.Obj altered = with(wire(attested), "nonce", new JsonValue.Str(Sessions.newNonce()));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(altered, req, serverKey, "pay", NOW));

        SessionReply nullRoot = reply(req, null, "attested");
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(wire(nullRoot), req, serverKey, "pay", NOW));

        SessionReply unsafe = reply(req, serverRoot, "unsafe");
        assertEquals(ReplyCheck.UNSAFE, check(wire(unsafe), req, serverKey, "pay", NOW));
        assertNotNull(unsafe.sig());
    }

    /** {@code unsigned} with {@code key}'s signature over its bytes under the suite line {@code line}; null is none. */
    private static JsonValue.Obj signedOverLine(SessionReply unsigned, SigningKey key, String line) {
        byte[] bytes = RawEd25519.overLine(Sessions.replySigningBytes(unsigned, "x"), "paztport-session-reply\n", "x",
                line);
        return with(wire(unsigned), "sig", new JsonValue.Str(Base64Url.encode(RawEd25519.sign(key, bytes))));
    }

    /**
     * wire.md, Suites, on the reply's own signature, with nothing else at fault: the reply is in the policy-key form
     * with no server root, so the one signature checked is the reply's. Signed with no suite line, as an earlier wire
     * version signed, it fails under the genuine pin. Under a pin that holds the policy key's own bytes in another
     * suite, it fails whether it was signed over the line naming that suite, which a verifier trying the bytes as an
     * Ed25519 key would accept, or over the ed25519 line, which one that dropped the pin's suite name would.
     */
    @Test
    void aReplysOwnSignatureIsCheckedByThePinsSuite() {
        SessionRequest req = request(clientRoot);
        String relabelled = "mldsa44" + serverKey.substring("ed25519".length());
        for (String pin : List.of(serverKey, relabelled)) {
            String nonce = Sessions.newNonce();
            String sess = Sessions.deriveSessionId(clientRoot.sig(), null, req.nonce(), nonce, clientKey, clientRing);
            SessionReply unsigned = new SessionReply(null, pin, Map.of("pay", "mldsa44.AAAB"), null, null, null,
                    nonce, sess, "unsafe", List.of("send"), List.of(), null);
            ReplyCheck asEd25519 = check(signedOverLine(unsigned, serverPolicy, "ed25519"), req, pin, "pay", NOW);
            ReplyCheck asMldsa44 = check(signedOverLine(unsigned, serverPolicy, "mldsa44"), req, pin, "pay", NOW);
            ReplyCheck noLine = check(signedOverLine(unsigned, serverPolicy, null), req, pin, "pay", NOW);
            // the control, and the one line that verifies: the genuine pin, the ed25519 line
            assertEquals(pin.equals(serverKey) ? ReplyCheck.UNSAFE : ReplyCheck.BAD_SIGNATURE, asEd25519, pin);
            assertEquals(ReplyCheck.BAD_SIGNATURE, asMldsa44, pin);
            assertEquals(ReplyCheck.BAD_SIGNATURE, noLine, pin);
        }
    }

    /**
     * The same in the entry-key form, where the reply is signed by the key its certificate holds: a certificate and
     * keyring, each genuinely signed by the policy key, that hold the entry's own bytes under another suite's name.
     * The reply signed by the entry key fails over either line, and verifies when the certificate holds the key in
     * its own suite.
     */
    @Test
    void anEntryKeyReplyIsCheckedByTheCertifiedKeysSuite() {
        SigningKey entry = SigningKey.generate();
        SessionRequest req = request(clientRoot);
        for (String entryText : List.of(key(entry), "mldsa44" + key(entry).substring("ed25519".length()))) {
            Map<String, String> ring = Map.of("pay", entryText);
            KeyringFile signedRing = KeyringFile.sign(ring, serverKey, NOT_AFTER, serverPolicy);
            ReplyCert cert = ReplyCert.issue(serverKey, "pay", entryText, NOT_AFTER, serverPolicy);
            String nonce = Sessions.newNonce();
            String sess = Sessions.deriveSessionId(clientRoot.sig(), serverRoot.sig(), req.nonce(), nonce, clientKey,
                    clientRing);
            SessionReply unsigned = new SessionReply(serverRoot, serverKey, ring, signedRing.sig(), NOT_AFTER, cert,
                    nonce, sess, "attested", List.of(), List.of(), null);
            boolean genuine = entryText.equals(key(entry));
            assertEquals(genuine ? ReplyCheck.ATTESTED : ReplyCheck.BAD_SIGNATURE,
                    check(signedOverLine(unsigned, entry, "ed25519"), req, serverKey, "pay", NOW), entryText);
            assertEquals(ReplyCheck.BAD_SIGNATURE,
                    check(signedOverLine(unsigned, entry, "mldsa44"), req, serverKey, "pay", NOW), entryText);
            assertEquals(ReplyCheck.BAD_SIGNATURE,
                    check(signedOverLine(unsigned, entry, null), req, serverKey, "pay", NOW), entryText);
        }
    }

    /** A request's and a reply's text forms hold no key text, signature or nonce. */
    @Test
    void toStringHoldsNoKeyText() {
        SessionRequest req = request(clientRoot);
        assertEquals("SessionRequest[clientRoot=v1, clientKeyring=[session], clientKeyringNotAfter=" + NOT_AFTER + "]",
                req.toString());
        assertFalse(RawEd25519.quotes(req.toString(), clientKey));
        assertFalse(req.toString().contains(req.clientKeyringSig()) || req.toString().contains(req.nonce()));
        assertEquals("SessionRequest[clientRoot=none, clientKeyring=[session], clientKeyringNotAfter=" + NOT_AFTER
                + "]", request(null).toString());
        SessionReply reply = reply(req, serverRoot, "attested");
        assertEquals("SessionReply[status=attested, sess=" + reply.sess()
                + ", serverRoot=v1, serverKeyring=[pay], extensions=[]]", reply.toString());
        assertFalse(RawEd25519.quotes(reply.toString(), serverKey));
        assertFalse(reply.toString().contains(reply.sig()) || reply.toString().contains(reply.nonce()));
    }

    /**
     * A reply is read from its bytes as wire bytes: the same reply in another member order, or with a newline after
     * it, is not its canonical bytes, and is malformed before its signature is looked at.
     */
    @Test
    void aReplyThatIsNotItsCanonicalBytesIsMalformed() {
        SessionRequest req = request(clientRoot);
        String text = reply(req, serverRoot, "attested").toJson();
        int sig = text.lastIndexOf(",\"sig\":");
        String sigFirst = "{" + text.substring(sig + 1, text.length() - 1) + "," + text.substring(1, sig) + "}";

        assertEquals(ReplyCheck.ATTESTED, check(text, req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(sigFirst, req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(text + "\n", req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.MALFORMED_REPLY,
                check((text + "\n").getBytes(StandardCharsets.UTF_8), req, serverKey, "pay", NOW));
    }

    /**
     * A keyring names its services by route nodes wherever it is read: the client's in a request, the server's in a
     * reply.
     */
    @Test
    void aKeyringNameThatIsNotARouteNodeIsMalformed() {
        SessionRequest req = request(clientRoot);
        JsonValue.Obj reply = entryKeyReply(req, SigningKey.generate(), NOW + 1000);
        for (String name : new String[] {"", ".", "..", "a/b", "a\\b", "a|b"}) {
            JsonValue.Obj ring = new JsonValue.Obj(Map.of(name, new JsonValue.Str("mldsa44.AAAA")));
            assertEquals("member clientKeyring holds a name that is not a route node",
                    assertThrows(IllegalArgumentException.class,
                            () -> parse(with(tree(req.toJson()), "clientKeyring", ring)), name).getMessage());
            String replyText = JsonWriter.text(with(reply, "serverKeyring", ring));
            assertEquals("member serverKeyring holds a name that is not a route node",
                    assertThrows(IllegalArgumentException.class, () -> SessionReply.parse(replyText), name)
                            .getMessage());
            assertEquals(ReplyCheck.MALFORMED_REPLY, check(replyText, req, serverKey, "pay", NOW), name);
        }
    }

    /**
     * A reply has exactly its members, so one the server signed with a member a reply does not have is malformed,
     * and so is a certificate in it with a member a certificate does not have.
     */
    @Test
    void aReplyWithAnExtraMemberIsMalformed() {
        SessionRequest req = request(clientRoot);
        SigningKey entry = SigningKey.generate();
        JsonValue.Obj reply = entryKeyReply(req, entry, NOW + 1000);
        assertEquals(ReplyCheck.ATTESTED, check(tree(signed(reply, entry)), req, serverKey, "pay", NOW));

        String extra = signed(with(reply, "serverEntry", new JsonValue.Str("pay")), entry);
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(extra, req, serverKey, "pay", NOW));
        String extraInCert = signed(with(reply, "serverReplyCert",
                with(member(reply, "serverReplyCert"), "note", new JsonValue.Str("added"))), entry);
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(extraInCert, req, serverKey, "pay", NOW));
        String extraInRoot = signed(with(reply, "serverRoot",
                with(member(reply, "serverRoot"), "note", new JsonValue.Str("added"))), entry);
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(extraInRoot, req, serverKey, "pay", NOW));
    }

    /**
     * The entry-key form: signed by the entry service's key, which the reply's signed keyring and certificate
     * vouch for. The forged cases: an expired certificate, an entry the client did not configure, the same reply
     * signed by the policy key (the form is decided by the fields, so the pin is never tried), and a certificate
     * the record drops (the policy-key form then needs the policy key, which did not sign it).
     */
    @Test
    void entryKeyForm() {
        SigningKey entry = SigningKey.generate();
        Map<String, String> ring = Map.of("pay", key(entry), "ledger", "mldsa44.AAAC");
        KeyringFile signedRing = KeyringFile.sign(ring, serverKey, NOT_AFTER, serverPolicy);
        ReplyCert cert = ReplyCert.issue(serverKey, "pay", key(entry), NOW + 1000, serverPolicy);
        SessionRequest req = request(clientRoot);
        String nonce = Sessions.newNonce();
        String sess = Sessions.deriveSessionId(clientRoot.sig(), serverRoot.sig(), req.nonce(), nonce, clientKey,
                clientRing);
        SessionReply unsigned = new SessionReply(serverRoot, serverKey, ring, signedRing.sig(), NOT_AFTER, cert, nonce,
                sess, "attested", List.of(), List.of(), null);

        JsonValue.Obj byEntry = wire(Sessions.signReply(unsigned, entry));
        assertEquals(tree(cert.toJson()), byEntry.get("serverReplyCert"));
        assertEquals(ReplyCheck.ATTESTED, check(byEntry, req, serverKey, "pay", NOW + 1000));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(byEntry, req, serverKey, "pay", NOW + 1001));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(byEntry, req, serverKey, "ledger", NOW));

        JsonValue.Obj byPolicy = wire(Sessions.signReply(unsigned, serverPolicy));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(byPolicy, req, serverKey, "pay", NOW));

        JsonValue.Obj noCert = without(without(byEntry, "serverReplyCert"), "serverKeyringSig");
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(noCert, req, serverKey, "pay", NOW));
    }

    /**
     * A certificate's {@code notAfter} is a protocol integer: written {@code 1798761600000.0} or
     * {@code 1.7987616e12}, or as a fraction, the reply does not read, and is malformed.
     */
    @Test
    void aCertificateNotAfterWrittenAnyOtherWayIsMalformed() {
        long notAfter = 1_798_761_600_000L;
        SigningKey entry = SigningKey.generate();
        Map<String, String> ring = Map.of("pay", key(entry));
        KeyringFile signedRing = KeyringFile.sign(ring, serverKey, NOT_AFTER, serverPolicy);
        ReplyCert cert = ReplyCert.issue(serverKey, "pay", key(entry), notAfter, serverPolicy);
        SessionRequest req = request(clientRoot);
        String nonce = Sessions.newNonce();
        String sess = Sessions.deriveSessionId(clientRoot.sig(), serverRoot.sig(), req.nonce(), nonce, clientKey,
                clientRing);
        String text = Sessions.signReply(new SessionReply(serverRoot, serverKey, ring, signedRing.sig(),
                NOT_AFTER, cert, nonce, sess, "attested", List.of(), List.of(), null), entry).toJson();
        String digits = "\"notAfter\":" + notAfter;
        assertTrue(text.contains(digits));

        assertEquals(ReplyCheck.ATTESTED, check(text, req, serverKey, "pay", NOW));
        for (String other : List.of("1798761600000.0", "1.7987616e12", "1.7987616E+12", "1798761600000.5")) {
            assertEquals(ReplyCheck.MALFORMED_REPLY, check(
                    text.replace(digits, "\"notAfter\":" + other), req, serverKey, "pay", NOW), other);
        }
    }

    @Test
    void sessionRequestParseRefusesMalformedFields() {
        assertThrows(IllegalArgumentException.class, () -> SessionRequest.parse("[]"));
        JsonValue.Obj ok = tree(request(clientRoot).toJson());
        for (JsonValue bad : List.of(new JsonValue.Int(5), new JsonValue.Str("root"))) {
            assertThrows(IllegalArgumentException.class, () -> parse(with(ok, "clientRoot", bad)), "clientRoot");
        }
        assertThrows(IllegalArgumentException.class, () -> parse(with(ok, "clientKeyring",
                new JsonValue.Obj(Map.of("a", new JsonValue.Int(1))))), "clientKeyring");
        assertThrows(IllegalArgumentException.class, () -> parse(with(ok, "nonce", new JsonValue.Int(7))), "nonce");
        assertThrows(IllegalArgumentException.class, () -> parse(with(ok, "clientPolicyKey", new JsonValue.Null())),
                "clientPolicyKey");
    }

    /** A request has exactly its members: one it does not have, at its top or in its root, is malformed. */
    @Test
    void aRequestWithAnExtraMemberIsMalformed() {
        JsonValue.Obj ok = tree(request(clientRoot).toJson());
        assertEquals("a member the object does not define", assertThrows(IllegalArgumentException.class,
                () -> parse(with(ok, "serverEntry", new JsonValue.Str("pay")))).getMessage());
        assertThrows(IllegalArgumentException.class, () -> parse(with(ok, "clientRoot",
                with(member(ok, "clientRoot"), "note", new JsonValue.Str("added")))));
    }

    /**
     * A client root keeps its {@code notAfter} through the request's wire form, so its signature still
     * verifies on the server and the session is attested. Rebuilt from three fields, it would fail and go unsafe.
     */
    @Test
    void aClientRootSurvivesParsing() {
        SessionRequest parsed = SessionRequest.parse(request(clientRoot).toJson());

        assertEquals(clientRoot, parsed.clientRoot());
        assertEquals("attested", status(parsed));
    }

    /**
     * A {@code clientKeyringNotAfter} or client root {@code notAfter} that is missing, not an integer, or a number
     * that is not a protocol integer is a shape error, so the request opens no session.
     */
    @Test
    void malformedNotAfterOpensNoSession() {
        JsonValue.Obj ok = tree(request(clientRoot).toJson());
        for (JsonValue bad : NOT_INTEGERS) {
            assertThrows(IllegalArgumentException.class, () -> parse(with(ok, "clientKeyringNotAfter", bad)),
                    "keyring " + bad);
            assertThrows(IllegalArgumentException.class, () -> parse(with(ok, "clientRoot",
                    with(member(ok, "clientRoot"), "notAfter", bad))), "root " + bad);
        }
        String text = JsonWriter.text(ok);
        assertEquals(2, text.split("otAfter\":" + NOT_AFTER, -1).length - 1);
        for (String bad : NOT_PROTOCOL_INTEGERS) {
            assertThrows(IllegalArgumentException.class,
                    () -> SessionRequest.parse(text.replace("otAfter\":" + NOT_AFTER, "otAfter\":" + bad)), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> parse(without(ok, "clientKeyringNotAfter")),
                "keyring missing");
        assertThrows(IllegalArgumentException.class,
                () -> parse(with(ok, "clientRoot", without(member(ok, "clientRoot"), "notAfter"))), "root missing");
    }

    /**
     * The client keyring's signature is checked over its {@code clientKeyringNotAfter}. Forged: the window moved by
     * a millisecond fails the signature and the session is unsafe.
     */
    @Test
    void clientKeyringNotAfterIsCoveredByTheKeyringSignature() {
        JsonValue.Obj wire = tree(request(clientRoot).toJson());
        assertEquals(new JsonValue.Int(NOT_AFTER), wire.get("clientKeyringNotAfter"));
        assertEquals("attested", status(parse(wire)));

        JsonValue.Obj moved = with(wire, "clientKeyringNotAfter", new JsonValue.Int(NOT_AFTER + 1));
        assertEquals("unsafe", status(parse(moved)), "moved");
    }

    /**
     * {@code clientKeyringNotAfter} is written with every request and a root's {@code notAfter} inside the root
     * object; {@code serverKeyringNotAfter} only beside the entry-key form's keyring signature. The session id binds
     * root signatures and keyring services, not the keyring's signature or window.
     */
    @Test
    void notAfterIsWrittenWithEveryRootAndKeyring() {
        JsonValue.Obj fresh = tree(request(clientRoot).toJson());
        assertEquals(new JsonValue.Int(NOT_AFTER), fresh.get("clientKeyringNotAfter"));
        assertEquals(new JsonValue.Int(NOT_AFTER), member(fresh, "clientRoot").get("notAfter"));
        assertNull(wire(reply(request(clientRoot), serverRoot, "attested")).get("serverKeyringNotAfter"));

        // The same root and nonce with the keyring signed until two windows, each as the server parses it off the
        // wire: the two differ in the keyring's signature and window, and in nothing the session id binds.
        KeyringFile laterRing = KeyringFile.sign(clientRing, clientKey, NOT_AFTER + 1, clientPolicy);
        String cn = Sessions.newNonce();
        SessionRequest one = SessionRequest.parse(
                SessionRequest.of(clientRoot, clientKey, clientKeyring, cn).toJson());
        SessionRequest other = SessionRequest.parse(SessionRequest.of(clientRoot, clientKey, laterRing, cn).toJson());
        assertNotEquals(one.clientKeyringSig(), other.clientKeyringSig());
        assertEquals(NOT_AFTER + 1, other.clientKeyringNotAfter());
        String sn = Sessions.newNonce();
        assertEquals(sessionId(one, sn), sessionId(other, sn));
        assertEquals(ReplyCheck.ATTESTED, check(wire(reply(one, serverRoot, "attested")), other, serverKey, "pay",
                NOW), "a reply to one is a reply to the other");
    }

    /** The session id the server derives for {@code req} with its own root and nonce {@code serverNonce}. */
    private String sessionId(SessionRequest req, String serverNonce) {
        return Sessions.deriveSessionId(req.clientRoot().sig(), serverRoot.sig(), req.nonce(), serverNonce,
                req.clientPolicyKey(), req.clientKeyring());
    }

    /**
     * The client's root and keyring are each current up to and including their {@code notAfter} and not a millisecond
     * after; past either, the session is unsafe. Forged: an expired root with its {@code notAfter} moved past now
     * reads as current, so only the root's own signature can refuse it, and does; an expired keyring with its
     * {@code clientKeyringNotAfter} moved is refused by the keyring signature.
     */
    @Test
    void anExpiredClientRootOrKeyringIsUnsafe() {
        byte[] rootBytes = Crypto.sha256("c".getBytes());
        SignedRoot untilNow = SignedRoot.sign(rootBytes, "v1", NOW, clientPolicy);
        KeyringFile ringUntilNow = KeyringFile.sign(clientRing, clientKey, NOW, clientPolicy);
        SessionRequest rootReq = SessionRequest.of(untilNow, clientKey, clientKeyring, Sessions.newNonce());
        SessionRequest ringReq = SessionRequest.of(clientRoot, clientKey, ringUntilNow, Sessions.newNonce());
        VerifyKey own = serverPolicy.verifyKey();
        Set<String> pinned = Set.of(clientKey);
        assertEquals("attested", status(rootReq), "root at notAfter");
        assertEquals("unsafe", Sessions.status(rootReq, serverRoot, serverKeyring, own, pinned, NOW + 1), "root past");
        assertEquals("attested", status(ringReq), "keyring at notAfter");
        assertEquals("unsafe", Sessions.status(ringReq, serverRoot, serverKeyring, own, pinned, NOW + 1),
                "keyring past");

        SignedRoot expired = SignedRoot.sign(rootBytes, "v1", NOW - 1, clientPolicy);
        SignedRoot moved = new SignedRoot(expired.rootId(), expired.root(), expired.sig(), NOT_AFTER);
        assertTrue(moved.isCurrent(NOW));
        assertFalse(moved.verify(clientPolicy.verifyKey()));
        assertEquals("unsafe", status(SessionRequest.parse(
                SessionRequest.of(moved, clientKey, clientKeyring, Sessions.newNonce()).toJson())), "root moved");

        KeyringFile expiredRing = KeyringFile.sign(clientRing, clientKey, NOW - 1, clientPolicy);
        JsonValue.Obj ringMoved = with(tree(
                SessionRequest.of(clientRoot, clientKey, expiredRing, Sessions.newNonce()).toJson()),
                "clientKeyringNotAfter", new JsonValue.Int(NOT_AFTER));
        assertEquals("unsafe", status(parse(ringMoved)), "keyring moved");
    }

    /**
     * A server whose own root or keyring is past its {@code notAfter} opens every session unsafe, however
     * good the client's material: it degrades to serving unattested callers rather than stopping. A missing keyring
     * is unsafe too.
     */
    @Test
    void aServerWhoseOwnRootOrKeyringIsNotCurrentOpensEverySessionUnsafe() {
        SessionRequest req = request(clientRoot);
        VerifyKey own = serverPolicy.verifyKey();
        Set<String> pinned = Set.of(clientKey);
        byte[] rootBytes = Crypto.sha256("s".getBytes());
        SignedRoot rootUntilNow = SignedRoot.sign(rootBytes, "v1", NOW, serverPolicy);
        KeyringFile ringUntilNow = KeyringFile.sign(serverKeyring.services(), serverKey, NOW,
                serverPolicy);
        assertEquals("attested", Sessions.status(req, rootUntilNow, ringUntilNow, own, pinned, NOW));
        assertEquals("unsafe", Sessions.status(req, rootUntilNow, serverKeyring, own, pinned, NOW + 1), "root past");
        assertEquals("unsafe", Sessions.status(req, serverRoot, ringUntilNow, own, pinned, NOW + 1), "keyring past");
        assertEquals("unsafe", Sessions.status(req, serverRoot, null, own, pinned, NOW), "no keyring");
    }

    /**
     * The client judges the server's root in either reply form and either status, and in the entry-key form its
     * keyring: each current up to and including its {@code notAfter}, {@code BAD_SIGNATURE} a millisecond after, so
     * the client takes its replacement path. Forged: an expired root with its window moved past now, the reply signed
     * again by the entry key so its own signature holds; only the root's signature refuses it. A
     * {@code serverKeyringNotAfter} in a policy-key reply is a keyring window with no keyring signature, refused as
     * either form field without the other is. A server root without its {@code notAfter}, or an entry-key reply
     * without {@code serverKeyringNotAfter}, is malformed.
     */
    @Test
    void theServersRootAndKeyringAreJudgedInTheReply() {
        SessionRequest req = request(clientRoot);
        byte[] rootBytes = Crypto.sha256("s".getBytes());
        SignedRoot rootUntilNow = SignedRoot.sign(rootBytes, "v1", NOW, serverPolicy);
        JsonValue.Obj policyForm = wire(reply(req, rootUntilNow, "attested"));
        assertEquals(ReplyCheck.ATTESTED, check(policyForm, req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(policyForm, req, serverKey, "pay", NOW + 1));
        JsonValue.Obj unsafe = wire(reply(req, rootUntilNow, "unsafe"));
        assertEquals(ReplyCheck.UNSAFE, check(unsafe, req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(unsafe, req, serverKey, "pay", NOW + 1));

        SigningKey entry = SigningKey.generate();
        long certNotAfter = NOW + 1000;
        assertEquals(ReplyCheck.ATTESTED, check(entryKeyReply(req, entry, certNotAfter, rootUntilNow,
                NOT_AFTER), req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(entryKeyReply(req, entry, certNotAfter,
                rootUntilNow, NOT_AFTER), req, serverKey, "pay", NOW + 1), "root past, entry-key form");
        JsonValue.Obj ringUntilNow = entryKeyReply(req, entry, certNotAfter, serverRoot, NOW);
        assertEquals(ReplyCheck.ATTESTED, check(ringUntilNow, req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(ringUntilNow, req, serverKey, "pay", NOW + 1),
                "keyring past");

        SignedRoot expired = SignedRoot.sign(rootBytes, "v1", NOW - 1, serverPolicy);
        SignedRoot extended = new SignedRoot(expired.rootId(), expired.root(), expired.sig(), NOT_AFTER);
        assertTrue(extended.isCurrent(NOW));
        assertFalse(extended.verify(serverPolicy.verifyKey()));
        JsonValue.Obj byEntry = entryKeyReply(req, entry, certNotAfter, extended, NOT_AFTER);
        assertEquals(new JsonValue.Int(NOT_AFTER), member(byEntry, "serverRoot").get("notAfter"));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(byEntry, req, serverKey, "pay", NOW));

        String pn = Sessions.newNonce();
        String ps = Sessions.deriveSessionId(clientRoot.sig(), serverRoot.sig(), req.nonce(), pn, clientKey,
                clientRing);
        Map<String, String> ring = Map.of("pay", "mldsa44.AAAB");
        JsonValue.Obj withoutWindow = wire(Sessions.signReply(new SessionReply(serverRoot, serverKey, ring, null,
                null, null, pn, ps, "attested", List.of(), List.of(), null), serverPolicy));
        assertEquals(ReplyCheck.ATTESTED, check(withoutWindow, req, serverKey, "pay", NOW));
        JsonValue.Obj withWindow = wire(Sessions.signReply(new SessionReply(serverRoot, serverKey, ring, null,
                NOT_AFTER, null, pn, ps, "attested", List.of(), List.of(), null), serverPolicy));
        assertNotNull(withWindow.get("serverKeyringNotAfter"));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(withWindow, req, serverKey, "pay", NOW));

        JsonValue.Obj rootWindowDropped = with(policyForm, "serverRoot",
                without(member(policyForm, "serverRoot"), "notAfter"));
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(rootWindowDropped, req, serverKey, "pay", NOW));
        JsonValue.Obj ringWindowDropped =
                without(entryKeyReply(req, entry, certNotAfter, serverRoot, NOT_AFTER), "serverKeyringNotAfter");
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(ringWindowDropped, req, serverKey, "pay", NOW));
    }

    /** An entry-key reply: server root and keyring, the keyring's window beside it as on the request. */
    private JsonValue.Obj entryKeyReply(SessionRequest req, SigningKey entry, long certNotAfter) {
        return entryKeyReply(req, entry, certNotAfter, serverRoot, NOT_AFTER);
    }

    /** An entry-key reply carrying {@code root} and a keyring signed until {@code ringNotAfter}. */
    private JsonValue.Obj entryKeyReply(SessionRequest req, SigningKey entry, long certNotAfter, SignedRoot root,
            long ringNotAfter) {
        Map<String, String> ring = Map.of("pay", key(entry));
        KeyringFile signedRing = KeyringFile.sign(ring, serverKey, ringNotAfter, serverPolicy);
        ReplyCert cert = ReplyCert.issue(serverKey, "pay", key(entry), certNotAfter, serverPolicy);
        String nonce = Sessions.newNonce();
        String sess = Sessions.deriveSessionId(clientRoot.sig(), root.sig(), req.nonce(), nonce, clientKey,
                clientRing);
        return wire(Sessions.signReply(new SessionReply(root, serverKey, ring, signedRing.sig(), ringNotAfter, cert,
                nonce, sess, "attested", List.of(), List.of(), null), entry));
    }

    /**
     * A reply's {@code serverKeyringNotAfter} and its root's {@code notAfter} are carried and checked. Forged: either
     * moved by a millisecond fails the signature; one dropped, one of another type, or a number that is not a
     * protocol integer ({@code 1.8302976e12} for the same integer included) is malformed.
     */
    @Test
    void replyNotAftersAreCarriedAndChecked() {
        SessionRequest req = request(clientRoot);
        JsonValue.Obj reply = entryKeyReply(req, SigningKey.generate(), NOW + 1000);
        assertEquals(new JsonValue.Int(NOT_AFTER), reply.get("serverKeyringNotAfter"));
        assertEquals(new JsonValue.Int(NOT_AFTER), member(reply, "serverRoot").get("notAfter"));
        assertEquals(ReplyCheck.ATTESTED, check(reply, req, serverKey, "pay", NOW));

        JsonValue.Obj ringMoved = with(reply, "serverKeyringNotAfter", new JsonValue.Int(NOT_AFTER + 1));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(ringMoved, req, serverKey, "pay", NOW));
        assertEquals(ReplyCheck.MALFORMED_REPLY,
                check(without(reply, "serverKeyringNotAfter"), req, serverKey, "pay", NOW));
        JsonValue.Obj rootMoved = with(reply, "serverRoot",
                with(member(reply, "serverRoot"), "notAfter", new JsonValue.Int(NOT_AFTER + 1)));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(rootMoved, req, serverKey, "pay", NOW));

        for (JsonValue bad : NOT_INTEGERS) {
            assertEquals(ReplyCheck.MALFORMED_REPLY,
                    check(with(reply, "serverKeyringNotAfter", bad), req, serverKey, "pay", NOW), bad.toString());
            assertEquals(ReplyCheck.MALFORMED_REPLY, check(with(reply, "serverRoot",
                    with(member(reply, "serverRoot"), "notAfter", bad)), req, serverKey, "pay", NOW), bad.toString());
        }
        String text = JsonWriter.text(reply);
        assertEquals(2, text.split("otAfter\":" + NOT_AFTER, -1).length - 1);
        for (String bad : NOT_PROTOCOL_INTEGERS) {
            assertEquals(ReplyCheck.MALFORMED_REPLY, check(
                    text.replace("otAfter\":" + NOT_AFTER, "otAfter\":" + bad), req, serverKey, "pay", NOW), bad);
        }
    }

    /**
     * sessions.md, The request: no session opens when the nonce is not 16 bytes or the client root's sig is not
     * canonical base64url. The length of that sig is not looked at: one of the wrong length for its key's suite is a
     * signature that does not verify, so the session opens, unsafe.
     */
    @Test
    void opensSessionFalse() {
        SessionRequest ok = request(clientRoot);
        assertTrue(Sessions.opensSession(ok));
        for (int length : new int[] {0, 15, 17}) {
            SessionRequest badNonce = new SessionRequest(clientRoot, clientKey, clientRing, ok.clientKeyringSig(),
                    NOT_AFTER, Base64Url.encode(new byte[length]));
            assertFalse(Sessions.opensSession(badNonce), "a nonce of " + length + " bytes");
        }
        for (String notCanonical : new String[] {"AB", clientRoot.sig() + "=", "not base64url!"}) {
            SessionRequest badSig = new SessionRequest(new SignedRoot("v1", clientRoot.root(), notCanonical,
                    NOT_AFTER), clientKey, clientRing, ok.clientKeyringSig(), NOT_AFTER, ok.nonce());
            assertFalse(Sessions.opensSession(badSig), notCanonical);
            assertNull(Sessions.deriveSessionId(notCanonical, serverRoot.sig(), ok.nonce(), ok.nonce(), clientKey,
                    clientRing), "no bytes to hash, so no session id");
        }
        for (int length : new int[] {0, 63, 65, 2420}) {
            String sig = Base64Url.encode(new byte[length]);
            SessionRequest oddSig = new SessionRequest(new SignedRoot("v1", clientRoot.root(), sig, NOT_AFTER),
                    clientKey, clientRing, ok.clientKeyringSig(), NOT_AFTER, ok.nonce());
            assertTrue(Sessions.opensSession(oddSig), "a root signature of " + length + " bytes");
            assertEquals("unsafe", status(oddSig), "which does not verify, so the session is unsafe");
            assertEquals(43, Sessions.deriveSessionId(sig, serverRoot.sig(), ok.nonce(), ok.nonce(), clientKey,
                    clientRing).length(), "and has a session id, of the one length");
        }
    }

    /** sessions.md, The session id: the id takes the hash of each root signature, and a null root none. */
    @Test
    void theSessionIdHashesEachRootSignature() {
        byte[] clientSig = new byte[64];
        byte[] serverSig = new byte[63];
        java.util.Arrays.fill(clientSig, (byte) 1);
        java.util.Arrays.fill(serverSig, (byte) 2);
        byte[] cn = new byte[16];
        byte[] sn = new byte[16];
        sn[0] = 9;
        byte[] keysHash = Crypto.sha256(("{\"clientKeyring\":{\"session\":\"mldsa44.AAAA\"},\"clientPolicyKey\":\""
                + clientKey + "\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        java.io.ByteArrayOutputStream both = new java.io.ByteArrayOutputStream();
        both.write(0x02);
        both.write(0x03);
        both.writeBytes(Crypto.sha256(clientSig));
        both.writeBytes(Crypto.sha256(serverSig));
        both.writeBytes(cn);
        both.writeBytes(sn);
        both.writeBytes(keysHash);
        assertEquals(Base64Url.encode(Crypto.sha256(both.toByteArray())), Sessions.deriveSessionId(
                Base64Url.encode(clientSig), Base64Url.encode(serverSig), Base64Url.encode(cn), Base64Url.encode(sn),
                clientKey, clientRing));
        java.io.ByteArrayOutputStream serverOnly = new java.io.ByteArrayOutputStream();
        serverOnly.write(0x02);
        serverOnly.write(0x02);
        serverOnly.writeBytes(Crypto.sha256(serverSig));
        serverOnly.writeBytes(cn);
        serverOnly.writeBytes(sn);
        serverOnly.writeBytes(keysHash);
        assertEquals(Base64Url.encode(Crypto.sha256(serverOnly.toByteArray())), Sessions.deriveSessionId(null,
                Base64Url.encode(serverSig), Base64Url.encode(cn), Base64Url.encode(sn), clientKey, clientRing));
    }

    /** An attested reply listing {@code listed}, signed by the policy key. */
    private SessionReply replyListing(SessionRequest req, String... listed) {
        return reply(req, serverRoot, "attested", List.of(listed));
    }

    private static JsonValue.Arr names(String... names) {
        return new JsonValue.Arr(java.util.Arrays.stream(names).map(n -> (JsonValue) new JsonValue.Str(n)).toList());
    }

    /** {@code reply}'s wire form with its {@code extensions} replaced, signed again so only the shape is at fault. */
    private String signedWith(SessionReply reply, JsonValue extensions) {
        return signed(with(wire(reply), "extensions", extensions), serverPolicy);
    }

    @Test
    void aNullRequirementIsAProgrammingErrorNotABadSignature() {
        SessionRequest req = request(clientRoot);
        String text = signed(wire(replyListing(req)), serverPolicy);
        assertThrows(NullPointerException.class, () -> Sessions.checkReply(text, req, serverKey, "pay", NOW, null));
        byte[] bytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertThrows(NullPointerException.class, () -> Sessions.checkReply(bytes, req, serverKey, "pay", NOW, null));
    }

    @Test
    void aReplyWithoutExtensionsDoesNotRead() {
        SessionRequest req = request(clientRoot);
        String text = signed(without(wire(replyListing(req)), "extensions"), serverPolicy);
        assertThrows(IllegalArgumentException.class, () -> SessionReply.parse(text));
        assertEquals(ReplyCheck.MALFORMED_REPLY, Sessions.checkReply(text, req, serverKey, "pay", NOW,
                Requirement.NONE));
        // In either status: the unsafe reply needs the member as much as the attested one.
        String unsafe = signed(without(wire(reply(req, serverRoot, "unsafe")), "extensions"),
                serverPolicy);
        assertEquals(ReplyCheck.MALFORMED_REPLY, Sessions.checkReply(unsafe, req, serverKey, "pay", NOW,
                Requirement.NONE));
    }

    @Test
    void extensionsUnsortedDoesNotRead() {
        SessionRequest req = request(clientRoot);
        String text = signedWith(replyListing(req), names("influence", "example"));
        assertEquals(ReplyCheck.MALFORMED_REPLY, Sessions.checkReply(text, req, serverKey, "pay", NOW,
                Requirement.NONE));
        // By code units '-' (0x2d) is before '0' (0x30), which is before 'b': that order reads, its reverse does not.
        assertEquals(ReplyCheck.ATTESTED, Sessions.checkReply(
                signedWith(replyListing(req), names("a-b", "a0", "ab")), req, serverKey, "pay", NOW,
                Requirement.NONE));
        assertEquals(ReplyCheck.MALFORMED_REPLY, check(
                signedWith(replyListing(req), names("a0", "a-b")), req, serverKey, "pay", NOW));
    }

    @Test
    void anExtensionTwiceDoesNotRead() {
        SessionRequest req = request(clientRoot);
        assertEquals(ReplyCheck.MALFORMED_REPLY, Sessions.checkReply(
                signedWith(replyListing(req), names("example", "example")), req, serverKey, "pay", NOW,
                Requirement.NONE));
    }

    @Test
    void anExtensionThatIsNotANameDoesNotRead() {
        SessionRequest req = request(clientRoot);
        for (String bad : List.of("", "Example", "has space", "a".repeat(33), "under_score")) {
            assertEquals(ReplyCheck.MALFORMED_REPLY, check(
                    signedWith(replyListing(req), names(bad)), req, serverKey, "pay", NOW), bad);
        }
        for (JsonValue notNames : List.of(new JsonValue.Null(), new JsonValue.Str("example"),
                new JsonValue.Obj(Map.of()), new JsonValue.Arr(List.of(new JsonValue.Int(1))),
                new JsonValue.Arr(List.of(new JsonValue.Null())))) {
            assertEquals(ReplyCheck.MALFORMED_REPLY, check(
                    signedWith(replyListing(req), notNames), req, serverKey, "pay", NOW),
                    notNames.toString());
        }
        // The longest name and one of every kind of character are names.
        assertEquals(ReplyCheck.ATTESTED, Sessions.checkReply(
                signedWith(replyListing(req), names("a".repeat(32), "z-0")), req, serverKey, "pay", NOW,
                Requirement.NONE));
    }

    @Test
    void extensionsChangedAfterSigningFailsTheSignature() {
        SessionRequest req = request(clientRoot);
        SessionReply listing = replyListing(req, "example");
        assertEquals(ReplyCheck.ATTESTED, Sessions.checkReply(listing.toJson(), req, serverKey, "pay", NOW,
                Requirement.NONE));
        assertEquals(ReplyCheck.BAD_SIGNATURE, check(
                JsonWriter.text(with(wire(listing), "extensions", names("example", "influence"))), req, serverKey,
                "pay", NOW));
        assertEquals(ReplyCheck.BAD_SIGNATURE, Sessions.checkReply(
                JsonWriter.text(with(wire(listing), "extensions", names())), req, serverKey, "pay", NOW,
                Requirement.NONE));
    }

    @Test
    void theReplyKeepsTheExtensionsItWasBuiltWith() {
        SessionRequest req = request(clientRoot);
        SessionReply parsed = SessionReply.parse(replyListing(req, "example", "influence").toJson());
        assertEquals(List.of("example", "influence"), parsed.extensions());
        assertThrows(UnsupportedOperationException.class, () -> parsed.extensions().add("x"));
        List<String> mine = new java.util.ArrayList<>(List.of("example"));
        SessionReply built = new SessionReply(serverRoot, serverKey, Map.of("pay", "mldsa44.AAAA"), null, null, null,
                "n", "s",
                "attested", List.of(), mine, null);
        mine.add("later");
        assertEquals(List.of("example"), built.extensions());
    }

    @Test
    void anAttestedReplyThatDoesNotListWhatTheClientRequiresIsExtensionRequired() {
        SessionRequest req = request(clientRoot);
        Requirement needs = Requirement.of(Set.of("example", "influence"), false);
        // One of two listed is not enough: the separating input between "any" and "every".
        assertEquals(ReplyCheck.EXTENSION_REQUIRED, Sessions.checkReply(replyListing(req, "example").toJson(), req,
                serverKey, "pay", NOW, needs));
        assertEquals(ReplyCheck.EXTENSION_REQUIRED, Sessions.checkReply(replyListing(req).toJson(), req, serverKey,
                "pay", NOW, needs));
        assertEquals(ReplyCheck.EXTENSION_REQUIRED, Sessions.checkReply(
                replyListing(req, "example").toJson().getBytes(StandardCharsets.UTF_8), req, serverKey, "pay", NOW,
                needs));
    }

    @Test
    void anAttestedReplyThatListsWhatTheClientRequiresIsAttested() {
        SessionRequest req = request(clientRoot);
        Requirement needs = Requirement.of(Set.of("example", "influence"), false);
        assertEquals(ReplyCheck.ATTESTED, Sessions.checkReply(replyListing(req, "example", "influence").toJson(),
                req, serverKey, "pay", NOW, needs));
        // A reply that lists more than is required is attested too.
        assertEquals(ReplyCheck.ATTESTED, Sessions.checkReply(
                replyListing(req, "a", "example", "influence").toJson(), req, serverKey, "pay", NOW, needs));
    }

    @Test
    void anUnsafeReplyToAClientWithARequirementIsUnsafe() {
        SessionRequest req = request(clientRoot);
        Requirement needs = Requirement.of(Set.of("example"), false);
        assertEquals(ReplyCheck.UNSAFE, Sessions.checkReply(reply(req, serverRoot, "unsafe").toJson(), req,
                serverKey, "pay", NOW, needs));
    }

    @Test
    void aReplyUnderAnotherPinToAClientWithARequirementIsPinMismatch() {
        SessionRequest req = request(clientRoot);
        Requirement needs = Requirement.of(Set.of("example"), false);
        assertEquals(ReplyCheck.PIN_MISMATCH, Sessions.checkReply(replyListing(req).toJson(), req,
                key(clientPolicy), "pay", NOW, needs));
        assertEquals(ReplyCheck.BAD_SIGNATURE, Sessions.checkReply(
                JsonWriter.text(with(wire(replyListing(req)), "nonce", new JsonValue.Str(Sessions.newNonce()))), req,
                serverKey, "pay", NOW, needs), "a failed signature is not EXTENSION_REQUIRED either");
    }

    @Test
    void attestedOfflineDoesNotReadTheRequirement() {
        SessionRequest req = request(clientRoot);
        assertTrue(Sessions.attestedOffline(replyListing(req).toJson(), req, serverKey, "pay", NOW));
        assertTrue(Sessions.attestedOffline(replyListing(req, "example").toJson(), req, serverKey, "pay", NOW));
    }
}
