// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.session;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.MalformedKeyTextException;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.encoding.Base64Url;

class ReplyCertTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SigningKey POLICY = SigningKey.generate();
    private static final SigningKey OTHER = SigningKey.generate();
    private static final SigningKey ENTRY = SigningKey.generate();
    private static final long NOT_AFTER = 1_798_761_600_000L;
    private static final long MAX_SAFE = (1L << 53) - 1;

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    private static ReplyCert issued() {
        return ReplyCert.issue(pub(POLICY), "mcp-entry", pub(ENTRY), NOT_AFTER, POLICY);
    }

    private static JsonNode json(String text) throws Exception {
        return JSON.readTree(text);
    }

    /**
     * wire.md, The reply certificate: its policy and key are key texts. A certified key in a suite this SDK does not
     * implement reads and the certificate verifies; a malformed one refuses the certificate, and an issuer refuses
     * to sign it. Nothing verifies under a pin in another suite, whichever suite line was signed, nor over an
     * earlier wire version's bytes.
     */
    @Test
    void aCertificateHoldsKeyTextsAndVerifiesUnderNoPinItCannotUse() {
        String pin = POLICY.verifyKey().text();
        String bare = pin.substring("ed25519.".length());
        ReplyCert other = ReplyCert.issue(pin, "entry", "mldsa44.AAAA", NOT_AFTER, POLICY);
        assertTrue(ReplyCert.parse(other.toFile()).verifies(pin));
        assertThrows(IllegalArgumentException.class, () -> ReplyCert.issue(pin, "entry", bare, NOT_AFTER, POLICY));
        assertThrows(IllegalArgumentException.class,
                () -> ReplyCert.issue(bare, "entry", ENTRY.verifyKey().text(), NOT_AFTER, POLICY));
        // nor one that names a policy key other than the signing key's own, under which it could never verify
        assertEquals("the policy key a reply certificate names must be the signing key's own",
                assertThrows(IllegalArgumentException.class, () -> ReplyCert.issue(ENTRY.verifyKey().text(), "entry",
                        ENTRY.verifyKey().text(), NOT_AFTER, POLICY)).getMessage());
        ReplyCert good = ReplyCert.issue(pin, "entry", ENTRY.verifyKey().text(), NOT_AFTER, POLICY);
        assertEquals("member key is not a key text", assertThrows(IllegalArgumentException.class,
                () -> ReplyCert.parse(good.toFile().replace(ENTRY.verifyKey().text(), bare))).getMessage());
        assertEquals("member policy is not a key text", assertThrows(IllegalArgumentException.class,
                () -> ReplyCert.parse(good.toFile().replace(pin, bare))).getMessage());

        String relabelled = "mldsa44" + pin.substring("ed25519".length());
        // signed by the policy key over the bytes naming ed25519, and over those naming the pin's own suite
        String entry = ENTRY.verifyKey().text();
        assertFalse(RawEd25519.certOverLine(relabelled, "entry", entry, NOT_AFTER, POLICY, "ed25519")
                .verifies(relabelled));
        assertFalse(RawEd25519.certOverLine(relabelled, "entry", entry, NOT_AFTER, POLICY, "mldsa44")
                .verifies(relabelled));
        // over an earlier wire version's bytes, the same but for the suite line
        assertFalse(RawEd25519.certOverLine(pin, "entry", entry, NOT_AFTER, POLICY, null).verifies(pin));
        assertEquals(good.sig(), RawEd25519.certOverLine(pin, "entry", entry, NOT_AFTER, POLICY, "ed25519").sig(),
                "the helper signs the certificate's own bytes when it names its own suite");
        assertTrue(good.verifies(pin), "the control");
    }

    /** A certificate's text form holds no key text or signature: nothing of a key reaches a log by it. */
    @Test
    void toStringHoldsNoKeyText() {
        ReplyCert c = issued();
        assertEquals("ReplyCert[svc=mcp-entry, notAfter=" + NOT_AFTER + "]", c.toString());
        assertFalse(RawEd25519.quotes(c.toString(), c.key()));
        assertFalse(RawEd25519.quotes(c.toString(), c.policy()));
        assertFalse(c.toString().contains(c.sig()));
    }

    @Test
    void signsTheFourFieldsUnderADomainPrefix() {
        assertEquals("paztport-reply-cert\ned25519\n{\"key\":\"K\",\"notAfter\":1798761600000,"
                + "\"policy\":\"ed25519.AAAA\",\"svc\":\"s\"}",
                new String(ReplyCert.signingBytes("ed25519.AAAA", "s", "K", NOT_AFTER), StandardCharsets.UTF_8));
        // the suite line is the suite the policy key names
        assertEquals("paztport-reply-cert\nmldsa44\n{\"key\":\"K\",\"notAfter\":9007199254740991,"
                + "\"policy\":\"mldsa44.AAAA\",\"svc\":\"s\"}",
                new String(ReplyCert.signingBytes("mldsa44.AAAA", "s", "K", MAX_SAFE), StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class, () -> ReplyCert.signingBytes("P", "s", "K", NOT_AFTER));
    }

    @Test
    void issuedVerifiesUnderItsPolicyKey() {
        ReplyCert c = issued();
        assertEquals(pub(POLICY), c.policy());
        assertEquals("mcp-entry", c.svc());
        assertEquals(pub(ENTRY), c.key());
        assertEquals(NOT_AFTER, c.notAfter());
        assertTrue(c.verifies(pub(POLICY)));
    }

    @Test
    void tamperedNotAfterFails() {
        ReplyCert c = issued();
        assertFalse(new ReplyCert(c.policy(), c.svc(), c.key(), c.notAfter() + 1, c.sig()).verifies(pub(POLICY)));
    }

    @Test
    void tamperedSvcFails() {
        ReplyCert c = issued();
        assertFalse(new ReplyCert(c.policy(), "github-tools", c.key(), c.notAfter(), c.sig()).verifies(pub(POLICY)));
    }

    @Test
    void tamperedKeyFails() {
        ReplyCert c = issued();
        assertFalse(new ReplyCert(c.policy(), c.svc(), pub(OTHER), c.notAfter(), c.sig()).verifies(pub(POLICY)));
    }

    @Test
    void signedByAnotherPolicyKeyFails() {
        // Names the pinned policy key, but the signature is another key's.
        ReplyCert forged = RawEd25519.cert(pub(POLICY), "mcp-entry", pub(ENTRY), NOT_AFTER, OTHER);
        assertFalse(forged.verifies(pub(POLICY)));
    }

    @Test
    void policyNotThePinFails() {
        // A sound certificate from another policy key: it verifies under its own key, never under the pin.
        ReplyCert other = ReplyCert.issue(pub(OTHER), "mcp-entry", pub(ENTRY), NOT_AFTER, OTHER);
        assertTrue(other.verifies(pub(OTHER)));
        assertFalse(other.verifies(pub(POLICY)));
    }

    @Test
    void malformedFieldsNeverThrow() {
        ReplyCert c = issued();
        assertFalse(new ReplyCert(c.policy(), c.svc(), c.key(), c.notAfter(), "!!").verifies(pub(POLICY)));
        assertFalse(new ReplyCert(c.policy(), c.svc(), c.key(), c.notAfter(), null).verifies(pub(POLICY)));
        assertFalse(new ReplyCert(null, c.svc(), c.key(), c.notAfter(), c.sig()).verifies(pub(POLICY)));
        assertFalse(new ReplyCert(c.policy(), null, c.key(), c.notAfter(), c.sig()).verifies(pub(POLICY)));
        assertFalse(new ReplyCert(c.policy(), c.svc(), null, c.notAfter(), c.sig()).verifies(pub(POLICY)));
        assertFalse(new ReplyCert(c.policy(), c.svc(), c.key(), -1, c.sig()).verifies(pub(POLICY)));
        assertFalse(new ReplyCert(c.policy(), c.svc(), c.key(), MAX_SAFE + 1, c.sig()).verifies(pub(POLICY)));
        assertFalse(new ReplyCert(c.policy(), "x\ud800", c.key(), c.notAfter(), c.sig()).verifies(pub(POLICY)));
        assertFalse(c.verifies(null));
        assertFalse(c.verifies("!!"));
    }

    @Test
    void issueRefusesAnOutOfRangeNotAfter() {
        assertThrows(IllegalArgumentException.class,
                () -> ReplyCert.issue(pub(POLICY), "mcp-entry", pub(ENTRY), -1, POLICY));
        assertThrows(IllegalArgumentException.class,
                () -> ReplyCert.issue(pub(POLICY), "mcp-entry", pub(ENTRY), MAX_SAFE + 1, POLICY));
        assertThrows(IllegalArgumentException.class, () -> ReplyCert.signingBytes("ed25519.AAAA", "s", "K", -1));
        assertTrue(ReplyCert.signingBytes("ed25519.AAAA", "s", "K", 0).length > 0,
                "the control: the same arguments with a notAfter in range give bytes");
    }

    private static ObjectNode tree(ReplyCert c) {
        try {
            return (ObjectNode) JSON.readTree(c.toJson());
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void jsonRoundTrips() throws Exception {
        ReplyCert c = issued();
        ObjectNode o = tree(c);
        List<String> names = new ArrayList<>();
        o.fieldNames().forEachRemaining(names::add);
        assertEquals(List.of("key", "notAfter", "policy", "sig", "svc"), names);
        assertTrue(o.get("notAfter").isIntegralNumber());
        assertEquals(c, ReplyCert.parse(JSON.writeValueAsString(o)));
    }

    /**
     * A certificate written for an earlier wire version holds keys with no suite. Its refusal names the file, says
     * to make new keys, and quotes no key. The same text read with no file gets no such word.
     */
    @Test
    void aCertificateFileOfAnEarlierWireVersionIsRefusedNamingTheFileAndSayingToMakeNewKeys(@TempDir Path dir)
            throws Exception {
        ReplyCert c = issued();
        Path file = dir.resolve("reply-cert.json");
        for (String[] m : new String[][] {{c.key(), "member key is not a key text"},
                {c.policy(), "member policy is not a key text"}}) {
            String bare = m[0].substring("ed25519.".length());
            String text = c.toFile().replace("\"" + m[0] + "\"", "\"" + bare + "\"");
            assertTrue(text.contains("\"" + bare + "\""), text);
            Files.writeString(file, text);
            MalformedKeyTextException e = assertThrows(MalformedKeyTextException.class, () -> ReplyCert.load(file));
            assertEquals(file + ": " + m[1] + ": a key that names no signature suite was written for an earlier wire"
                    + " version, so make new keys", e.getMessage());
            assertFalse(RawEd25519.quotes(e.getMessage(), m[0]), e.getMessage());
            assertEquals(m[1], assertThrows(MalformedKeyTextException.class, () -> ReplyCert.parse(text))
                    .getMessage());
        }
    }

    /**
     * wire.md, Suites: a certificate for a key that is not a key text is one no reader takes, so it verifies for no
     * one, though the policy key signed exactly its bytes under this wire version's rules. The control: the same hand
     * signature for a key text verifies, whether or not this SDK can use the key.
     */
    @Test
    void aCertificateForAKeyThatIsNotAKeyTextDoesNotVerifyThoughSignedOverItsBytes() {
        String policy = POLICY.verifyKey().text();
        String bare = ENTRY.verifyKey().text().substring("ed25519.".length());
        for (String notKeyText : new String[] {bare, "", "ed25519."}) {
            ReplyCert cert = RawEd25519.cert(policy, "mcp-entry", notKeyText, NOT_AFTER, POLICY);
            assertTrue(RawEd25519.verify(POLICY.verifyKey(),
                    ReplyCert.signingBytes(policy, "mcp-entry", notKeyText, NOT_AFTER),
                    Base64Url.decode(cert.sig())));
            assertFalse(cert.verifies(policy), notKeyText);
        }
        assertTrue(RawEd25519.cert(policy, "mcp-entry", "mldsa44." + bare, NOT_AFTER, POLICY).verifies(policy));
    }

    /** A member the certificate does not define is refused, not ignored, read from text or from its file. */
    @Test
    void anExtraMemberIsMalformed(@TempDir Path dir) throws Exception {
        String text = issued().toFile().replace("{\n", "{\n  \"note\": \"not signed\",\n");
        Path file = dir.resolve("reply-cert.json");
        Files.writeString(file, text);
        assertEquals(file + ": a member the object does not define",
                assertThrows(IllegalArgumentException.class, () -> ReplyCert.load(file)).getMessage());
        assertEquals("a member the object does not define",
                assertThrows(IllegalArgumentException.class, () -> ReplyCert.parse(text)).getMessage());
    }

    @Test
    void parseRefusesANotAfterThatIsNotAProtocolInteger() throws Exception {
        // A protocol integer by its text: an integer written with a fraction or an exponent is refused too.
        for (String bad : new String[] {"1.0", "1e3", "1798761600000.0", "1.7987616E12", "1.5", "-1", "-1.0",
                "9007199254740992", "9.007199254740992e15", "18446744073709551616", "\"1798761600000\"", "\"1e3\"",
                "null", "true", "[]", "{}"}) {
            ObjectNode o = tree(issued());
            o.set("notAfter", json(bad));
            assertThrows(IllegalArgumentException.class, () -> ReplyCert.parse(o.toString()), bad);
        }
    }

    @Test
    void parseAcceptsTheRangeEnds() throws Exception {
        for (long ok : new long[] {0, MAX_SAFE}) {
            ObjectNode o = tree(issued());
            o.put("notAfter", ok);
            assertEquals(ok, ReplyCert.parse(o.toString()).notAfter());
        }
    }

    @Test
    void parseRefusesAMissingOrNonStringField() {
        for (String field : new String[] {"policy", "svc", "key", "notAfter", "sig"}) {
            ObjectNode missing = tree(issued());
            missing.remove(field);
            assertThrows(IllegalArgumentException.class, () -> ReplyCert.parse(missing.toString()), field);
        }
        for (String field : new String[] {"policy", "svc", "key", "sig"}) {
            ObjectNode number = tree(issued());
            number.put(field, 1);
            assertThrows(IllegalArgumentException.class, () -> ReplyCert.parse(number.toString()), field);
            ObjectNode nul = tree(issued());
            nul.putNull(field);
            assertThrows(IllegalArgumentException.class, () -> ReplyCert.parse(nul.toString()), field);
        }
    }

    @Test
    void parseRefusesANonObject() throws Exception {
        for (String bad : new String[] {"null", "[]", "\"cert\"", "1"}) {
            assertThrows(IllegalArgumentException.class, () -> ReplyCert.parse(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> ReplyCert.parse(null));
    }

    @Test
    void loadsTheToolsFile(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("reply-cert.json");
        Files.writeString(f, tree(issued()).toPrettyString());
        assertEquals(issued(), ReplyCert.load(f));
        for (String bad : new String[] {"{not json", "", "[]", issued().toJson() + " {}"}) {
            Files.writeString(f, bad);
            assertThrows(IllegalArgumentException.class, () -> ReplyCert.load(f), bad);
        }
    }
}
