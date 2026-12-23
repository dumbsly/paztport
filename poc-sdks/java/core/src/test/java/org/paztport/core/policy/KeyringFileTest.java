// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.MalformedKeyTextException;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.encoding.MalformedJsonException;
import org.paztport.core.encoding.MalformedJsonException.Step;

class KeyringFileTest {

    private static final SigningKey POLICY = SigningKey.generate();
    private static final SigningKey OTHER = SigningKey.generate();

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final long NOT_AFTER = 1_798_761_600_000L;
    private static final long MAX_SAFE = (1L << 53) - 1;
    private static final Map<String, String> SERVICES = Map.of("pi", pub(SigningKey.generate()));

    private static KeyringFile signedRing() {
        return KeyringFile.sign(SERVICES, pub(POLICY), NOT_AFTER, POLICY);
    }

    private static JsonNode json(String text) throws Exception {
        return JSON.readTree(text);
    }

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    private static KeyringFile signed() {
        return KeyringFile.sign(Map.of("pi", pub(SigningKey.generate())), pub(POLICY), NOT_AFTER,
                POLICY);
    }

    @Test
    void verifiesUnderItsOwnPolicyKey() {
        assertTrue(signed().verifies(pub(POLICY)));
    }

    @Test
    void failsUnderAnotherKey() {
        assertFalse(signed().verifies(pub(OTHER)));
    }

    @Test
    void failsWithOneServiceKeyChanged() {
        KeyringFile f = signed();
        KeyringFile tampered = new KeyringFile(Map.of("pi", pub(OTHER)), f.policy(), f.sig(), f.notAfter());
        assertFalse(tampered.verifies(pub(POLICY)));
    }

    @Test
    void unsignedNeverVerifies() {
        assertFalse(new KeyringFile(Map.of("pi", pub(OTHER)), pub(POLICY), null, NOT_AFTER).verifies(pub(POLICY)));
    }

    @Test
    void garbageSigDoesNotThrow() {
        assertFalse(new KeyringFile(Map.of(), pub(POLICY), "!!", NOT_AFTER).verifies(pub(POLICY)));
    }

    @Test
    void aSignedKeyringRoundTripsAndAFileWithoutASigIsRefused() {
        KeyringFile f = signed();
        assertEquals(f, KeyringFile.parse(f.toJson()));
        KeyringFile bare = new KeyringFile(Map.of(), "p", null, 1);
        assertNull(bare.sig());
        assertEquals("{\"notAfter\":1,\"policy\":\"p\",\"services\":{}}", bare.toJson());
        assertEquals("no member sig",
                assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(bare.toJson())).getMessage());
    }

    @Test
    void sigTextMustBeCanonicalEncoding() {
        KeyringFile f = signed();
        assertFalse(new KeyringFile(f.services(), f.policy(), f.sig() + "==", f.notAfter()).verifies(pub(POLICY)));
    }

    @Test
    void signsTheWindowUnderTheDomainPrefix() {
        // the suite line is the suite the policy key names, whatever it is
        assertEquals("paztport-keyring\ned25519\n{\"notAfter\":1798761600000,\"policy\":\"ed25519.AAAA\","
                + "\"services\":{\"a\":\"K\"}}",
                new String(KeyringFile.signingBytes("ed25519.AAAA", Map.of("a", "K"), NOT_AFTER),
                        StandardCharsets.UTF_8));
        assertEquals("paztport-keyring\nmldsa44\n{\"notAfter\":9007199254740991,\"policy\":\"mldsa44.AAAA\","
                + "\"services\":{}}",
                new String(KeyringFile.signingBytes("mldsa44.AAAA", Map.of(), MAX_SAFE), StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.signingBytes("ed25519.AAAA", Map.of(), -1));
        assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.signingBytes("ed25519.AAAA", Map.of(), MAX_SAFE + 1));
        // a policy key that names no suite gives no signed bytes
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.signingBytes("P", Map.of(), NOT_AFTER));
    }

    /**
     * wire.md, The signed keyring: each key is a key text, wherever a keyring is read, and a signer refuses to sign
     * one that is not. A key in a suite this SDK does not implement, or whose bytes are not a key of its suite, is
     * kept; a malformed one, a key of an earlier wire version among them, refuses the keyring, though the policy key
     * signed it. No refusal quotes a key.
     */
    @Test
    void aKeyringHoldsKeyTextsAndKeepsThoseItCannotUse() {
        String good = SERVICES.get("pi");
        String bare = good.substring("ed25519.".length());
        assertTrue(bare.startsWith("MCow"));
        for (String kept : new String[] {"mldsa44.AAAA", "mldsa44." + bare, "ed25519.AAAA", "ed25519-mldsa44.AA"}) {
            KeyringFile signed = KeyringFile.sign(Map.of("pi", good, "next", kept), pub(POLICY), NOT_AFTER, POLICY);
            KeyringFile read = KeyringFile.parse(signed.toFile());
            assertEquals(kept, read.services().get("next"), kept);
            assertTrue(read.verifies(pub(POLICY)), kept);
            assertTrue(Keyring.fromFile(read).keyFor("pi").usable());
            assertFalse(Keyring.fromFile(read).keyFor("next").usable(), kept);
        }
        for (String malformed : new String[] {bare, "", "k", "ed25519.", "Ed25519.AAAA", "ed25519.AB"}) {
            Map<String, String> services = Map.of("pi", good, "next", malformed);
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> KeyringFile.sign(services, pub(POLICY), NOT_AFTER, POLICY), malformed);
            // neither the malformed value nor the good key beside it
            assertFalse(RawEd25519.quotes(refused.getMessage(), malformed), refused.getMessage());
            assertFalse(RawEd25519.quotes(refused.getMessage(), good), refused.getMessage());
            // signed by the policy key all the same, as another signer could: the reader refuses it
            String sig = Base64Url.encode(RawEd25519.sign(POLICY,
                    KeyringFile.signingBytes(pub(POLICY), services, NOT_AFTER)));
            KeyringFile built = new KeyringFile(services, pub(POLICY), sig, NOT_AFTER);
            assertTrue(RawEd25519.verify(POLICY.verifyKey(),
                    KeyringFile.signingBytes(pub(POLICY), services, NOT_AFTER), Base64Url.decode(sig)),
                    "the control: the policy key signed it");
            assertFalse(built.verifies(pub(POLICY)), "a keyring no reader takes verifies for no one");
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> KeyringFile.parse(built.toFile()), malformed);
            assertEquals("member services holds a value that is not a key text", e.getMessage());
        }
        // a malformed policy key
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(
                new KeyringFile(SERVICES, bare, "AAAA", NOT_AFTER).toFile()));
        assertEquals("member policy is not a key text", e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.sign(SERVICES, bare, NOT_AFTER, POLICY));
    }

    /**
     * A signer names the policy key and signs with it: a keyring naming any key but the signing key's own could
     * never verify, the suite its bytes name and the suite it is signed by being two things then, so it is refused.
     */
    @Test
    void signRefusesAPolicyKeyThatIsNotTheSigningKeysOwn() {
        String message = "the policy key a keyring names must be the signing key's own";
        assertEquals(message, assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.sign(SERVICES, pub(OTHER), NOT_AFTER, POLICY)).getMessage());
        String relabelled = "mldsa44" + pub(POLICY).substring(7);
        assertEquals(message, assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.sign(SERVICES, relabelled, NOT_AFTER, POLICY)).getMessage());
        assertTrue(KeyringFile.sign(SERVICES, pub(POLICY), NOT_AFTER, POLICY).verifies(pub(POLICY)));
    }

    /** A keyring's text form holds its services' names and window, and no key text or signature. */
    @Test
    void toStringHoldsNoKeyText() {
        KeyringFile f = KeyringFile.sign(SERVICES, pub(POLICY), NOT_AFTER, POLICY);
        assertEquals("KeyringFile[services=[pi], notAfter=" + NOT_AFTER + "]", f.toString());
        assertFalse(RawEd25519.quotes(f.toString(), SERVICES.get("pi")));
        assertFalse(RawEd25519.quotes(f.toString(), pub(POLICY)));
        assertFalse(f.toString().contains(f.sig()));
    }

    /** Nothing verifies under a pin this SDK cannot use, whichever suite line the signature was made over. */
    @Test
    void nothingVerifiesUnderAPinInAnotherSuite() {
        String pin = "mldsa44" + pub(POLICY).substring(7);
        assertFalse(RawEd25519.keyringOverLine(SERVICES, pin, NOT_AFTER, POLICY, "mldsa44").verifies(pin));
        assertFalse(RawEd25519.keyringOverLine(SERVICES, pin, NOT_AFTER, POLICY, "ed25519").verifies(pin));
        // the control: the same services under the genuine key, signed as ed25519, verify
        assertTrue(KeyringFile.sign(SERVICES, pub(POLICY), NOT_AFTER, POLICY).verifies(pub(POLICY)));
    }

    /** A keyring signed over an earlier wire version's bytes, the same but for the suite line, does not verify. */
    @Test
    void aKeyringSignedWithoutTheSuiteLineDoesNotVerify() {
        String v5 = new String(KeyringFile.signingBytes(pub(POLICY), SERVICES, NOT_AFTER), StandardCharsets.UTF_8);
        assertTrue(v5.startsWith("paztport-keyring\ned25519\n{"));
        String v4 = "paztport-keyring\n" + v5.substring("paztport-keyring\ned25519\n".length());
        String sig = Base64Url.encode(RawEd25519.sign(POLICY, v4.getBytes(StandardCharsets.UTF_8)));
        assertFalse(new KeyringFile(SERVICES, pub(POLICY), sig, NOT_AFTER).verifies(pub(POLICY)));
    }

    @Test
    void roundTrip() throws Exception {
        KeyringFile f = signedRing();
        assertEquals(NOT_AFTER, f.notAfter());
        assertEquals(SERVICES, f.services());
        assertTrue(f.verifies(pub(POLICY)));
        assertFalse(f.verifies(pub(OTHER)));
        KeyringFile parsed = KeyringFile.parse(f.toJson());
        assertEquals(f, parsed);
        assertTrue(parsed.verifies(pub(POLICY)));
    }

    @Test
    void tamperedNotAfterFails() {
        KeyringFile f = signedRing();
        assertFalse(new KeyringFile(f.services(), f.policy(), f.sig(), NOT_AFTER + 1).verifies(pub(POLICY)));
    }

    @Test
    void tamperedServiceFails() {
        KeyringFile f = signedRing();
        assertFalse(new KeyringFile(Map.of("pi", pub(OTHER)), f.policy(), f.sig(), f.notAfter())
                .verifies(pub(POLICY)));
    }

    @Test
    void aSignatureOverTheServicesAndPolicyKeyAloneFails() {
        String body = "{\"policy\":\"" + pub(POLICY) + "\",\"services\":{\"pi\":\"" + SERVICES.get("pi") + "\"}}";
        // version 5's bytes of the keyring without its window, so a verifier that left notAfter out would accept
        String sig = Base64Url.encode(POLICY.sign("paztport-keyring\n", body.getBytes(StandardCharsets.UTF_8)));
        assertFalse(new KeyringFile(SERVICES, pub(POLICY), sig, NOT_AFTER).verifies(pub(POLICY)),
                "a window must not be lent to a signature that never covered one");
    }

    @Test
    void currentAtNotAfterNotAfter() {
        KeyringFile f = signedRing();
        assertTrue(f.isCurrent(NOT_AFTER));
        assertFalse(f.isCurrent(NOT_AFTER + 1));
    }

    @Test
    void renewedKeepsServicesAndPolicy() {
        KeyringFile old = KeyringFile.sign(SERVICES, pub(POLICY), 1000, POLICY);
        KeyringFile renewed = old.renewed(NOT_AFTER + 5, POLICY);
        assertEquals(old.services(), renewed.services());
        assertEquals(old.policy(), renewed.policy());
        assertEquals(NOT_AFTER + 5, renewed.notAfter());
        assertTrue(renewed.verifies(pub(POLICY)));
    }

    @Test
    void notAfterIsAProtocolInteger() throws Exception {
        KeyringFile f = signedRing();
        String head = "{\"services\":" + JSON.writeValueAsString(SERVICES) + ",\"policy\":\"" + f.policy()
                + "\",\"sig\":\"" + f.sig() + "\",\"notAfter\":";
        assertEquals(MAX_SAFE, KeyringFile.parse(head + MAX_SAFE + "}").notAfter());
        assertEquals(0L, KeyringFile.parse(head + "0}").notAfter());
        assertTrue(KeyringFile.parse(head + NOT_AFTER + "}").verifies(pub(POLICY)));
        for (String bad : new String[] {"1.0e12", "1798761600000.0", "1.5", "-1", String.valueOf(MAX_SAFE + 1),
                "\"1798761600000\"", "null", "true", "{}", "[]"}) {
            assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(head + bad + "}"), bad);
        }
    }

    @Test
    void parseRefusesAMalformedKeyring() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(null));
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse("[]"));
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse("{\"policy\":\"p\"}"));
        assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.parse("{\"services\":{\"a\":1},\"policy\":\"p\"}"));
        assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.parse("{\"services\":[],\"policy\":\"p\"}"));
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse("{\"services\":{}}"));
        assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.parse("{\"services\":{},\"policy\":\"p\",\"sig\":7,\"notAfter\":1}"));
    }

    /** Each refusal names the member at fault: a service key that is not a string names {@code services}. */
    @Test
    void aServiceKeyThatIsNotAStringNamesServices() {
        String text = "{\"notAfter\":1,\"policy\":\"p\",\"services\":{\"pi\":1},\"sig\":\"s\"}";
        assertEquals("member services holds a value that is not a string",
                assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(text)).getMessage());
        assertEquals("member services is not an object", assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.parse(text.replace("{\"pi\":1}", "[]"))).getMessage());
    }

    /** A service's name is data, checked by the route-node rule, and the refusal does not repeat it. */
    @Test
    void aServiceNameThatIsNotARouteNodeIsMalformed() {
        for (String name : new String[] {"", ".", "..", "a/b", "a\\b", "a|b"}) {
            Map<String, String> services = Map.of(name, SERVICES.get("pi"));
            String sig = Base64Url.encode(RawEd25519.sign(POLICY,
                    KeyringFile.signingBytes(pub(POLICY), services, NOT_AFTER)));
            String text = new KeyringFile(services, pub(POLICY), sig, NOT_AFTER).toFile();
            assertEquals("member services holds a name that is not a route node",
                    assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(text), name).getMessage());
        }
    }

    /** The writer refuses what every reader refuses, before it signs. */
    @Test
    void signRefusesAServiceNameThatIsNotARouteNode() {
        for (String name : new String[] {"", ".", "..", "a/b", "a\\b", "a|b"}) {
            String message = assertThrows(IllegalArgumentException.class, () -> KeyringFile.sign(
                    Map.of(name, SERVICES.get("pi")), pub(POLICY), NOT_AFTER, POLICY), name).getMessage();
            assertTrue(message.contains("route node"), message);
        }
    }

    @Test
    void loadReadsTheFileStrictly(@TempDir Path dir) throws Exception {
        KeyringFile f = signedRing();
        Path file = dir.resolve("keyring.json");
        Files.write(file, JSON.writeValueAsBytes(f));
        assertEquals(f, KeyringFile.load(file));
        Files.writeString(file, "{\"services\":{},\"policy\":\"p\",\"notAfter\":1.5}");
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.load(file));
        Files.writeString(file, "{not json");
        assertThrows(IllegalArgumentException.class, () -> KeyringFile.load(file));
    }

    /**
     * A keyring without {@code notAfter} is malformed, read from text or from a file, with the answer a
     * {@code notAfter} that is not an integer gets. Its signature is over the services and policy key alone, so it
     * would verify were the reader to take the missing window for none.
     */
    @Test
    void aKeyringWithoutNotAfterIsRefused(@TempDir Path dir) throws Exception {
        String body = "{\"policy\":\"" + pub(POLICY) + "\",\"services\":{\"pi\":\"" + SERVICES.get("pi") + "\"}}";
        String sig = Base64Url.encode(POLICY.sign("paztport-keyring\n", body.getBytes(StandardCharsets.UTF_8)));
        String text = body.substring(0, body.length() - 1) + ",\"sig\":\"" + sig + "\"}";
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(text));
        assertEquals("no member notAfter", e.getMessage());
        Path file = dir.resolve("keyring.json");
        Files.writeString(file, text);
        e = assertThrows(IllegalArgumentException.class, () -> KeyringFile.load(file));
        assertEquals(file + ": no member notAfter", e.getMessage());
    }

    /**
     * A file is read in any member order and spacing: here as Jackson's pretty printer writes one, members in the
     * record's order, {@code " : "} between a name and its value, and no newline at the end.
     */
    @Test
    void aFileInAnyMemberOrderAndSpacingLoads(@TempDir Path dir) throws Exception {
        KeyringFile f = signedRing();
        String text = "{\n  \"services\" : {\n    \"pi\" : \"" + SERVICES.get("pi") + "\"\n  },\n  \"policy\" : \""
                + f.policy() + "\",\n  \"sig\" : \"" + f.sig() + "\",\n  \"notAfter\" : " + NOT_AFTER + "\n}";
        Path file = dir.resolve("keyring.json");
        Files.writeString(file, text);
        assertEquals(f, KeyringFile.load(file));
        assertEquals(f, KeyringFile.parse(text));
    }

    /** A {@code notAfter} is a protocol integer by its text: {@code 1798761600000.0} does not read, though equal. */
    @Test
    void aNotAfterWrittenWithAFractionIsMalformed(@TempDir Path dir) throws Exception {
        String text = signedRing().toFile().replace(NOT_AFTER + ",", NOT_AFTER + ".0,");
        assertTrue(text.contains("1798761600000.0"), text);
        Path file = dir.resolve("keyring.json");
        Files.writeString(file, text);
        assertEquals(Step.PARSE, assertThrows(MalformedJsonException.class, () -> KeyringFile.load(file)).step());
        assertEquals(Step.PARSE, assertThrows(MalformedJsonException.class, () -> KeyringFile.parse(text)).step());
    }

    /**
     * A keyring written for an earlier wire version holds keys with no suite, and is the file most easily left behind
     * when keys are made again. Its refusal names the file, says to make new keys, and quotes no key. The same text
     * read with no file gets no such word.
     */
    @Test
    void aKeyringFileOfAnEarlierWireVersionIsRefusedNamingTheFileAndSayingToMakeNewKeys(@TempDir Path dir)
            throws Exception {
        KeyringFile f = signedRing();
        String serviceKey = SERVICES.get("pi");
        Path file = dir.resolve("keyring.json");
        for (String[] c : new String[][] {{serviceKey, "member services holds a value that is not a key text"},
                {f.policy(), "member policy is not a key text"}}) {
            String bare = c[0].substring("ed25519.".length());
            String text = f.toFile().replace("\"" + c[0] + "\"", "\"" + bare + "\"");
            assertTrue(text.contains("\"" + bare + "\""), text);
            Files.writeString(file, text);
            MalformedKeyTextException e = assertThrows(MalformedKeyTextException.class, () -> KeyringFile.load(file));
            assertEquals(file + ": " + c[1] + ": a key that names no signature suite was written for an earlier wire"
                    + " version, so make new keys", e.getMessage());
            assertFalse(RawEd25519.quotes(e.getMessage(), c[0]), e.getMessage());
            assertEquals(c[1], assertThrows(MalformedKeyTextException.class, () -> KeyringFile.parse(text))
                    .getMessage());
        }
    }

    /**
     * wire.md, Suites: a keyring holding a service key that is not a key text is one no reader takes, so it verifies
     * for no one, though the policy key signed exactly its bytes under this wire version's rules. The control: the
     * same hand signature over key texts verifies, a key this SDK cannot use among them.
     */
    @Test
    void aKeyringHoldingAServiceKeyThatIsNotAKeyTextDoesNotVerifyThoughSignedOverItsBytes() {
        String bare = SERVICES.get("pi").substring("ed25519.".length());
        for (String notKeyText : new String[] {bare, "", "ed25519."}) {
            KeyringFile ring = RawEd25519.keyring(Map.of("pi", SERVICES.get("pi"), "old", notKeyText), pub(POLICY),
                    NOT_AFTER, POLICY);
            assertTrue(RawEd25519.verify(POLICY.verifyKey(),
                    KeyringFile.signingBytes(ring.policy(), ring.services(), NOT_AFTER),
                    Base64Url.decode(ring.sig())), "the signature is the policy key's over the keyring's bytes");
            assertFalse(ring.verifies(pub(POLICY)), notKeyText);
        }
        KeyringFile kept = RawEd25519.keyring(Map.of("pi", SERVICES.get("pi"), "next", "mldsa44." + bare),
                pub(POLICY), NOT_AFTER, POLICY);
        assertTrue(kept.verifies(pub(POLICY)));
    }

    /** A member the keyring does not define is refused, not ignored. */
    @Test
    void anExtraMemberIsMalformed(@TempDir Path dir) throws Exception {
        String text = signedRing().toFile().replace("{\n", "{\n  \"note\": \"not signed\",\n");
        Path file = dir.resolve("keyring.json");
        Files.writeString(file, text);
        assertEquals(file + ": a member the object does not define",
                assertThrows(IllegalArgumentException.class, () -> KeyringFile.load(file)).getMessage());
        assertEquals("a member the object does not define",
                assertThrows(IllegalArgumentException.class, () -> KeyringFile.parse(text)).getMessage());
    }

    @Test
    void garbageNeverThrows() {
        assertFalse(new KeyringFile(SERVICES, pub(POLICY), "!!", NOT_AFTER).verifies(pub(POLICY)));
        assertFalse(new KeyringFile(SERVICES, pub(POLICY), signedRing().sig(), -1L).verifies(pub(POLICY)));
    }

    @Test
    void signRefusesAServiceNameWithHash() {
        SigningKey key = SigningKey.generate();
        assertThrows(IllegalArgumentException.class,
                () -> KeyringFile.sign(Map.of("a#b", pub(key)), pub(POLICY), NOT_AFTER, POLICY));
    }
}
