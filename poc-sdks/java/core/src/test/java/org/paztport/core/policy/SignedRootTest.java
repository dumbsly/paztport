// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.policy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.encoding.MalformedJsonException;
import org.paztport.core.encoding.MalformedJsonException.Step;
import org.paztport.core.session.ReplyCert;

class SignedRootTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SigningKey POLICY = SigningKey.generate();
    private static final long NOT_AFTER = 1_798_761_600_000L;
    private static final long MAX_SAFE = (1L << 53) - 1;
    private static final byte[] ROOT = Crypto.sha256("root".getBytes(StandardCharsets.UTF_8));

    private static SignedRoot signedRoot() {
        return SignedRoot.sign(ROOT, "r1", NOT_AFTER, POLICY);
    }

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    private static JsonNode json(String text) throws Exception {
        return JSON.readTree(text);
    }

    @Test
    void signedRootVerifiesWithPolicyPublicKey() {
        SigningKey policy = SigningKey.generate();
        byte[] root = Crypto.sha256("root".getBytes());

        SignedRoot signed = SignedRoot.sign(root, "r1", NOT_AFTER, policy);

        assertTrue(signed.verify(policy.verifyKey()));
        assertArrayEquals(root, signed.rootBytes());
        assertEquals("r1", signed.rootId());
    }

    @Test
    void verifyFailsWithWrongPolicyKey() {
        SigningKey policy = SigningKey.generate();
        SigningKey attacker = SigningKey.generate();
        SignedRoot signed = SignedRoot.sign(Crypto.sha256("root".getBytes()), "r1", NOT_AFTER, policy);

        assertFalse(signed.verify(attacker.verifyKey()));
    }

    @Test
    void verifyFailsWhenRootTampered() {
        SigningKey policy = SigningKey.generate();
        SignedRoot signed = SignedRoot.sign(Crypto.sha256("root".getBytes()), "r1", NOT_AFTER, policy);

        SignedRoot forged = new SignedRoot(
                signed.rootId(), Base64Url.encode(Crypto.sha256("evil".getBytes())), signed.sig(), signed.notAfter());
        assertFalse(forged.verify(policy.verifyKey()));
    }

    @Test
    void verifyFailsWhenRootIdTampered() {
        SigningKey policy = SigningKey.generate();
        SignedRoot signed = SignedRoot.sign(Crypto.sha256("root".getBytes()), "r1", NOT_AFTER, policy);

        SignedRoot forged = new SignedRoot("r2", signed.root(), signed.sig(), signed.notAfter());
        assertFalse(forged.verify(policy.verifyKey()));
    }

    @Test
    void encodeDecodeRoundTrips() {
        SigningKey policy = SigningKey.generate();
        SignedRoot signed = SignedRoot.sign(Crypto.sha256("root".getBytes()), "r1", NOT_AFTER, policy);

        SignedRoot decoded = SignedRoot.decode(signed.encode());
        assertEquals(signed, decoded);
        assertTrue(decoded.verify(policy.verifyKey()));
    }

    @Test
    void signsUnderItsOwnDomainPrefix() {
        assertEquals("paztport-root\ned25519\n{\"notAfter\":1798761600000,\"root\":\"R\",\"rootId\":\"r1\"}",
                new String(SignedRoot.signingBytes("ed25519", "r1", "R", NOT_AFTER), StandardCharsets.UTF_8));
        assertEquals("paztport-root\nmldsa44\n{\"notAfter\":9007199254740991,\"root\":\"R\",\"rootId\":\"r1\"}",
                new String(SignedRoot.signingBytes("mldsa44", "r1", "R", MAX_SAFE), StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class, () -> SignedRoot.signingBytes("ed25519", "r1", "R", -1));
        assertThrows(IllegalArgumentException.class,
                () -> SignedRoot.signingBytes("ed25519", "r1", "R", MAX_SAFE + 1));
    }

    @Test
    void roundTrip() throws Exception {
        SignedRoot r = signedRoot();
        assertEquals(NOT_AFTER, r.notAfter());
        assertEquals("r1", r.rootId());
        assertArrayEquals(ROOT, r.rootBytes());
        assertTrue(r.verify(POLICY.verifyKey()));
        assertFalse(r.verify(SigningKey.generate().verifyKey()));

        SignedRoot parsed = SignedRoot.parse(r.toJson());
        assertEquals(r, parsed);
        assertTrue(parsed.verify(POLICY.verifyKey()));
        assertEquals(r, SignedRoot.decode(r.encode()));
        // The readers that still bind the record keep the window.
        assertEquals(r, JSON.readValue(JSON.writeValueAsBytes(r), SignedRoot.class));
    }

    /**
     * wire.md, Suites: nothing verifies under a pin this SDK cannot use. The pin here holds the policy key's own
     * bytes under another suite's name; neither the root signed over the bytes naming that suite, which a verifier
     * trying the bytes as an Ed25519 key would accept, nor the genuine root, which one that dropped the pin's suite
     * name would, verifies under it.
     */
    @Test
    void nothingVerifiesUnderAPinInAnotherSuite() {
        SignedRoot genuine = signedRoot();
        VerifyKey pin = VerifyKey.parse("mldsa44" + POLICY.verifyKey().text().substring(7));
        assertFalse(genuine.verify(pin), "signed over the ed25519 line");
        String overItsOwn = Base64Url.encode(RawEd25519.sign(POLICY,
                SignedRoot.signingBytes("mldsa44", genuine.rootId(), genuine.root(), genuine.notAfter())));
        assertFalse(new SignedRoot(genuine.rootId(), genuine.root(), overItsOwn, genuine.notAfter()).verify(pin));
        assertFalse(genuine.verify(VerifyKey.parse("ed25519.AAAA")), "ed25519 bytes that are not a key");
        assertTrue(genuine.verify(POLICY.verifyKey()), "the control");
    }

    /** A root signed over an earlier wire version's bytes, the same but for the suite line, does not verify. */
    @Test
    void aRootSignedWithoutTheSuiteLineDoesNotVerify() {
        SignedRoot genuine = signedRoot();
        String v5 = new String(SignedRoot.signingBytes("ed25519", genuine.rootId(), genuine.root(),
                genuine.notAfter()), StandardCharsets.UTF_8);
        assertTrue(v5.startsWith("paztport-root\ned25519\n{"));
        String v4 = "paztport-root\n" + v5.substring("paztport-root\ned25519\n".length());
        String sig = Base64Url.encode(RawEd25519.sign(POLICY, v4.getBytes(StandardCharsets.UTF_8)));
        assertFalse(new SignedRoot(genuine.rootId(), genuine.root(), sig, genuine.notAfter())
                .verify(POLICY.verifyKey()));
    }

    /** A signature of another length than the suite's is one that does not verify, never an error. */
    @Test
    void aSignatureOfAnotherLengthDoesNotVerify() {
        SignedRoot genuine = signedRoot();
        for (int length : new int[] {0, 63, 65}) {
            assertFalse(new SignedRoot(genuine.rootId(), genuine.root(), Base64Url.encode(new byte[length]),
                    genuine.notAfter()).verify(POLICY.verifyKey()), length + " bytes");
        }
    }

    @Test
    void tamperedNotAfterFails() {
        SignedRoot r = signedRoot();
        assertFalse(new SignedRoot(r.rootId(), r.root(), r.sig(), NOT_AFTER + 1).verify(POLICY.verifyKey()));
    }

    @Test
    void aSignatureThatCoversNoWindowFails() {
        // version 5's bytes of the root without its window, so a verifier that left notAfter out would accept
        String sig = Base64Url.encode(POLICY.sign("paztport-root\n",
                ("{\"root\":\"" + Base64Url.encode(ROOT) + "\",\"rootId\":\"r1\"}").getBytes(StandardCharsets.UTF_8)));
        assertFalse(new SignedRoot("r1", Base64Url.encode(ROOT), sig, NOT_AFTER).verify(POLICY.verifyKey()),
                "a window must not be lent to a signature that never covered one");
    }

    @Test
    void tamperedRootOrRootIdFails() {
        SignedRoot r = signedRoot();
        assertFalse(new SignedRoot("r2", r.root(), r.sig(), r.notAfter()).verify(POLICY.verifyKey()));
        assertFalse(new SignedRoot(r.rootId(), Base64Url.encode(Crypto.sha256("evil".getBytes())), r.sig(),
                r.notAfter()).verify(POLICY.verifyKey()));
    }

    @Test
    void currentAtNotAfterNotAfter() {
        SignedRoot r = signedRoot();
        assertTrue(r.isCurrent(NOT_AFTER - 1));
        assertTrue(r.isCurrent(NOT_AFTER));
        assertFalse(r.isCurrent(NOT_AFTER + 1));
    }

    @Test
    void renewedKeepsRootAndRootId() {
        SignedRoot old = SignedRoot.sign(ROOT, "r1", 1000, POLICY);
        SignedRoot renewed = old.renewed(NOT_AFTER + 5, POLICY);
        assertEquals(old.rootId(), renewed.rootId());
        assertEquals(old.root(), renewed.root());
        assertEquals(NOT_AFTER + 5, renewed.notAfter());
        assertTrue(renewed.verify(POLICY.verifyKey()));
        SignedRoot again = signedRoot().renewed(NOT_AFTER + 9, POLICY);
        assertEquals(NOT_AFTER + 9, again.notAfter());
        assertTrue(again.verify(POLICY.verifyKey()));
    }

    @Test
    void notAfterIsAProtocolInteger() throws Exception {
        SignedRoot r = signedRoot();
        String head = "{\"rootId\":\"r1\",\"root\":\"" + r.root() + "\",\"sig\":\"" + r.sig() + "\",\"notAfter\":";
        assertEquals(MAX_SAFE, SignedRoot.parse(head + MAX_SAFE + "}").notAfter());
        assertEquals(0L, SignedRoot.parse(head + "0}").notAfter());
        assertTrue(SignedRoot.parse(head + NOT_AFTER + "}").verify(POLICY.verifyKey()));
        for (String bad : new String[] {"1.0e12", "1798761600000.0", "1.5", "-1", String.valueOf(MAX_SAFE + 1),
                "\"1798761600000\"", "null", "true", "{}", "[]"}) {
            assertThrows(IllegalArgumentException.class, () -> SignedRoot.parse(head + bad + "}"), bad);
        }
    }

    @Test
    void parseRefusesAMalformedRoot() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> SignedRoot.parse(null));
        assertThrows(IllegalArgumentException.class, () -> SignedRoot.parse("[]"));
        assertThrows(IllegalArgumentException.class,
                () -> SignedRoot.parse("{\"root\":\"R\",\"sig\":\"S\"}"));
        assertThrows(IllegalArgumentException.class,
                () -> SignedRoot.parse("{\"rootId\":1,\"root\":\"R\",\"sig\":\"S\"}"));
        assertThrows(IllegalArgumentException.class,
                () -> SignedRoot.parse("{\"rootId\":\"r1\",\"root\":\"R\"}"));
    }

    @Test
    void loadReadsTheFileStrictly(@TempDir Path dir) throws Exception {
        SignedRoot r = signedRoot();
        Path file = dir.resolve("root.json");
        Files.write(file, JSON.writeValueAsBytes(r));
        assertEquals(r, SignedRoot.load(file));
        Files.writeString(file, "{\"rootId\":\"r1\",\"root\":\"R\",\"sig\":\"S\",\"notAfter\":1.5}");
        assertThrows(IllegalArgumentException.class, () -> SignedRoot.load(file));
        Files.writeString(file, "{not json");
        assertThrows(IllegalArgumentException.class, () -> SignedRoot.load(file));
    }

    /**
     * A root without {@code notAfter} is malformed, read from text, from a file or from its encoding, with the answer
     * a {@code notAfter} that is not an integer gets. Its signature covers no window, so it would verify were
     * the reader to take the missing window for none.
     */
    @Test
    void aRootWithoutNotAfterIsRefused(@TempDir Path dir) throws Exception {
        String root = Base64Url.encode(ROOT);
        String sig = Base64Url.encode(POLICY.sign("paztport-root\n",
                ("{\"root\":\"" + root + "\",\"rootId\":\"r1\"}").getBytes(StandardCharsets.UTF_8)));
        String text = "{\"root\":\"" + root + "\",\"rootId\":\"r1\",\"sig\":\"" + sig + "\"}";
        String message = "no member notAfter";
        assertEquals(message, assertThrows(IllegalArgumentException.class, () -> SignedRoot.parse(text)).getMessage());
        assertEquals(message, assertThrows(IllegalArgumentException.class,
                () -> SignedRoot.decode(Base64Url.encode(text.getBytes(StandardCharsets.UTF_8)))).getMessage());
        Path file = dir.resolve("root.json");
        Files.writeString(file, text);
        // read from its file, the refusal names the file
        assertEquals(file + ": " + message,
                assertThrows(IllegalArgumentException.class, () -> SignedRoot.load(file)).getMessage());
    }

    /**
     * A file is read in any member order and spacing: here as Jackson's pretty printer writes one, members in the
     * record's order, {@code " : "} between a name and its value, and no newline at the end.
     */
    @Test
    void aFileInAnyMemberOrderAndSpacingLoads(@TempDir Path dir) throws Exception {
        SignedRoot r = signedRoot();
        String text = "{\n  \"rootId\" : \"r1\",\n  \"root\" : \"" + r.root() + "\",\n  \"sig\" : \"" + r.sig()
                + "\",\n  \"notAfter\" : " + NOT_AFTER + "\n}";
        Path file = dir.resolve("root.json");
        Files.writeString(file, text);
        assertEquals(r, SignedRoot.load(file));
        assertEquals(r, SignedRoot.parse(text));
    }

    /** A {@code notAfter} is a protocol integer by its text: {@code 1798761600000.0} does not read, though equal. */
    @Test
    void aNotAfterWrittenWithAFractionIsMalformed(@TempDir Path dir) throws Exception {
        String text = signedRoot().toFile().replace(NOT_AFTER + ",", NOT_AFTER + ".0,");
        assertTrue(text.contains("1798761600000.0"), text);
        Path file = dir.resolve("root.json");
        Files.writeString(file, text);
        assertEquals(Step.PARSE, assertThrows(MalformedJsonException.class, () -> SignedRoot.load(file)).step());
        assertEquals(Step.PARSE, assertThrows(MalformedJsonException.class, () -> SignedRoot.parse(text)).step());
    }

    /** A member the root does not define is refused, not ignored. */
    @Test
    void anExtraMemberIsMalformed(@TempDir Path dir) throws Exception {
        String text = signedRoot().toFile().replace("{\n", "{\n  \"note\": \"not signed\",\n");
        Path file = dir.resolve("root.json");
        Files.writeString(file, text);
        assertEquals(file + ": a member the object does not define",
                assertThrows(IllegalArgumentException.class, () -> SignedRoot.load(file)).getMessage());
        assertEquals("a member the object does not define",
                assertThrows(IllegalArgumentException.class, () -> SignedRoot.parse(text)).getMessage());
    }

    /** A token is a wire object: the root's JCS bytes and no other spelling of them. */
    @Test
    void aTokenThatIsNotTheRootsCanonicalBytesIsMalformed() {
        SignedRoot r = signedRoot();
        assertEquals(r, SignedRoot.decode(r.encode()));
        String spaced = Base64Url.encode(r.toFile().getBytes(StandardCharsets.UTF_8));
        assertEquals(Step.CANONICAL,
                assertThrows(MalformedJsonException.class, () -> SignedRoot.decode(spaced)).step());
    }

    @Test
    void verifyNeverThrows() {
        assertFalse(new SignedRoot("r1", "R", "!!", NOT_AFTER).verify(POLICY.verifyKey()));
        assertFalse(new SignedRoot(null, null, signedRoot().sig(), NOT_AFTER).verify(POLICY.verifyKey()));
        assertFalse(new SignedRoot("r1", signedRoot().root(), signedRoot().sig(), -1L).verify(POLICY.verifyKey()));
        assertFalse(new SignedRoot("r1", signedRoot().root(), null, NOT_AFTER).verify(POLICY.verifyKey()));
    }

    @Test
    void rootSignatureIsNotAKeyringSignature() {
        Map<String, String> services = Map.of("pi", pub(SigningKey.generate()));
        SignedRoot root = signedRoot();
        assertFalse(new KeyringFile(services, pub(POLICY), root.sig(), root.notAfter()).verifies(pub(POLICY)),
                "a root signature offered with a keyring's fields");
        KeyringFile ring = KeyringFile.sign(services, pub(POLICY), NOT_AFTER, POLICY);
        assertFalse(new SignedRoot(root.rootId(), root.root(), ring.sig(), ring.notAfter()).verify(POLICY.verifyKey()),
                "a keyring signature offered as a root's");
    }

    // These would also fail incidentally, since the bodies differ; the literal signing-bytes tests are what pin the
    // prefixes.
    @Test
    void rootSignatureIsNotAReplyCertificateSignature() {
        SignedRoot root = signedRoot();
        ReplyCert cert = ReplyCert.issue(pub(POLICY), "partner", pub(SigningKey.generate()), NOT_AFTER,
                POLICY);
        assertTrue(root.verify(POLICY.verifyKey()) && cert.verifies(pub(POLICY)));
        assertFalse(new SignedRoot(root.rootId(), root.root(), cert.sig(), cert.notAfter()).verify(POLICY.verifyKey()),
                "a reply-certificate signature offered as a root's");
        assertFalse(new ReplyCert(cert.policy(), cert.svc(), cert.key(), cert.notAfter(), root.sig())
                .verifies(pub(POLICY)), "a root signature offered as a reply certificate's");
    }
}
