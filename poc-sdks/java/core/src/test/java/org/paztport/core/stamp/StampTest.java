// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.stamp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;

class StampTest {

    private static final SigningKey KEY = SigningKey.generate();

    /** wire.md, Fields and signed bytes: the example's stamp signs exactly the bytes the spec writes out. */
    @Test
    void theSpecsExampleSignsTheSpecsBytes() {
        Stamp s = new Stamp("pi", "pi-\u00e9", "rid-1", 1767225600000L, "", "local:read", "bind-2", "", "", "prev-2",
                "");
        assertArrayEquals(("paztport-stamp\ned25519\n{\"bind\":\"bind-2\",\"ext\":\"\",\"inst\":\"pi-\u00e9\","
                + "\"prev\":\"prev-2\",\"proof\":\"\",\"rcv\":\"local:read\",\"rid\":\"rid-1\",\"sess\":\"\","
                + "\"svc\":\"pi\",\"ts\":1767225600000,\"v\":5}")
                .getBytes(StandardCharsets.UTF_8), s.signingBytes("ed25519"));
        // the suite named is the one the bytes carry, whatever it is
        assertTrue(new String(s.signingBytes("ed25519-mldsa44"), StandardCharsets.UTF_8)
                .startsWith("paztport-stamp\ned25519-mldsa44\n{\"bind\""));
    }

    /** wire.md, Chains: the link is the hash of the earlier signature's bytes under its own prefix. */
    @Test
    void prevIsTheHashOfTheSignatureBytesUnderItsPrefix() {
        byte[] sig = new byte[64];
        Arrays.fill(sig, (byte) 7);
        byte[] in = new byte["paztport-prev\n".length() + sig.length];
        System.arraycopy("paztport-prev\n".getBytes(StandardCharsets.UTF_8), 0, in, 0, 14);
        System.arraycopy(sig, 0, in, 14, sig.length);
        assertEquals(Base64Url.encode(Crypto.sha256(in)), Stamp.prevOf(Base64Url.encode(sig)));
        assertEquals(43, Stamp.prevOf(Base64Url.encode(sig)).length());
        // a signature of any length has a link of the same length, an empty one included
        assertEquals(43, Stamp.prevOf(Base64Url.encode(new byte[2484])).length());
        assertEquals(Base64Url.encode(Crypto.sha256("paztport-prev\n".getBytes(StandardCharsets.UTF_8))),
                Stamp.prevOf(""));
        // it is not the signature itself, nor its bare hash
        assertFalse(Stamp.prevOf(Base64Url.encode(sig)).equals(Base64Url.encode(Crypto.sha256(sig))));
        assertThrows(IllegalArgumentException.class, () -> Stamp.prevOf("AB"));
    }

    /** A stamp signed over an earlier wire version's bytes, the same but for the suite line, does not verify. */
    @Test
    void aStampSignedWithoutTheSuiteLineDoesNotVerify() {
        Stamp unsigned = new Stamp("pi", "i", "r", 1, "", "x", "b", "", "", "", "");
        String signed = new String(unsigned.signingBytes("ed25519"), StandardCharsets.UTF_8);
        assertTrue(signed.startsWith("paztport-stamp\ned25519\n{"));
        byte[] version4 = ("paztport-stamp\n" + signed.substring("paztport-stamp\ned25519\n".length()))
                .getBytes(StandardCharsets.UTF_8);
        Stamp old = new Stamp("pi", "i", "r", 1, "", "x", "b", "", "", "",
                Base64Url.encode(RawEd25519.sign(KEY, version4)));
        assertFalse(old.verifiesUnder(KEY.verifyKey()));
        // the control: the same stamp signed over version 5's bytes does
        Stamp good = new Stamp("pi", "i", "r", 1, "", "x", "b", "", "", "",
                Base64Url.encode(RawEd25519.sign(KEY, unsigned.signingBytes("ed25519"))));
        assertTrue(good.verifiesUnder(KEY.verifyKey()));
        assertEquals(Stamp.sign("pi", "i", "r", 1, "", "x", "b", "", "", "", KEY), good);
    }

    @Test
    void verifiesUnderIsFalseAndNeverThrows() {
        Stamp s = Stamp.sign("pi", "i", "r", 1, "", "x", "b", "", "", "", KEY);
        assertFalse(s.verifiesUnder(null));
        assertFalse(s.verifiesUnder(SigningKey.generate().verifyKey()));
        // the signer's own bytes under another suite's name: neither the stamp signed over the ed25519 line, which
        // a verifier that dropped the key's suite name would accept, nor one over the line naming that suite, which
        // one that tried the bytes as an Ed25519 key would
        VerifyKey relabelled = VerifyKey.parse("mldsa44" + KEY.verifyKey().text().substring(7));
        assertFalse(s.verifiesUnder(relabelled));
        Stamp unsigned = new Stamp("pi", "i", "r", 1, "", "x", "b", "", "", "", "");
        Stamp overItsOwn = new Stamp("pi", "i", "r", 1, "", "x", "b", "", "", "",
                Base64Url.encode(RawEd25519.sign(KEY, unsigned.signingBytes("mldsa44"))));
        assertFalse(overItsOwn.verifiesUnder(relabelled));
        assertFalse(overItsOwn.verifiesUnder(KEY.verifyKey()), "nor under the key in its own suite");
        assertTrue(s.verifiesUnder(KEY.verifyKey()), "the control");
        assertFalse(new Stamp("pi", "i", "r", 1, "", "x", "b", "", "", "", "not base64url!").verifiesUnder(
                KEY.verifyKey()));
        assertFalse(new Stamp("pi", "\ud800", "r", 1, "", "x", "b", "", "", "", s.sig()).verifiesUnder(
                KEY.verifyKey()));
        // the proof commitment is signed: another one is another stamp
        assertFalse(new Stamp("pi", "i", "r", 1, "", "x", "b", "", "p", "", s.sig()).verifiesUnder(KEY.verifyKey()));
    }

    @Test
    void aFieldHoldingThePipeSignsAndVerifies() {
        Stamp s = Stamp.sign("a|b", "i", "r|1", 1, "", "x", "b", "", "", "", KEY);
        assertTrue(s.verifiesUnder(KEY.verifyKey()));
        ParsedChain p = Chains.parse("[" + s.toJson() + "]");
        assertTrue(p.ok());
        assertEquals(s, p.stamps().get(0));
    }

    /**
     * Under version 3's joined fields, a quote and the members it seems to close could be told apart only by where the
     * delimiter fell. JCS escapes the quote, so the two stamps below sign different bytes.
     */
    @Test
    void twoStampsThatDifferOnlyInWhereAQuoteFallsDoNotShareSignedBytes() {
        Stamp one = new Stamp("pi", "a\",\"b", "r", 1, "", "x", "b", "", "", "", "");
        Stamp two = new Stamp("pi", "a", "r", 1, "", "x", "b", "", "", "", "");
        Stamp three = new Stamp("pi", "a\"", "\"b", 1, "", "x", "b", "", "", "", "");
        assertFalse(Arrays.equals(one.signingBytes("ed25519"), two.signingBytes("ed25519")));
        assertFalse(Arrays.equals(one.signingBytes("ed25519"), three.signingBytes("ed25519")));
        assertTrue(new String(one.signingBytes("ed25519"),
                StandardCharsets.UTF_8).contains("\"inst\":\"a\\\",\\\"b\""));
    }

    @Test
    void aLoneSurrogateOrANoncharacterIsNeverSigned() {
        for (String bad : new String[] {"\ud800", "a\udc00", "\ufffe", "\ufdd0", "\uD83F\uDFFF"}) {
            for (int field = 0; field < 9; field++) {
                String[] f = {"pi", "i", "r", "", "x", "b", "", "", ""};
                f[field] = bad;
                int at = field;
                assertThrows(IllegalArgumentException.class,
                        () -> Stamp.sign(f[0], f[1], f[2], 1, f[3], f[4], f[5], f[6], f[7], f[8], KEY),
                        "field " + at);
                Stamp unsigned = new Stamp(f[0], f[1], f[2], 1, f[3], f[4], f[5], f[6], f[7], f[8], "");
                assertThrows(IllegalArgumentException.class, () -> unsigned.signingBytes("ed25519"), "field " + at);
            }
        }
    }

    /**
     * The stamp version is written once, as {@link Stamp#VERSION}. No other main source writes {@code "v"}
     * beside a 3, a 4 or a 5, or builds one of those integers as a JSON value; in Stamp.java, the only code line
     * holding one of them is the constant.
     */
    @Test
    void theVersionIsWrittenOnce() throws IOException {
        Path main = Path.of("src/main/java/org/paztport/core");
        Path stamp = main.resolve("stamp/Stamp.java");
        assertTrue(Files.isRegularFile(stamp), stamp.toAbsolutePath().toString());
        Pattern version = Pattern.compile("\\b[345]\\b");
        Pattern jsonFour = Pattern.compile("JsonValue\\.Int\\(\\s*[345]\\s*\\)");
        List<String> found = new ArrayList<>();
        int scanned = 0;
        try (Stream<Path> files = Files.walk(main)) {
            for (Path file : (Iterable<Path>) files.filter(f -> f.toString().endsWith(".java"))::iterator) {
                scanned++;
                if (file.equals(stamp)) {
                    continue;
                }
                for (String line : Files.readAllLines(file)) {
                    if ((line.contains("\"v\"") && version.matcher(line).find()) || jsonFour.matcher(line).find()) {
                        found.add(main.relativize(file) + ": " + line.strip());
                    }
                }
            }
        }
        assertTrue(scanned > 50, "scanned the main sources: " + scanned);
        assertEquals(List.of(), found);
        List<String> code = Files.readAllLines(stamp).stream()
                .filter(l -> !l.strip().startsWith("//") && !l.strip().startsWith("/*") && !l.strip().startsWith("*"))
                .filter(l -> version.matcher(l).find()).map(String::strip).toList();
        assertEquals(List.of("public static final int VERSION = 5;"), code);
    }

    @Test
    void signatureVerifiesOverSigningBytes() {
        Stamp s = Stamp.sign("pi", "i", "r", 1, "", "x", "b", "", "", "", KEY);
        assertTrue(KEY.verifyKey().verify("paztport-stamp\n",
                new String(s.signingBytes("ed25519"), StandardCharsets.UTF_8)
                        .substring("paztport-stamp\ned25519\n".length()).getBytes(StandardCharsets.UTF_8),
                Base64Url.decode(s.sig())));
        assertEquals(64, Base64Url.decode(s.sig()).length);
    }

    @Test
    void toJsonIsJcs() {
        Stamp s = Stamp.sign("pi", "i", "r", 1, "", "x", "b", "e", "", "", KEY);
        assertEquals("{\"bind\":\"b\",\"ext\":\"e\",\"inst\":\"i\",\"prev\":\"\",\"proof\":\"\",\"rcv\":\"x\","
                + "\"rid\":\"r\",\"sess\":\"\",\"sig\":\"" + s.sig()
                + "\",\"svc\":\"pi\",\"ts\":1,\"v\":5}", s.toJson());
    }

    @Test
    void roundTrip() {
        Stamp s = Stamp.sign("pi", "i", "r", 1767225600000L, "sess", "x", "b", "n", "c", "p", KEY);
        ParsedChain p = Chains.parse("[" + s.toJson() + "]");
        assertTrue(p.ok());
        assertEquals(s, p.stamps().get(0));
    }

    @Test
    void signRefusesANegativeTs() {
        assertThrows(IllegalArgumentException.class,
                () -> Stamp.sign("pi", "i", "r", -1, "", "x", "b", "", "", "", KEY));
    }

    @Test
    void signRefusesTsOutsideSafeRange() {
        assertThrows(IllegalArgumentException.class,
                () -> Stamp.sign("pi", "i", "r", 9007199254740992L, "", "x", "b", "", "", "", KEY));
        assertThrows(IllegalArgumentException.class,
                () -> Stamp.sign("pi", "i", "r", Long.MIN_VALUE, "", "x", "b", "", "", "", KEY));
        assertThrows(IllegalArgumentException.class,
                () -> Stamp.sign("pi", "i", "r", Long.MAX_VALUE, "", "x", "b", "", "", "", KEY));
        Stamp.sign("pi", "i", "r", 9007199254740991L, "", "x", "b", "", "", "", KEY);
        Stamp.sign("pi", "i", "r", 0, "", "x", "b", "", "", "", KEY);
    }
}
