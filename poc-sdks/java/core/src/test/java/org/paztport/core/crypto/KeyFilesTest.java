// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyFilesTest {

    @TempDir
    Path dir;

    @Test
    void readsAKeyTextAndIgnoresSurroundingWhitespace() throws Exception {
        SigningKey pair = SigningKey.generate();
        Path file = dir.resolve("svc.key");
        Files.writeString(file, pair.text() + "\n");

        assertEquals(pair.text(), KeyFiles.loadPrivateKey(file).text());
        assertEquals(pair.verifyKey(), KeyFiles.loadPrivateKey(file).verifyKey());
    }

    /**
     * wire.md, Keys and files: a key file whose value is not key text is refused, naming the file. One written for
     * an earlier wire version holds the bare base64url of the key, and the refusal says to make new keys; it never
     * quotes the key.
     */
    @Test
    void aKeyFileOfAnEarlierWireVersionIsRefusedNamingTheFile() throws Exception {
        SigningKey pair = SigningKey.generate();
        String bare = pair.text().substring("ed25519.".length());
        assertTrue(bare.startsWith("MC4CAQAw"));
        Path file = dir.resolve("svc.key");
        Files.writeString(file, bare + "\n");

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> KeyFiles.loadPrivateKey(file));
        assertEquals(file + ": not a key text (<suite>.<base64url>): a key that names no signature suite was written"
                + " for an earlier wire version, so make new keys", e.getMessage());
        assertFalse(e.getMessage().contains("MC4CAQAw"));
    }

    /**
     * A key file or a pin whose bytes are not UTF-8 holds no key text, and is refused as any other such file is,
     * naming the file: the fault is in what the file holds, not in reading the disk.
     */
    @Test
    void aKeyFileOrPinThatIsNotUtf8IsRefusedAsNotAKeyTextNamingTheFile() throws Exception {
        SigningKey pair = SigningKey.generate();
        for (String[] c : new String[][] {{"svc.key", pair.text()}, {"policy.pub", pair.verifyKey().text()}}) {
            Path file = dir.resolve(c[0]);
            byte[] text = c[1].getBytes(StandardCharsets.UTF_8);
            byte[] bytes = Arrays.copyOf(text, text.length + 1);
            bytes[text.length] = (byte) 0xff;
            Files.write(file, bytes);
            String message = file + ": not a key text (<suite>.<base64url>): a key that names no signature suite was"
                    + " written for an earlier wire version, so make new keys";
            assertEquals(message,
                    assertThrows(MalformedKeyTextException.class, () -> KeyFiles.loadPrivateKey(file)).getMessage());
            assertEquals(message,
                    assertThrows(MalformedKeyTextException.class, () -> KeyFiles.loadPolicyPin(file)).getMessage());
        }
    }

    @Test
    void aPrivateKeyThisSdkCannotUseIsRefusedNamingTheFileAndWhy() throws Exception {
        SigningKey pair = SigningKey.generate();
        Path file = dir.resolve("svc.key");
        Files.writeString(file, "mldsa44." + pair.text().substring("ed25519.".length()));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> KeyFiles.loadPrivateKey(file));
        assertEquals(file + ": the private key is in a signature suite this SDK does not implement", e.getMessage());

        Files.writeString(file, pair.verifyKey().text());
        e = assertThrows(IllegalArgumentException.class, () -> KeyFiles.loadPrivateKey(file));
        assertEquals(file + ": the private key is not an ed25519 private key", e.getMessage());
        assertFalse(e.getMessage().contains("MCow"));
    }

    @Test
    void aMissingFileIsAnUncheckedIoErrorNamingTheFile() {
        Path missing = dir.resolve("absent.key");
        UncheckedIOException e = assertThrows(UncheckedIOException.class, () -> KeyFiles.loadPrivateKey(missing));
        assertEquals("failed to read " + missing, e.getMessage());
    }

    /** What a key file may not be surrounded by: whitespace to other tools, but not to JSON. */
    static final List<String> NOT_JSON_WHITESPACE = List.of("\u00a0", "\u000b", "\u000c", "\u0085", "\ufeff", "\u3000");

    static String label(String c) {
        return String.format("U+%04X", c.codePointAt(0));
    }

    @Test
    void ignoresExactlyTheFourJsonWhitespaceCharactersAroundAPrivateKey() throws Exception {
        SigningKey pair = SigningKey.generate();
        Path file = dir.resolve("svc.key");
        Files.writeString(file, " \t\r\n" + pair.text() + "\n\r\t ");

        assertEquals(pair.text(), KeyFiles.loadPrivateKey(file).text());
    }

    @Test
    void aPrivateKeySurroundedByAnyOtherCharacterDoesNotRead() throws Exception {
        String key = SigningKey.generate().text();
        Path file = dir.resolve("svc.key");
        for (String c : NOT_JSON_WHITESPACE) {
            Files.writeString(file, c + key);
            assertThrows(IllegalArgumentException.class,
                    () -> KeyFiles.loadPrivateKey(file), "leading " + label(c));
            Files.writeString(file, key + c);
            assertThrows(IllegalArgumentException.class,
                    () -> KeyFiles.loadPrivateKey(file), "trailing " + label(c));
        }
    }

    @Test
    void aPinIsTrimmedOfExactlyTheFourJsonWhitespaceCharacters() throws Exception {
        String pin = SigningKey.generate().verifyKey().text();
        Path file = dir.resolve("policy.pub");
        Files.writeString(file, " \t\r\n" + pin + "\n\r\t ");
        assertEquals(pin, KeyFiles.loadPolicyPin(file));
        // a pin surrounded by any other character is not that key: it is no key text, and the file is refused
        for (String c : NOT_JSON_WHITESPACE) {
            Files.writeString(file, c + pin + c);
            assertThrows(IllegalArgumentException.class, () -> KeyFiles.loadPolicyPin(file), label(c));
        }
    }

    /** A pin is read by its grammar alone: one in a suite this SDK does not implement reads, a bare key does not. */
    @Test
    void aPinThatIsNotKeyTextIsRefusedNamingTheFileAndAnUnknownSuiteReads() throws Exception {
        String pin = SigningKey.generate().verifyKey().text();
        String bare = pin.substring("ed25519.".length());
        assertTrue(bare.startsWith("MCow"));
        Path file = dir.resolve("policy.pub");
        Files.writeString(file, "mldsa44." + bare + "\n");
        assertEquals("mldsa44." + bare, KeyFiles.loadPolicyPin(file));

        Files.writeString(file, bare + "\n");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> KeyFiles.loadPolicyPin(file));
        assertEquals(file + ": not a key text (<suite>.<base64url>): a key that names no signature suite was written"
                + " for an earlier wire version, so make new keys", e.getMessage());
        assertFalse(e.getMessage().contains("MCow"));
    }

    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");

    private static boolean posix(Path file) {
        return file.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    @Test
    void writePrivateKeyWritesTheTextFormOwnerOnlyAndOverwrites() throws Exception {
        SigningKey pair = SigningKey.generate();
        Path file = dir.resolve("svc.key");
        Files.writeString(file, "earlier and longer than the key text, to be replaced");
        if (posix(file)) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        }

        KeyFiles.writePrivateKey(file, pair);

        assertEquals(pair.text(), Files.readString(file));
        assertEquals(pair.text(), KeyFiles.loadPrivateKey(file).text());
        if (posix(file)) {
            assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(file));
        }
    }

    @Test
    void createPrivateKeyWritesTheSameTextOwnerOnly() throws Exception {
        SigningKey pair = SigningKey.generate();
        Path file = dir.resolve("svc.next.key");

        KeyFiles.createPrivateKey(file, pair);

        assertEquals(pair.text(), Files.readString(file));
        if (posix(file)) {
            assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(file));
        }
    }

    @Test
    void createPrivateKeyAndCreateNewRefuseAnExistingFileAndLeaveItAlone() throws Exception {
        Path file = dir.resolve("existing");
        Files.writeString(file, "earlier");

        assertThrows(FileAlreadyExistsException.class,
                () -> KeyFiles.createPrivateKey(file, SigningKey.generate()));
        assertThrows(FileAlreadyExistsException.class, () -> KeyFiles.createNew(file, "later"));
        assertEquals("earlier", Files.readString(file));

        Path directory = Files.createDirectory(dir.resolve("a-directory"));
        assertThrows(FileAlreadyExistsException.class, () -> KeyFiles.createNew(directory, "later"));
    }

    @Test
    void createNewWritesTheContent() throws Exception {
        Path file = dir.resolve("keyring.next.json");

        KeyFiles.createNew(file, "{}");

        assertEquals("{}", Files.readString(file));
    }
}
