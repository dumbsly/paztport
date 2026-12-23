// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.policy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.paztport.core.crypto.KeyFiles;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.internal.JsonReader;
import org.paztport.core.internal.JsonWriter;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.OperationTable;
import org.paztport.core.policy.ProofBundle;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;

class PolicyToolMainTest {

    /** The fixture keyring's validity window: 2100-01-01, beyond any clock here. */
    private static final long KEYRING_NOT_AFTER = 4_102_444_800_000L;

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final String PATHS_YAML = """
            paths:
              - [gateway, orders, payment]
              - [gateway, orders]
              - [gateway, search]
            """;

    /** Writes the policy key, a keyring it signed, and the paths file: what a rebuild reads. */
    private SigningKey writeWorld(Path keys, Path pathsYaml) throws Exception {
        SigningKey policy = SigningKey.generate();
        Files.createDirectories(keys);
        Files.writeString(keys.resolve("policy.key"), policy.text());
        writeKeyring(keys, policy, policy);
        Files.writeString(pathsYaml, PATHS_YAML);
        return policy;
    }

    @Test
    void writesSignedRootAndOneBundlePerService(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);

        PolicyToolMain.run(pathsYaml, keys, out, 8);

        assertTrue(Files.exists(out.resolve("root.json")));
        for (String svc : new String[] {"gateway", "orders", "payment", "search"}) {
            assertTrue(Files.exists(out.resolve("proofs-" + svc + ".json")), "missing bundle for " + svc);
        }
    }

    private static OperationTable ordersTable(String service) {
        return new OperationTable(service, List.of(new OperationTable.Operation("getOrder", "GET", "/orders/{}")));
    }

    /** Writes paths.yaml with one route, and orders' table beside it when {@code table} is not null. */
    private void writeOpsWorld(Path keys, Path pathsYaml, String route, String tableFile, OperationTable table)
            throws Exception {
        writeWorld(keys, pathsYaml);
        Files.writeString(pathsYaml, "paths:\n  - " + route + "\n");
        if (table != null) {
            Files.writeString(pathsYaml.resolveSibling(tableFile), table.toFile());
        }
    }

    @Test
    void rebuildAddsEachTablesRouteAndCopiesTheTable(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        OperationTable table = ordersTable("orders");
        writeOpsWorld(keys, pathsYaml, "[gateway, orders#getOrder]", "ops-orders.json", table);

        PolicyToolMain.run(pathsYaml, keys, out, 8);

        assertEquals(table, OperationTable.load(out.resolve("ops-orders.json")));
        String opsRoute = "orders/ops:" + table.hash();
        ProofBundle orders = ProofBundle.load(out.resolve("proofs-orders.json"));
        ProofBundle gateway = ProofBundle.load(out.resolve("proofs-gateway.json"));
        assertTrue(orders.proofs().containsKey(opsRoute));
        assertTrue(gateway.proofs().containsKey(opsRoute));
        assertTrue(gateway.proofs().containsKey("gateway/orders#getOrder"));
    }

    @Test
    void listsKeyedOperations(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        OperationTable table = new OperationTable("orders", List.of(
                new OperationTable.Operation("getOrder", "GET", "/orders/{}"),
                new OperationTable.Operation("reserve", "POST", "/orders/{}/reserve", null,
                        OperationTable.Key.segment(1)),
                new OperationTable.Operation("line", "GET", "/lines", null,
                        new OperationTable.Key(0, "line", 256))));
        writeOpsWorld(keys, pathsYaml, "[gateway, orders#reserve]", "ops-orders.json", table);

        java.io.PrintStream saved = System.out;
        java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
        System.setOut(new java.io.PrintStream(captured, true, java.nio.charset.StandardCharsets.UTF_8));
        try {
            PolicyToolMain.run(pathsYaml, keys, out, 8);
        } finally {
            System.setOut(saved);
        }

        assertEquals("policy-tool: orders#reserve is keyed by path segment 1, at most 128 characters\n"
                + "policy-tool: orders#line is keyed by query parameter line, at most 256 characters\n",
                captured.toString(java.nio.charset.StandardCharsets.UTF_8).replace("\r\n", "\n"));
    }

    @Test
    void rebuildAcceptsATableWithAQuery(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        OperationTable table = new OperationTable("payment", List.of(
                new OperationTable.Operation("charge", "POST", "/charge"),
                new OperationTable.Operation("refund", "POST", "/charge",
                        new OperationTable.Condition("mode", "refund"))));
        writeOpsWorld(keys, pathsYaml, "[orders, payment#refund]", "ops-payment.json", table);

        PolicyToolMain.run(pathsYaml, keys, out, 8);

        assertEquals(table, OperationTable.load(out.resolve("ops-payment.json")));
    }

    @Test
    void refusesAnOperationNoTableNames(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeOpsWorld(keys, pathsYaml, "[gateway, orders#nope]", "ops-orders.json", ordersTable("orders"));
        IllegalArgumentException named = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertTrue(named.getMessage().contains("orders#nope"), named.getMessage());
        assertFalse(named.getMessage().contains("\n"));
        assertFalse(Files.exists(out));

        Files.delete(dir.resolve("ops-orders.json"));
        Files.writeString(pathsYaml, "paths:\n  - [gateway, orders#getOrder]\n");
        Map<Path, String> before = snapshot(keys);
        IllegalArgumentException missing = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertTrue(missing.getMessage().contains("orders#getOrder"), missing.getMessage());
        assertFalse(missing.getMessage().contains("\n"));
        assertFalse(Files.exists(out));
        assertEquals(before, snapshot(keys));
    }

    @Test
    void refusesATableWhoseFileNameIsNotItsService(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeOpsWorld(keys, pathsYaml, "[gateway, orders]", "ops-payment.json", ordersTable("orders"));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertTrue(e.getMessage().contains("ops-payment.json"), e.getMessage());
        assertFalse(Files.exists(out));
    }

    @Test
    void aServiceWithATableMayStillBeNamedAlone(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeOpsWorld(keys, pathsYaml, "[gateway, orders]", "ops-orders.json", ordersTable("orders"));

        PolicyToolMain.run(pathsYaml, keys, out, 8);

        ProofBundle gateway = ProofBundle.load(out.resolve("proofs-gateway.json"));
        assertTrue(gateway.proofs().containsKey("gateway/orders"));
        assertTrue(Files.exists(out.resolve("ops-orders.json")));
    }

    @Test
    void rootJsonVerifiesAgainstThePolicyKey(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);

        PolicyToolMain.run(pathsYaml, keys, out, 8);

        SignedRoot root = SignedRoot.load(out.resolve("root.json"));
        assertTrue(root.verify(policy.verifyKey()));
    }

    /** The root is signed vouching for its routes for seven days from the run. */
    @Test
    void rootJsonIsSignedForSevenDays(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);

        long before = System.currentTimeMillis();
        PolicyToolMain.run(pathsYaml, keys, out, 8);
        long after = System.currentTimeMillis();

        SignedRoot root = SignedRoot.load(out.resolve("root.json"));
        assertTrue(root.notAfter() >= before + 7 * DAY_MS && root.notAfter() <= after + 7 * DAY_MS,
                String.valueOf(root.notAfter()));
        assertTrue(root.verify(policy.verifyKey()));
    }

    @Test
    void searchBundleIsEmptyAndOrdersProofVerifies(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);

        PolicyToolMain.run(pathsYaml, keys, out, 8);

        ProofBundle search = ProofBundle.load(out.resolve("proofs-search.json"));
        assertTrue(search.proofs().isEmpty(), "search must hold no proofs");

        SignedRoot root = SignedRoot.load(out.resolve("root.json"));
        ProofBundle orders = ProofBundle.load(out.resolve("proofs-orders.json"));
        assertFalse(orders.proofs().isEmpty());
        assertTrue(orders.proofs().get("gateway/orders/payment").verify("gateway/orders/payment", root.rootBytes()));
    }

    private static final long NOT_AFTER = 1_798_761_600_000L;
    private static final long DAY_MS = 86_400_000L;

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    /**
     * Writes keys/keyring.json naming orders' key: {@code signer}'s own keyring, made to name {@code policy} when
     * that is another key, which no signing call would write.
     */
    private static String writeKeyring(Path keys, SigningKey policy, SigningKey signer) throws Exception {
        String orders = pub(SigningKey.generate());
        KeyringFile signed = KeyringFile.sign(Map.of("gateway", pub(SigningKey.generate()), "orders", orders),
                pub(signer), KEYRING_NOT_AFTER, signer);
        KeyringFile ring = new KeyringFile(signed.services(), pub(policy), signed.sig(), signed.notAfter());
        JSON.writeValue(keys.resolve("keyring.json").toFile(), ring);
        return orders;
    }

    @Test
    void writesAReplyCertForTheKeyringsKey(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        String orders = writeKeyring(keys, policy, policy);

        PolicyToolMain.run(pathsYaml, keys, out, 8, "orders", NOT_AFTER);

        ReplyCert cert = ReplyCert.load(out.resolve("reply-cert.json"));
        assertTrue(cert.verifies(pub(policy)));
        assertEquals("orders", cert.svc());
        assertEquals(orders, cert.key());
        assertEquals(NOT_AFTER, cert.notAfter());
        assertTrue(Files.exists(out.resolve("root.json")));
    }

    @Test
    void filesAreInTheFileFormat(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);

        PolicyToolMain.run(pathsYaml, keys, out, 8, "orders", NOT_AFTER);
        assertInTheFileFormat(keys.resolve("keyring.json"), out.resolve("root.json"), out.resolve("reply-cert.json"),
                out.resolve("proofs-gateway.json"), out.resolve("proofs-orders.json"));

        PolicyToolMain.renew(keys, out, NOT_AFTER, "orders", NOT_AFTER);
        assertInTheFileFormat(keys.resolve("keyring.json"), out.resolve("root.json"), out.resolve("reply-cert.json"));
    }

    private static void assertInTheFileFormat(Path... files) throws IOException {
        for (Path f : files) {
            byte[] bytes = Files.readAllBytes(f);
            assertEquals(new String(bytes, StandardCharsets.UTF_8), JsonWriter.file(JsonReader.file(bytes)),
                    f.toString());
        }
    }

    @Test
    void noReplyCertUnlessAsked(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        writeKeyring(keys, policy, policy);

        PolicyToolMain.run(pathsYaml, keys, out, 8);

        assertFalse(Files.exists(out.resolve("reply-cert.json")));
    }

    @Test
    void refusesAKeyringThatDoesNotVerifyAndWritesNothing(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        writeKeyring(keys, policy, policy);
        KeyringFile signed = KeyringFile.load(keys.resolve("keyring.json"));
        KeyringFile tampered = new KeyringFile(Map.of("orders", pub(SigningKey.generate())),
                signed.policy(), signed.sig(), signed.notAfter());
        JSON.writeValue(keys.resolve("keyring.json").toFile(), tampered);

        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8, "orders", NOT_AFTER));
        assertFalse(Files.exists(out));

        JSON.writeValue(keys.resolve("keyring.json").toFile(),
                new KeyringFile(signed.services(), signed.policy(), null, signed.notAfter()));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8, "orders", NOT_AFTER));
        assertFalse(Files.exists(out));
    }

    @Test
    void refusesAKeyringOfAnotherPolicyKeyAndWritesNothing(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);
        // A sound keyring, but of a policy key other than keys/policy.key.
        SigningKey other = SigningKey.generate();
        writeKeyring(keys, other, other);

        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8, "orders", NOT_AFTER));
        assertFalse(Files.exists(out));
    }

    @Test
    void refusesARouteNodeCoreRefusesAndWritesNothing(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);
        for (String bad : new String[] {"\"..\"", "\"a|b\"", "\"a\\\\b\"", "\"\"", "\"a/b\""}) {
            Files.writeString(pathsYaml, "paths:\n  - [gateway, " + bad + "]\n");
            Map<Path, String> before = snapshot(keys);

            assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.run(pathsYaml, keys, out, 8), bad);
            assertFalse(Files.exists(out), bad);
            assertEquals(before, snapshot(keys), bad);
        }
    }

    @Test
    void refusesAServiceTheKeyringLacksAndWritesNothing(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        writeKeyring(keys, policy, policy);

        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8, "payment", NOT_AFTER));
        assertFalse(Files.exists(out));
    }

    @Test
    void replyCertLifetimeIsDaysFromNowDefaultSeven() {
        assertEquals(1000 + 7 * DAY_MS, PolicyToolMain.replyCertNotAfter(null, 1000));
        assertEquals(1000 + 30 * DAY_MS, PolicyToolMain.replyCertNotAfter("30", 1000));
        for (String bad : new String[] {"0", "-1", "x", "", "1.5"}) {
            assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.replyCertNotAfter(bad, 1000), bad);
        }
    }

    /** Every file under {@code dirs}, by path, as its bytes and modification time: what "writes nothing" compares. */
    private static Map<Path, String> snapshot(Path... dirs) throws Exception {
        Map<Path, String> files = new TreeMap<>();
        for (Path d : dirs) {
            if (!Files.exists(d)) {
                continue;
            }
            try (Stream<Path> walk = Files.walk(d)) {
                for (Path f : walk.filter(Files::isRegularFile).toList()) {
                    files.put(f,
                            Base64Url.encode(Files.readAllBytes(f)) + "@" + Files.getLastModifiedTime(f).toMillis());
                }
            }
        }
        return files;
    }

    /** A rebuild signs a new root and re-signs the keyring, both until the one {@code notAfter} it is given. */
    @Test
    void rebuildSignsRootAndKeyringWithLifetime(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        KeyringFile before = KeyringFile.load(keys.resolve("keyring.json"));
        long notAfter = PolicyToolMain.policyNotAfter("30", System.currentTimeMillis());

        PolicyToolMain.run(pathsYaml, keys, out, 8, notAfter, null, 0);

        SignedRoot root = SignedRoot.load(out.resolve("root.json"));
        assertEquals(notAfter, root.notAfter());
        assertTrue(root.verify(policy.verifyKey()));
        KeyringFile ring = KeyringFile.load(keys.resolve("keyring.json"));
        assertEquals(notAfter, ring.notAfter());
        assertTrue(ring.verifies(pub(policy)));
        assertEquals(before.services(), ring.services());
        assertEquals(before.policy(), ring.policy());
    }

    @Test
    void policyLifetimeIsDaysFromNowDefaultSeven() {
        assertEquals(1000 + 7 * DAY_MS, PolicyToolMain.policyNotAfter(null, 1000));
        assertEquals(1000 + 30 * DAY_MS, PolicyToolMain.policyNotAfter("30", 1000));
        // Days whose end would pass 2^53 - 1 ms are refused, not signed; so for certificates.
        for (String bad : new String[] {"0", "-1", "x", "", "1.5", "200000000"}) {
            assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.policyNotAfter(bad, 1000), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.replyCertNotAfter("200000000", 1000));
    }

    /** A rebuild refuses, writing nothing, a keyring that is missing, unsound, or another policy key's. */
    @Test
    void rebuildRefusesForeignKeyring(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);
        SigningKey other = SigningKey.generate();
        writeKeyring(keys, other, other);
        Map<Path, String> before = snapshot(keys);

        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertEquals(before, snapshot(keys));
        assertFalse(Files.exists(out));

        // This policy key's own keyring, made to name another: it does not verify under the key it names.
        SigningKey policy = SigningKey.generate();
        Files.writeString(keys.resolve("policy.key"), policy.text());
        writeKeyring(keys, other, policy);
        before = snapshot(keys);
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertEquals(before, snapshot(keys));
        assertFalse(Files.exists(out));

        Files.delete(keys.resolve("keyring.json"));
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertFalse(Files.exists(keys.resolve("keyring.json")));
        assertFalse(Files.exists(out));
    }

    /**
     * Renewal signs the same tree again: {@code rootId} and {@code root} are kept, so the bundles already held still
     * prove against the renewed root, untouched; the keyring and the reply certificate are renewed beside it.
     */
    @Test
    void renewKeepsTreeAndProofs(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        long now = System.currentTimeMillis();
        PolicyToolMain.run(pathsYaml, keys, out, 8, now + DAY_MS, null, 0);
        SignedRoot built = SignedRoot.load(out.resolve("root.json"));
        KeyringFile ringBefore = KeyringFile.load(keys.resolve("keyring.json"));
        Map<Path, String> bundles = new TreeMap<>(snapshot(out));
        bundles.remove(out.resolve("root.json"));
        // Renewal reads neither the paths file nor anything but root.json from the output: a narrowed one is ignored.
        Files.writeString(pathsYaml, "paths:\n  - [gateway, search]\n");

        long later = now + 30 * DAY_MS;
        PolicyToolMain.renew(keys, out, later, "orders", NOT_AFTER);

        SignedRoot renewed = SignedRoot.load(out.resolve("root.json"));
        assertEquals(built.rootId(), renewed.rootId());
        assertEquals(built.root(), renewed.root());
        assertEquals(later, renewed.notAfter());
        assertTrue(renewed.notAfter() > built.notAfter());
        assertTrue(renewed.verify(policy.verifyKey()));
        Map<Path, String> after = new TreeMap<>(snapshot(out));
        after.remove(out.resolve("root.json"));
        after.remove(out.resolve("reply-cert.json"));
        assertEquals(bundles, after);
        ProofBundle orders = ProofBundle.load(out.resolve("proofs-orders.json"));
        assertEquals(renewed.rootId(), orders.rootId());
        assertTrue(orders.proofs().get("gateway/orders/payment").verify("gateway/orders/payment", renewed.rootBytes()));

        KeyringFile ring = KeyringFile.load(keys.resolve("keyring.json"));
        assertEquals(later, ring.notAfter());
        assertEquals(ringBefore.services(), ring.services());
        assertTrue(ring.verifies(pub(policy)));
        ReplyCert cert = ReplyCert.load(out.resolve("reply-cert.json"));
        assertTrue(cert.verifies(pub(policy)));
        assertEquals(ring.services().get("orders"), cert.key());
        assertEquals(NOT_AFTER, cert.notAfter());
    }

    /** A root another policy key signed is not renewed, and nothing is written, the keyring included. */
    @Test
    void renewRefusesForeignRoot(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);
        PolicyToolMain.run(pathsYaml, keys, out, 8);
        SignedRoot built = SignedRoot.load(out.resolve("root.json"));
        SigningKey other = SigningKey.generate();
        JSON.writeValue(out.resolve("root.json").toFile(),
                SignedRoot.sign(built.rootBytes(), built.rootId(), KEYRING_NOT_AFTER, other));
        Map<Path, String> before = snapshot(keys, out);

        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, "orders", NOT_AFTER));
        assertEquals(before, snapshot(keys, out));

        // A tampered root, and a missing one, are refused alike.
        JSON.writeValue(out.resolve("root.json").toFile(),
                new SignedRoot(built.rootId(), built.root(), built.sig(), built.notAfter() + 1));
        before = snapshot(keys, out);
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, null, 0));
        assertEquals(before, snapshot(keys, out));
        Files.delete(out.resolve("root.json"));
        before = snapshot(keys, out);
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, null, 0));
        assertEquals(before, snapshot(keys, out));
    }

    /** A keyring another policy key signed, or one tampered with, is not renewed, and nothing is written. */
    @Test
    void renewRefusesForeignKeyring(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);
        PolicyToolMain.run(pathsYaml, keys, out, 8);
        KeyringFile signed = KeyringFile.load(keys.resolve("keyring.json"));
        SigningKey other = SigningKey.generate();
        writeKeyring(keys, other, other);
        Map<Path, String> before = snapshot(keys, out);

        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, null, 0));
        assertEquals(before, snapshot(keys, out));

        JSON.writeValue(keys.resolve("keyring.json").toFile(), new KeyringFile(
                Map.of("orders", pub(other)), signed.policy(), signed.sig(), signed.notAfter()));
        before = snapshot(keys, out);
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, null, 0));
        assertEquals(before, snapshot(keys, out));
    }

    /** Lapsed material is renewed all the same: renewal is how it comes back. */
    @Test
    void renewAcceptsExpired(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        PolicyToolMain.run(pathsYaml, keys, out, 8);
        SignedRoot built = SignedRoot.load(out.resolve("root.json"));
        KeyringFile ring = KeyringFile.load(keys.resolve("keyring.json"));
        long later = System.currentTimeMillis() + 30 * DAY_MS;

        JSON.writeValue(out.resolve("root.json").toFile(), built.renewed(1000, policy));
        JSON.writeValue(keys.resolve("keyring.json").toFile(), ring.renewed(1000, policy));
        PolicyToolMain.renew(keys, out, later, null, 0);
        assertRenewed(keys, out, built, policy, later);
    }

    /**
     * A root or keyring without {@code notAfter} is malformed, so it is refused (the tool exits 2) and nothing is
     * written, though its signature is the policy key's over the same fields without a window.
     */
    @Test
    void renewRefusesMaterialWithoutNotAfterAndWritesNothing(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        PolicyToolMain.run(pathsYaml, keys, out, 8);
        SignedRoot built = SignedRoot.load(out.resolve("root.json"));
        KeyringFile ring = KeyringFile.load(keys.resolve("keyring.json"));
        String rootFile = Files.readString(out.resolve("root.json"));

        Files.writeString(out.resolve("root.json"), "{\"rootId\":\"" + built.rootId() + "\",\"root\":\""
                + built.root() + "\",\"sig\":\"" + sign(policy, "paztport-root\n", "{\"root\":\"" + built.root()
                + "\",\"rootId\":\"" + built.rootId() + "\"}") + "\"}");
        Map<Path, String> before = snapshot(keys, out);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, null, 0));
        assertEquals(out.resolve("root.json") + " is missing or not a signed root: no member notAfter", e.getMessage());
        assertEquals(before, snapshot(keys, out));

        Files.writeString(out.resolve("root.json"), rootFile);
        String services = JSON.writeValueAsString(new TreeMap<>(ring.services()));
        String body = "{\"policy\":\"" + ring.policy() + "\",\"services\":" + services + "}";
        Files.writeString(keys.resolve("keyring.json"), "{\"services\":" + services + ",\"policy\":\"" + ring.policy()
                + "\",\"sig\":\"" + sign(policy, "paztport-keyring\n", body) + "\"}");
        before = snapshot(keys, out);
        e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, null, 0));
        assertEquals(keys.resolve("keyring.json") + " is missing or not a keyring: no member notAfter",
                e.getMessage());
        assertEquals(before, snapshot(keys, out));
    }

    /** A {@code notAfter} is a protocol integer by its text, so one written with a fraction is refused, as above. */
    @Test
    void renewRefusesANotAfterWrittenWithAFractionAndWritesNothing(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);
        PolicyToolMain.run(pathsYaml, keys, out, 8);
        String keyring = Files.readString(keys.resolve("keyring.json"));
        Files.writeString(keys.resolve("keyring.json"), keyring.replaceFirst("(\"notAfter\": [0-9]+)", "$1.0"));
        Map<Path, String> before = snapshot(keys, out);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, null, 0));
        assertEquals(keys.resolve("keyring.json") + " is missing or not a keyring: "
                + "JSON refused: a number that is not an integer, at byte 29", e.getMessage());
        assertEquals(before, snapshot(keys, out));
    }

    /**
     * The policy key's signature over {@code body} under {@code domain}: version 5's signed bytes of an object
     * without its window, so a reader that took a missing window for none would find it verifies.
     */
    private static String sign(SigningKey policy, String domain, String body) {
        return Base64Url.encode(policy.sign(domain, body.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * wire.md, Keys and files: a key file or keyring written for an earlier wire version, whose keys name no suite,
     * is refused, naming the file and saying to make new keys; nothing is written and no key is quoted.
     */
    @Test
    void refusesKeyMaterialOfAnEarlierWireVersionByNameAndWritesNothing(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        SigningKey policy = writeWorld(keys, pathsYaml);
        String keyFile = Files.readString(keys.resolve("policy.key"));
        String keyring = Files.readString(keys.resolve("keyring.json"));

        // policy.key as version 4 wrote it: the bare base64url of the PKCS#8 encoding
        String bare = policy.text().substring("ed25519.".length());
        assertTrue(bare.startsWith("MC4CAQAw"));
        Files.writeString(keys.resolve("policy.key"), bare + "\n");
        Map<Path, String> before = snapshot(keys);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertEquals(keys.resolve("policy.key") + ": not a key text (<suite>.<base64url>): a key that names no"
                + " signature suite was written for an earlier wire version, so make new keys", e.getMessage());
        assertFalse(e.getMessage().contains("MC4CAQAw"));
        assertEquals(before, snapshot(keys));
        assertFalse(Files.exists(out.resolve("root.json")));
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.rotate(keys, "orders", KEYRING_NOT_AFTER));

        // keyring.json as version 4 wrote it: every key bare
        Files.writeString(keys.resolve("policy.key"), keyFile);
        Files.writeString(keys.resolve("keyring.json"), keyring.replace("ed25519.", ""));
        before = snapshot(keys);
        e = assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.run(pathsYaml, keys, out, 8));
        assertEquals(keys.resolve("keyring.json") + " is missing or not a keyring: member services holds a value that"
                + " is not a key text: a key that names no signature suite was written for an earlier wire version,"
                + " so make new keys", e.getMessage());
        assertFalse(e.getMessage().contains("MCow"));
        assertEquals(before, snapshot(keys));
        assertFalse(Files.exists(out.resolve("root.json")));
    }

    /** A policy private key this SDK cannot use is refused naming the key file and why, not the keyring. */
    @Test
    void refusesAPolicyKeyItCannotUseNamingTheKeyFile(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        SigningKey policy = writeWorld(keys, pathsYaml);
        Files.writeString(keys.resolve("policy.key"), "mldsa44." + policy.text().substring("ed25519.".length()));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, dir.resolve("out"), 8));
        assertEquals(keys.resolve("policy.key")
                + ": the private key is in a signature suite this SDK does not implement", e.getMessage());
        Files.writeString(keys.resolve("policy.key"), "ed25519.AAAA");
        e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.run(pathsYaml, keys, dir.resolve("out"), 8));
        assertEquals(keys.resolve("policy.key") + ": the private key is not an ed25519 private key", e.getMessage());
    }

    private static void assertRenewed(Path keys, Path out, SignedRoot built, SigningKey policy, long notAfter) {
        SignedRoot root = SignedRoot.load(out.resolve("root.json"));
        assertTrue(root.isCurrent(System.currentTimeMillis()));
        assertEquals(notAfter, root.notAfter());
        assertEquals(built.rootId(), root.rootId());
        assertEquals(built.root(), root.root());
        assertTrue(root.verify(policy.verifyKey()));
        KeyringFile ring = KeyringFile.load(keys.resolve("keyring.json"));
        assertTrue(ring.isCurrent(System.currentTimeMillis()));
        assertEquals(notAfter, ring.notAfter());
        assertTrue(ring.verifies(pub(policy)));
    }

    /** Renewal is asked for by {@code --renew} anywhere on the line or by {@code PAZTPORT_RENEW=true}. */
    @Test
    void renewIsAnArgumentOrTheEnvironment() {
        PolicyToolMain.Args rebuild = PolicyToolMain.parse(new String[] {"p.yaml", "k", "o"}, null, null);
        assertFalse(rebuild.renew());
        assertEquals(Path.of("p.yaml"), rebuild.pathsYaml());
        assertEquals(Path.of("k"), rebuild.keysDir());
        assertEquals(Path.of("o"), rebuild.outDir());
        assertFalse(PolicyToolMain.parse(new String[] {}, "false", null).renew());
        assertFalse(PolicyToolMain.parse(new String[] {}, "", null).renew());
        assertEquals(Path.of("out/keys"), PolicyToolMain.parse(new String[] {}, null, null).keysDir());

        PolicyToolMain.Args renew = PolicyToolMain.parse(new String[] {"p.yaml", "--renew", "k", "o"}, null, null);
        assertTrue(renew.renew());
        assertEquals(Path.of("k"), renew.keysDir());
        assertEquals(Path.of("o"), renew.outDir());
        assertTrue(PolicyToolMain.parse(new String[] {"p.yaml", "k", "o"}, "true", null).renew());
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.parse(new String[] {}, "yes", null));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.parse(new String[] {"--rebuild"}, null, null));
    }

    /**
     * A keyring the tool cannot write (as when it is mounted read-only) stops either mode with one named line, not a
     * stack trace, and since the keyring is the first write, nothing at all is written.
     */
    @Test
    void anUnwritableKeyringIsNamedAndNothingIsWritten(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        Path pathsYaml = dir.resolve("paths.yaml");
        Path out = dir.resolve("out");
        writeWorld(keys, pathsYaml);
        PolicyToolMain.run(pathsYaml, keys, out, 8);
        Path keyring = keys.resolve("keyring.json");
        assertTrue(keyring.toFile().setWritable(false));
        try {
            assumeFalse(Files.isWritable(keyring), "running as a user who can write a read-only file");
            Map<Path, String> before = snapshot(keys, out);

            PolicyToolMain.CannotWrite rebuild = assertThrows(PolicyToolMain.CannotWrite.class,
                    () -> PolicyToolMain.run(pathsYaml, keys, out, 8, "orders", NOT_AFTER));
            assertEquals("cannot write " + keyring + ": Permission denied", rebuild.getMessage());
            assertEquals(before, snapshot(keys, out));

            PolicyToolMain.CannotWrite renew = assertThrows(PolicyToolMain.CannotWrite.class,
                    () -> PolicyToolMain.renew(keys, out, KEYRING_NOT_AFTER, "orders", NOT_AFTER));
            assertEquals("cannot write " + keyring + ": Permission denied", renew.getMessage());
            assertEquals(before, snapshot(keys, out));
        } finally {
            keyring.toFile().setWritable(true);
        }
    }

    /** The one line names the cause the file system gave, rather than guessing at it. */
    @Test
    void cannotWriteSaysWhy() {
        Path file = Path.of("keys", "keyring.json");
        assertEquals("cannot write " + file + ": Read-only file system", new PolicyToolMain.CannotWrite(file,
                new FileSystemException(file.toString(), null, "Read-only file system")).getMessage());
        assertEquals("cannot write " + file + ": No space left on device",
                new PolicyToolMain.CannotWrite(file, new IOException("No space left on device")).getMessage());
        assertEquals("cannot write " + file + ": Permission denied",
                new PolicyToolMain.CannotWrite(file, new AccessDeniedException(file.toString())).getMessage());
        assertEquals("cannot write " + file + ": No such file or directory",
                new PolicyToolMain.CannotWrite(file, new NoSuchFileException(file.toString())).getMessage());
        assertEquals("cannot write " + file + ": FileSystemException",
                new PolicyToolMain.CannotWrite(file, new FileSystemException(file.toString())).getMessage());
    }

    /** Writes the policy key and a keyring it signed, and returns the policy key pair. */
    private SigningKey writeRotateWorld(Path keys) throws Exception {
        SigningKey policy = SigningKey.generate();
        Files.createDirectories(keys);
        Files.writeString(keys.resolve("policy.key"), policy.text());
        writeKeyring(keys, policy, policy);
        return policy;
    }

    @Test
    void rotateWritesTheNextKeyAndKeyringBesideTheCurrentOnes(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        SigningKey policy = writeRotateWorld(keys);
        KeyringFile before = KeyringFile.load(keys.resolve("keyring.json"));

        PolicyToolMain.rotate(keys, "orders", NOT_AFTER);

        KeyringFile next = KeyringFile.load(keys.resolve("keyring.next.json"));
        assertTrue(next.verifies(pub(policy)));
        assertEquals(NOT_AFTER, next.notAfter());
        assertEquals(before.services().get("gateway"), next.services().get("gateway"));
        assertNotEquals(before.services().get("orders"), next.services().get("orders"));
        if (keys.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals(PosixFilePermissions.fromString("rw-------"),
                    Files.getPosixFilePermissions(keys.resolve("orders.next.key")));
        }
        SigningKey key = KeyFiles.loadPrivateKey(keys.resolve("orders.next.key"));
        byte[] message = "m".getBytes(StandardCharsets.UTF_8);
        assertTrue(VerifyKey.parse(next.services().get("orders")).verify("paztport-stamp\n", message,
                key.sign("paztport-stamp\n", message)));
        assertEquals(next.services().get("orders"), key.verifyKey().text(), "the rotated key, as key text");
        assertTrue(Files.readString(keys.resolve("orders.next.key")).startsWith("ed25519.MC4CAQAw"));
    }

    /** What the tool prints after a rotation is the whole rollout, down to the move that must precede a renewal. */
    @Test
    void theLineAfterARotationGivesTheWholeRollout() {
        Path keys = Path.of("keys");
        String line = PolicyToolMain.rotated(keys, "orders", "notAfter 1");
        assertTrue(line.contains(keys.resolve("orders.next.key") + " and " + keys.resolve("keyring.next.json")), line);
        assertTrue(line.contains("Next: pin keyring.next.json beside keyring.json on every verifier, switch orders"
                + " to orders.next.key, then make keyring.next.json each verifier's keyring-path and unpin"
                + " keyring.json; once done, move keyring.next.json over keyring.json and orders.next.key over"
                + " orders.key before any later --renew or --rotate"), line);
    }

    @Test
    void rotateLeavesTheCurrentFilesAsTheyAre(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        writeRotateWorld(keys);
        Files.writeString(keys.resolve("orders.key"), "current orders key");
        byte[] ring = Files.readAllBytes(keys.resolve("keyring.json"));

        PolicyToolMain.rotate(keys, "orders", NOT_AFTER);

        assertArrayEquals(ring, Files.readAllBytes(keys.resolve("keyring.json")));
        assertEquals("current orders key", Files.readString(keys.resolve("orders.key")));
        try (Stream<Path> files = Files.list(keys)) {
            assertEquals(java.util.Set.of("policy.key", "keyring.json", "orders.key", "orders.next.key",
                    "keyring.next.json"), files.map(p -> p.getFileName().toString()).collect(
                            java.util.stream.Collectors.toSet()));
        }
    }

    @Test
    void rotateRefusesWhenANextFileExists(@TempDir Path dir) throws Exception {
        Path keys = dir.resolve("keys");
        writeRotateWorld(keys);
        Path nextKey = keys.resolve("orders.next.key");
        Path nextRing = keys.resolve("keyring.next.json");

        Files.writeString(nextKey, "earlier");
        IllegalArgumentException key = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.rotate(keys, "orders", NOT_AFTER));
        assertTrue(key.getMessage().contains(nextKey.toString()));
        assertEquals("earlier", Files.readString(nextKey));
        assertFalse(Files.exists(nextRing));

        Files.delete(nextKey);
        Files.writeString(nextRing, "earlier");
        IllegalArgumentException ring = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.rotate(keys, "orders", NOT_AFTER));
        assertTrue(ring.getMessage().contains(nextRing.toString()));
        assertEquals("earlier", Files.readString(nextRing));
        assertFalse(Files.exists(nextKey));

        Files.delete(nextRing);
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.rotate(keys, "payment", NOT_AFTER));
        assertFalse(Files.exists(nextKey));
        assertFalse(Files.exists(nextRing));
    }

    /** Rotation is asked for by {@code --rotate <svc>} or {@code PAZTPORT_ROTATE}; it is not renewal. */
    @Test
    void rotateParsesTheFlagAndTheEnvironment() {
        PolicyToolMain.Args flag = PolicyToolMain.parse(new String[] {"--rotate", "edge", "k"}, null, null);
        assertEquals("edge", flag.rotate());
        assertEquals(Path.of("k"), flag.keysDir());
        assertFalse(flag.renew());
        assertEquals(Path.of("out/keys"), PolicyToolMain.parse(new String[] {"--rotate", "edge"}, null, "").keysDir());

        PolicyToolMain.Args env = PolicyToolMain.parse(new String[] {"k"}, null, "edge");
        assertEquals("edge", env.rotate());
        assertEquals(Path.of("k"), env.keysDir());
        assertEquals("edge", PolicyToolMain.parse(new String[] {"--rotate", "edge"}, "false", "edge").rotate());
        assertEquals(null, PolicyToolMain.parse(new String[] {"k"}, null, null).rotate());

        // Exclusive with renewal, in either form, and needing a service and at most the keys directory.
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.parse(new String[] {"--rotate", "edge", "--renew"}, null, null));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.parse(new String[] {"--rotate", "edge"}, "true", null));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.parse(new String[] {"--renew"}, null, "edge"));
        assertThrows(IllegalArgumentException.class, () -> PolicyToolMain.parse(new String[] {"--rotate"}, null, null));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.parse(new String[] {"--rotate", "--renew"}, null, null));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.parse(new String[] {"--rotate", "edge", "k", "o"}, null, null));
        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.parse(new String[] {"--rotate", "a", "--rotate", "b"}, null, null));
    }

    /** A keyring that cannot be created, because something is there by then, leaves no key of this run behind. */
    @Test
    void aRotationThatCannotWriteItsKeyringLeavesNoNextKey(@TempDir Path dir) throws Exception {
        SigningKey fresh = SigningKey.generate();
        KeyringFile ring = KeyringFile.sign(Map.of("orders", pub(fresh)), pub(fresh), NOT_AFTER, fresh);
        Path nextKey = dir.resolve("orders.next.key");
        Path nextRing = Files.createDirectory(dir.resolve("keyring.next.json"));

        IllegalArgumentException taken = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.writeRotation(nextKey, fresh, nextRing, ring));
        assertTrue(taken.getMessage().contains(nextRing.toString()));
        assertFalse(Files.exists(nextKey));

        Path missingDir = dir.resolve("absent").resolve("keyring.next.json");
        PolicyToolMain.CannotWrite cannot = assertThrows(PolicyToolMain.CannotWrite.class,
                () -> PolicyToolMain.writeRotation(nextKey, fresh, missingDir, ring));
        assertTrue(cannot.getMessage().startsWith("cannot write " + missingDir));
        assertFalse(Files.exists(nextKey));
    }

    /** A next key that appears after the early check is neither overwritten nor removed, and no keyring is written. */
    @Test
    void aRotationNeverOverwritesOrRemovesAKeyThatAppearedFirst(@TempDir Path dir) throws Exception {
        SigningKey fresh = SigningKey.generate();
        KeyringFile ring = KeyringFile.sign(Map.of("orders", pub(fresh)), pub(fresh), NOT_AFTER, fresh);
        Path nextKey = dir.resolve("orders.next.key");
        Path nextRing = dir.resolve("keyring.next.json");
        Files.writeString(nextKey, "earlier");

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.writeRotation(nextKey, fresh, nextRing, ring));

        assertTrue(e.getMessage().contains(nextKey.toString()));
        assertEquals("earlier", Files.readString(nextKey));
        assertFalse(Files.exists(nextRing));
    }

    /**
     * Only what this run created is removed: a keyring that was there first stays, with its bytes, while the key
     * this run made goes; and a key that cannot be created (no directory for it) leaves nothing behind and no
     * keyring is attempted.
     */
    @Test
    void aFailedRotationRemovesOnlyWhatItCreated(@TempDir Path dir) throws Exception {
        SigningKey fresh = SigningKey.generate();
        KeyringFile ring = KeyringFile.sign(Map.of("orders", pub(fresh)), pub(fresh), NOT_AFTER, fresh);
        Path nextKey = dir.resolve("orders.next.key");
        Path nextRing = dir.resolve("keyring.next.json");
        Files.writeString(nextRing, "earlier");

        assertThrows(IllegalArgumentException.class,
                () -> PolicyToolMain.writeRotation(nextKey, fresh, nextRing, ring));
        assertEquals("earlier", Files.readString(nextRing));
        assertFalse(Files.exists(nextKey));

        Path noDir = dir.resolve("absent").resolve("orders.next.key");
        assertThrows(PolicyToolMain.CannotWrite.class, () -> PolicyToolMain.writeRotation(noDir, fresh,
                dir.resolve("absent").resolve("keyring.next.json"), ring));
        assertEquals("earlier", Files.readString(nextRing));
        assertFalse(Files.exists(dir.resolve("absent")));
    }
}
