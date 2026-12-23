// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.policy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.paztport.core.crypto.KeyFiles;
import org.paztport.core.crypto.MalformedKeyTextException;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.OperationTable;
import org.paztport.core.policy.OwnMaterial;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.policy.PolicyOwner;
import org.paztport.core.policy.ProofBundle;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;

/**
 * CLI: build, or renew, a signed root and per-service proof bundles from paths.yaml, and re-sign the keyring beside
 * them.
 *
 * <pre>policy-tool [--renew] [paths.yaml] [keysDir] [outDir]
 * policy-tool --rotate svc [keysDir]</pre>
 *
 * Reads the policy private key from {@code keysDir/policy.key} and the keyring from {@code keysDir/keyring.json}. The
 * root and the keyring are signed to vouch for {@code PAZTPORT_POLICY_DAYS} days from the run (default 7). Two modes:
 *
 * <ul>
 *   <li>Rebuild, the default: a new salted tree from {@code paths.yaml} and its operation tables (depth from
 *       {@code PAZTPORT_PROOF_DEPTH}, default 8), so a new {@code rootId}, new {@code root.json} and new
 *       bundles, which every holder must reload together; and the keyring re-signed.</li>
 *   <li>Renew, with {@code --renew} or {@code PAZTPORT_RENEW=true}: {@code outDir/root.json} and the keyring signed
 *       again with a new {@code notAfter}, the same {@code root} and {@code rootId}, so the bundles stay valid and
 *       are not touched, and holders can pick up the renewed files one at a time. {@code paths.yaml} is not
 *       read.</li>
 * </ul>
 *
 * <p>Rebuilding also reads every {@code ops-<svc>.json} beside {@code paths.yaml}, an operation table in the
 * spec's file format whose {@code service} is the {@code <svc>} in its name. Each table's route
 * {@code <svc>/ops:<hash>} is added to the policy, and the table is copied to {@code outDir/ops-<svc>.json}, after
 * the bundles. A route node {@code <svc>#<op>} must name an operation in {@code svc}'s table, or the run is refused;
 * a service with a table may still be named alone. A rebuild prints one line for each keyed operation, such as
 * {@code policy-tool: orders#reserve is keyed by path segment 1, at most 128 characters}, so the owner sees what
 * each table opens to a caller's choice. Renewing and rotating ignore tables.
 *
 * <p>A third mode, {@code --rotate svc} or {@code PAZTPORT_ROTATE=svc}, exclusive with the other two, replaces one
 * service's key: it writes {@code keysDir/svc.next.key}, a new key, and {@code keysDir/keyring.next.json}, the
 * keyring with that service's key replaced by it, signed by the policy key, for the same {@code PAZTPORT_POLICY_DAYS}.
 * It leaves {@code keyring.json} and {@code svc.key} as they are, so the verifiers can pin both keyrings, the
 * service can switch to the new key, and the old keyring can be unpinned. It refuses, writing nothing and exiting 2,
 * a keyring that does not verify under the policy key, a service the keyring does not name, and either output
 * already existing.
 *
 * <p>Either of the first two modes first checks the keyring (and, renewing, the root) is signed by the policy key in
 * {@code policy.key}, whether or not it has expired, and that the keyring names that key; on a refusal it writes
 * nothing and exits 2.
 * The keyring is written in place, truncated and rewritten rather than replaced by a rename, so that it can be a
 * single file mounted into the tool. It is written first, so a keyring that cannot be written (mounted read-only,
 * say) stops the run with one line, {@code policy-tool: cannot write <file>: <reason>}, the reason being the file
 * system's ({@code Read-only file system}, {@code No space left on device}), and nothing written; that and any other
 * I/O error exit 1. Written in place, it is not written atomically: a crash or a full disk part-way through leaves
 * it empty or truncated, which the next run refuses as not a keyring. This tool only re-signs a keyring, never
 * writes one from nothing, so recovering from that means new keys from the keygen.
 *
 * <p>When {@code PAZTPORT_REPLY_CERT_SVC} names a service, building or renewing also writes {@code reply-cert.json},
 * a {@link ReplyCert} for that service's key in the keyring, valid for {@code PAZTPORT_REPLY_CERT_DAYS} days
 * (default 7). It is reissued on every run, and a key that is not reissued stops being accepted when its
 * certificate expires. Before writing anything it checks that the keyring names the service, since that check is
 * what a certificate vouches for. A rotation writes no certificate and ignores {@code PAZTPORT_REPLY_CERT_SVC},
 * though with it set a malformed {@code PAZTPORT_REPLY_CERT_DAYS} still refuses the run (exit 2), since the settings
 * are read before the mode runs.
 *
 * <p>It prints only file names, each one's {@code notAfter} and the certificate's service; never key material,
 * salts or the tree.
 */
public final class PolicyToolMain {

    private PolicyToolMain() {
    }

    /** Rebuilds with the root and keyring valid for seven days from now; no reply certificate. */
    public static void run(Path pathsYaml, Path keysDir, Path outDir, int depth) throws IOException {
        run(pathsYaml, keysDir, outDir, depth, null, 0);
    }

    /**
     * As {@link #run(Path, Path, Path, int)}, and when {@code replyCertSvc} is not null also writes
     * {@code reply-cert.json} for that service, valid until {@code replyCertNotAfter}.
     */
    public static void run(Path pathsYaml, Path keysDir, Path outDir, int depth, String replyCertSvc,
            long replyCertNotAfter) throws IOException {
        long notAfter = System.currentTimeMillis() + OwnMaterial.DEFAULT_LIFETIME_MS;
        run(pathsYaml, keysDir, outDir, depth, notAfter, replyCertSvc, replyCertNotAfter);
    }

    /**
     * Rebuilds: a new tree from {@code paths.yaml} and its bundles, the root signed until {@code policyNotAfter}, and
     * the keyring re-signed until then too. Throws {@link IllegalArgumentException}, having written nothing, when
     * the paths file is malformed, the keyring is missing, does not verify under the key it names or that key is
     * not this policy key, or a requested certificate's service is not in the keyring.
     */
    public static void run(Path pathsYaml, Path keysDir, Path outDir, int depth, long policyNotAfter,
            String replyCertSvc, long replyCertNotAfter) throws IOException {
        List<List<String>> routes = new ArrayList<>(PathsReader.parse(Files.readAllBytes(pathsYaml)));
        List<OperationTable> tables = loadTables(pathsYaml.toAbsolutePath().getParent());
        checkOperations(routes, tables);
        listKeyedOperations(tables);
        for (OperationTable table : tables) {
            routes.add(table.route());
        }
        SigningKey policyKey = KeyFiles.loadPrivateKey(keysDir.resolve("policy.key"));
        Path keyringFile = keysDir.resolve("keyring.json");
        KeyringFile ring = renewedKeyring(keyringFile, policyNotAfter, policyKey);
        ReplyCert cert = replyCertSvc == null ? null
                : issueReplyCert(keyringFile, ring, replyCertSvc, replyCertNotAfter, policyKey);

        // Signing vouches that every route in paths.yaml is allowed until policyNotAfter: the file is the policy
        // owner's statement of the routes it allows now. The tool cannot check that; the owner keeps the file true.
        PolicyBuilder.Result result = PolicyBuilder.build(routes, depth, policyNotAfter, policyKey);

        writeKeyringInPlace(keyringFile, ring);
        Files.createDirectories(outDir);
        Files.writeString(outDir.resolve("root.json"), result.signedRoot().toFile());
        for (ProofBundle bundle : result.bundles().values()) {
            Files.writeString(outDir.resolve("proofs-" + bundle.service() + ".json"), bundle.toFile());
        }
        for (OperationTable table : tables) {
            Files.writeString(outDir.resolve("ops-" + table.service() + ".json"), table.toFile());
        }
        if (cert != null) {
            Files.writeString(outDir.resolve("reply-cert.json"), cert.toFile());
        }
    }

    /**
     * Every {@code ops-<svc>.json} beside {@code paths.yaml}, in file-name order. A file that cannot be read or is not
     * a table, or whose {@code service} is not the {@code <svc>} in its name, is refused, naming the file.
     */
    private static List<OperationTable> loadTables(Path dir) throws IOException {
        List<Path> files;
        try (Stream<Path> listing = Files.list(dir)) {
            files = listing.filter(f -> {
                String name = f.getFileName().toString();
                return name.startsWith("ops-") && name.endsWith(".json") && Files.isRegularFile(f);
            }).sorted().toList();
        }
        List<OperationTable> tables = new ArrayList<>();
        for (Path file : files) {
            String name = file.getFileName().toString();
            String svc = name.substring("ops-".length(), name.length() - ".json".length());
            OperationTable table;
            try {
                table = OperationTable.load(file);
            } catch (UncheckedIOException e) {
                throw new IllegalArgumentException(file + " cannot be read", e);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(file + " is not an operation table: " + e.getMessage(), e);
            }
            if (!table.service().equals(svc)) {
                throw new IllegalArgumentException(name + " holds the table of " + table.service()
                        + ", not " + svc);
            }
            tables.add(table);
        }
        return tables;
    }

    /** Prints one line for each operation that declares a key, so the policy owner sees what the table opens. */
    private static void listKeyedOperations(List<OperationTable> tables) {
        for (OperationTable table : tables) {
            for (OperationTable.Operation op : table.operations()) {
                OperationTable.Key key = op.key();
                if (key != null) {
                    System.out.println("policy-tool: " + table.service() + "#" + op.name() + " is keyed by "
                            + (key.query() == null ? "path segment " + key.segment()
                                    : "query parameter " + key.query())
                            + ", at most " + key.limit() + " characters");
                }
            }
        }
    }

    /** Refuses a {@code <svc>#<op>} node whose service has no table or whose table does not name the operation. */
    private static void checkOperations(List<List<String>> routes, List<OperationTable> tables) {
        for (List<String> route : routes) {
            for (String node : route) {
                int hash = node.indexOf('#');
                if (hash < 0) {
                    continue;
                }
                String svc = node.substring(0, hash);
                String op = node.substring(hash + 1);
                boolean named = tables.stream().anyMatch(t -> t.service().equals(svc)
                        && t.operations().stream().anyMatch(o -> o.name().equals(op)));
                if (!named) {
                    throw new IllegalArgumentException(node + " is not an operation of any ops-" + svc + ".json"
                            + " beside the paths file");
                }
            }
        }
    }

    /**
     * Renews: {@code outDir/root.json} and {@code keysDir/keyring.json} signed again until {@code policyNotAfter},
     * each keeping what it lists (the root its {@code root} and {@code rootId}, so the bundles in {@code outDir}
     * still prove against it and are left alone), and, when {@code replyCertSvc} is not null, the certificate
     * reissued until {@code replyCertNotAfter}. Either file may have expired: renewing is how lapsed material comes
     * back. Throws {@link IllegalArgumentException}, having written nothing, when either is missing or malformed (a
     * root or keyring without {@code notAfter} included), the keyring does not verify under the key it names or that
     * key is not this policy key, the root does not verify under it, or a requested certificate's service is not in
     * the keyring.
     */
    public static void renew(Path keysDir, Path outDir, long policyNotAfter, String replyCertSvc,
            long replyCertNotAfter) throws IOException {
        SigningKey policyKey = KeyFiles.loadPrivateKey(keysDir.resolve("policy.key"));
        Path keyringFile = keysDir.resolve("keyring.json");
        Path rootFile = outDir.resolve("root.json");
        KeyringFile ring = renewedKeyring(keyringFile, policyNotAfter, policyKey);
        SignedRoot root;
        try {
            root = SignedRoot.load(rootFile);
        } catch (UncheckedIOException e) {
            throw new IllegalArgumentException(rootFile + " is missing or not a signed root", e);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(rootFile + " is missing or not a signed root: " + e.getMessage(), e);
        }
        ReplyCert cert = replyCertSvc == null ? null
                : issueReplyCert(keyringFile, ring, replyCertSvc, replyCertNotAfter, policyKey);

        // Renewing vouches that every route in the existing tree is still allowed until policyNotAfter. The tool
        // checks only that this policy key signed the tree before; that the owner still allows all of it is the
        // owner's to know. A narrowed policy is a rebuild, never a renewal.
        SignedRoot renewed;
        try {
            renewed = PolicyOwner.renewRoot(root, ring.policy(), policyNotAfter, policyKey);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(rootFile + ": " + e.getMessage(), e);
        }

        writeKeyringInPlace(keyringFile, ring);
        Files.writeString(rootFile, renewed.toFile());
        if (cert != null) {
            Files.writeString(outDir.resolve("reply-cert.json"), cert.toFile());
        }
    }

    /**
     * Rotates: a new key for {@code svc} in {@code keysDir/svc.next.key} and, in {@code keysDir/keyring.next.json},
     * the keyring with that key in place of the service's, signed until {@code policyNotAfter}. The current
     * {@code keyring.json} and {@code svc.key} are not touched. Throws {@link IllegalArgumentException}, having
     * written nothing, when the keyring is missing or malformed, does not verify under the key it names or that key
     * is not this policy key, does not name {@code svc}, or either output already exists.
     */
    public static void rotate(Path keysDir, String svc, long policyNotAfter) throws IOException {
        SigningKey policyKey = KeyFiles.loadPrivateKey(keysDir.resolve("policy.key"));
        Path keyringFile = keysDir.resolve("keyring.json");
        Path nextKey = keysDir.resolve(svc + ".next.key");
        Path nextKeyring = keysDir.resolve("keyring.next.json");
        KeyringFile current = loadKeyring(keyringFile);
        SigningKey fresh = SigningKey.generate();
        KeyringFile next;
        try {
            next = PolicyOwner.rotateKeyring(current, svc, fresh.verifyKey(), policyNotAfter, policyKey);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(keyringFile + ": " + e.getMessage(), e);
        }
        for (Path out : List.of(nextKey, nextKeyring)) {
            if (Files.exists(out, LinkOption.NOFOLLOW_LINKS)) {
                throw new IllegalArgumentException(out + " exists already; move it away first");
            }
        }

        writeRotation(nextKey, fresh, nextKeyring, next);
    }

    /**
     * Creates the two outputs, each only if absent: whatever is there by now, an output that appeared since the
     * check in {@link #rotate}, is refused and never overwritten. The key goes first, since a keyring naming a key
     * that was never written is worse than a key no keyring names. A failure writing the keyring removes the key,
     * so that the owner is not left to delete a private key by hand before trying again. Only files this run
     * created are ever removed: core's create-new writers remove a half-written file of their own, and the key is
     * removed only once its creation has succeeded.
     */
    static void writeRotation(Path nextKey, SigningKey key, Path nextKeyring, KeyringFile ring) throws IOException {
        // The keyring's text first, so that nothing between creating the key and writing the keyring can throw
        // past the removal below.
        String keyringText = ring.toFile();
        try {
            KeyFiles.createPrivateKey(nextKey, key);
        } catch (FileAlreadyExistsException e) {
            throw new IllegalArgumentException(nextKey + " exists already; move it away first", e);
        } catch (IOException e) {
            throw new CannotWrite(nextKey, e);
        }
        try {
            KeyFiles.createNew(nextKeyring, keyringText);
        } catch (FileAlreadyExistsException e) {
            removeQuietly(nextKey);
            throw new IllegalArgumentException(nextKeyring + " exists already; move it away first", e);
        } catch (IOException e) {
            removeQuietly(nextKey);
            throw new CannotWrite(nextKeyring, e);
        }
    }

    /** Best effort: the key this run created and now wants gone. */
    private static void removeQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            // Nothing more can be done; the original failure is what the caller reports.
        }
    }

    /**
     * The keyring read from {@code keyringFile} and re-signed until {@code notAfter} by core's
     * {@link PolicyOwner#renewKeyring}, which holds the checks re-signing rests on. A refusal names the file.
     */
    private static KeyringFile renewedKeyring(Path keyringFile, long notAfter, SigningKey policyKey) {
        KeyringFile ring = loadKeyring(keyringFile);
        try {
            return PolicyOwner.renewKeyring(ring, notAfter, policyKey);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(keyringFile + ": " + e.getMessage(), e);
        }
    }

    /**
     * The keyring in {@code keyringFile}; a refusal names the file, and never a key. One that holds a value that is
     * not a key text was most likely written for an earlier wire version, whose keys name no signature suite, so the
     * refusal says to make new keys.
     */
    private static KeyringFile loadKeyring(Path keyringFile) {
        try {
            return KeyringFile.load(keyringFile);
        } catch (UncheckedIOException e) {
            throw new IllegalArgumentException(keyringFile + " is missing or not a keyring", e);
        } catch (MalformedKeyTextException e) {
            throw new IllegalArgumentException(keyringFile + " is missing or not a keyring: " + e.getMessage()
                    + ": a key that names no signature suite was written for an earlier wire version, so make new"
                    + " keys", e);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(keyringFile + " is missing or not a keyring: " + e.getMessage(), e);
        }
    }

    /**
     * Writes the keyring over the existing file in place, truncating it, rather than writing a new file and
     * renaming it over the old: the keyring may be a single file mounted into the tool, and a rename onto such a
     * mount fails. It is serialised first, so a failure there leaves the file as it was; a failure during the write
     * itself (a crash, a full disk) leaves it empty or truncated, which the next run refuses, and the way back is new
     * keys from the keygen, since this tool only re-signs a keyring.
     */
    private static void writeKeyringInPlace(Path keyringFile, KeyringFile ring) throws IOException {
        byte[] bytes = ring.toFile().getBytes(StandardCharsets.UTF_8);
        try {
            Files.write(keyringFile, bytes);
        } catch (IOException e) {
            throw new CannotWrite(keyringFile, e);
        }
    }

    /**
     * The keyring could not be written. It is the first file either mode writes, after every check has passed, so
     * this is where a keyring mounted read-only into the tool shows up, with nothing yet written; the message says
     * so in one line rather than a stack trace, with the reason the file system gave rather than a guess, since a
     * full disk or a missing permission needs a different fix. An I/O error, not a refusal, so it exits 1.
     */
    static final class CannotWrite extends IOException {
        CannotWrite(Path file, IOException cause) {
            super("cannot write " + file + ": " + reason(cause), cause);
        }

        /**
         * The cause in a few words. Java names some causes only by their type, with the path as the message, so
         * those are spelt out, and any other with no reason is named by its type, never by the path again.
         */
        private static String reason(IOException e) {
            if (e instanceof FileSystemException fs) {
                if (fs.getReason() != null) {
                    return fs.getReason();
                }
                if (fs instanceof AccessDeniedException) {
                    return "Permission denied";
                }
                if (fs instanceof NoSuchFileException) {
                    return "No such file or directory";
                }
                return fs.getClass().getSimpleName();
            }
            return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
        }
    }

    /** The certificate from core's {@link PolicyOwner#issueReplyCert}; a refusal names the keyring file. */
    private static ReplyCert issueReplyCert(Path keyringFile, KeyringFile ring, String svc, long notAfter,
            SigningKey policyKey) {
        try {
            return PolicyOwner.issueReplyCert(ring, svc, notAfter, policyKey);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(keyringFile + ": " + e.getMessage(), e);
        }
    }

    /** The reply certificate's {@code notAfter}: see {@link OwnMaterial#daysFromNow}. */
    static long replyCertNotAfter(String days, long nowMs) {
        return OwnMaterial.daysFromNow("PAZTPORT_REPLY_CERT_DAYS", days, nowMs);
    }

    /** The root's and keyring's {@code notAfter}: see {@link OwnMaterial#daysFromNow}. */
    static long policyNotAfter(String days, long nowMs) {
        return OwnMaterial.daysFromNow("PAZTPORT_POLICY_DAYS", days, nowMs);
    }

    /**
     * Parsed command line: the three paths, defaulted, whether to renew, and the service to rotate (null unless
     * rotating). Rotating reads only {@code keysDir}, which it takes as its one path.
     */
    record Args(Path pathsYaml, Path keysDir, Path outDir, boolean renew, String rotate) {
    }

    /**
     * Positional paths with {@code --renew} anywhere among them; {@code renewEnv} is {@code PAZTPORT_RENEW}, which
     * also asks for renewal when {@code true}, so the same command line serves both modes. Any other flag, or any
     * other value of the variable but {@code false} or empty, is refused.
     *
     * <p>{@code --rotate svc}, or {@code rotateEnv}, which is {@code PAZTPORT_ROTATE}, asks to rotate that service's
     * key instead; its one path is the keys directory. It is refused beside renewal, in either form, since a run does
     * one thing, and without a service or with more than one.
     */
    static Args parse(String[] args, String renewEnv, String rotateEnv) {
        boolean renew = false;
        String rotate = null;
        List<String> positional = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a.equals("--renew")) {
                renew = true;
            } else if (a.equals("--rotate")) {
                if (rotate != null) {
                    throw new IllegalArgumentException("--rotate takes one service");
                }
                if (i + 1 == args.length || args[i + 1].startsWith("--")) {
                    throw new IllegalArgumentException("--rotate needs a service");
                }
                rotate = args[++i];
            } else if (a.startsWith("--")) {
                throw new IllegalArgumentException("unknown option " + a);
            } else {
                positional.add(a);
            }
        }
        if (renewEnv != null && !renewEnv.isEmpty()) {
            if (renewEnv.equals("true")) {
                renew = true;
            } else if (!renewEnv.equals("false")) {
                throw new IllegalArgumentException("PAZTPORT_RENEW must be true or false");
            }
        }
        if (rotate == null && rotateEnv != null && !rotateEnv.isEmpty()) {
            rotate = rotateEnv;
        }
        if (rotate != null) {
            if (renew) {
                throw new IllegalArgumentException("rotating and renewing are separate runs");
            }
            if (positional.size() > 1) {
                throw new IllegalArgumentException("rotating takes at most the keys directory");
            }
            return new Args(null, Path.of(positional.isEmpty() ? "out/keys" : positional.get(0)), null, false,
                    rotate);
        }
        if (positional.size() > 3) {
            throw new IllegalArgumentException("at most three paths");
        }
        return new Args(Path.of(positional.size() > 0 ? positional.get(0) : "policy/paths.yaml"),
                Path.of(positional.size() > 1 ? positional.get(1) : "out/keys"),
                Path.of(positional.size() > 2 ? positional.get(2) : "out/policy"), renew, null);
    }

    /**
     * What a rotation prints: the two files it wrote, then the rollout the keyring asks of the holders in short form.
     * Paths only, no key material.
     */
    static String rotated(Path keysDir, String svc, String when) {
        return "policy-tool: wrote " + keysDir.resolve(svc + ".next.key") + " and "
                + keysDir.resolve("keyring.next.json") + ", " + when + "; current files unchanged. Next:"
                + " pin keyring.next.json beside keyring.json on every verifier, switch " + svc + " to " + svc
                + ".next.key, then make keyring.next.json each verifier's keyring-path and unpin keyring.json;"
                + " once done, move keyring.next.json over keyring.json and " + svc + ".next.key over " + svc
                + ".key before any later --renew or --rotate";
    }

    public static void main(String[] args) throws IOException {
        String replyCertSvc = System.getenv("PAZTPORT_REPLY_CERT_SVC");
        Args a;
        long policyNotAfter;
        long certNotAfter = 0;
        int depth;
        try {
            a = parse(args, System.getenv("PAZTPORT_RENEW"), System.getenv("PAZTPORT_ROTATE"));
            long now = System.currentTimeMillis();
            policyNotAfter = policyNotAfter(System.getenv("PAZTPORT_POLICY_DAYS"), now);
            if (replyCertSvc != null) {
                certNotAfter = replyCertNotAfter(System.getenv("PAZTPORT_REPLY_CERT_DAYS"), now);
            }
            depth = Integer.parseInt(System.getenv().getOrDefault("PAZTPORT_PROOF_DEPTH", "8"));
        } catch (IllegalArgumentException e) {
            System.err.println("policy-tool: " + e.getMessage());
            System.err.println("usage: policy-tool [--renew] [paths.yaml] [keysDir] [outDir]");
            System.err.println("       policy-tool --rotate svc [keysDir]");
            System.exit(2);
            return;
        }
        try {
            if (a.rotate() != null) {
                rotate(a.keysDir(), a.rotate(), policyNotAfter);
            } else if (a.renew()) {
                renew(a.keysDir(), a.outDir(), policyNotAfter, replyCertSvc, certNotAfter);
            } else {
                run(a.pathsYaml(), a.keysDir(), a.outDir(), depth, policyNotAfter, replyCertSvc, certNotAfter);
            }
        } catch (IllegalArgumentException e) {
            System.err.println("policy-tool: refused: " + e.getMessage());
            System.exit(2);
            return;
        } catch (CannotWrite e) {
            System.err.println("policy-tool: " + e.getMessage());
            System.exit(1);
            return;
        }

        String when = "notAfter " + policyNotAfter + " (" + Instant.ofEpochMilli(policyNotAfter) + ")";
        if (a.rotate() != null) {
            System.out.println(rotated(a.keysDir(), a.rotate(), when));
            return;
        }
        if (a.renew()) {
            System.out.println("policy-tool: renewed " + a.outDir().resolve("root.json") + " and "
                    + a.keysDir().resolve("keyring.json") + ", " + when + "; proof bundles in " + a.outDir()
                    + " unchanged");
        } else {
            System.out.println("policy-tool: wrote " + a.outDir().resolve("root.json") + " and "
                    + a.keysDir().resolve("keyring.json") + ", " + when + ", and per-service bundles to "
                    + a.outDir());
        }
        if (replyCertSvc != null) {
            System.out.println("policy-tool: wrote " + a.outDir().resolve("reply-cert.json") + " for " + replyCertSvc
                    + ", notAfter " + certNotAfter + " (" + Instant.ofEpochMilli(certNotAfter) + ")");
        }
    }
}
