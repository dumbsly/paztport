// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.spring.internal;

import java.nio.file.Path;
import java.util.List;
import org.paztport.core.crypto.MalformedKeyTextException;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.OperationTable;
import org.paztport.core.policy.OwnMaterial;
import org.paztport.core.policy.OwnMaterial.Kind;
import org.paztport.core.policy.OwnMaterial.Problem;
import org.paztport.core.policy.OwnMaterial.Subject;
import org.paztport.core.policy.ProofBundle;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The startup check every bean that loads {@code paztport.keyring-path} and {@code paztport.root-path} runs on them,
 * so that one place decides what a service may start with, and the message always names the property at fault and
 * the fix. The checks themselves are core's, {@link OwnMaterial}; this words their findings in
 * terms of the {@code paztport.*} properties.
 *
 * <p>It refuses, rather than degrades, because a service that loads its own material already expired is
 * misconfigured: nothing about it can be trusted to improve while it runs, and the operator is at the keyboard to
 * re-sign it. A partner whose material expires <em>while running</em> is the other case and does degrade, to unsafe
 * sessions ({@link org.paztport.http.PartnerSessions}), because stopping would cut off the callers it serves without
 * attestation too. The same refusal is what lets {@link org.paztport.core.session.Sessions#status} judge only the
 * windows of the partner's own keyring and root: this check has already made sure both verify under the policy pin.
 *
 * <p>Material that is still current but close to its end is warned about, once, at startup, since a service is
 * restarted far more rarely than a week goes by and this is the last moment the operator is certain to be looking.
 *
 * <p>It also reads the service's other files, its proof bundle, its operation tables and a partner's reply
 * certificate, so that a file that does not read fails the startup in one way whichever it is: one line naming the
 * property, the file and the reader's reason.
 */
public final class StartupMaterial {

    /** A warning is logged when no more than this remains: a quarter of the default lifetime, 42 hours. */
    public static final long WARN_WITHIN_MS = OwnMaterial.WARN_WITHIN_MS;

    private static final Logger LOG = LoggerFactory.getLogger(StartupMaterial.class);

    private static final String FIX = "re-sign with the policy tool (PAZTPORT_RENEW=true renews it without rebuilding)";

    private static final String POLICY_KEY = "paztport.policy-key-path";
    private static final String KEYRING = "paztport.keyring-path";
    private static final String ROOT = "paztport.root-path";
    private static final String OVERLAP_KEYRINGS = "paztport.overlap.keyring-paths";
    private static final String OVERLAP_ROOTS = "paztport.overlap.root-paths";
    private static final String PROOFS = "paztport.proofs-path";
    private static final String REPLY_CERT = "paztport.partner.reply-cert-path";

    private StartupMaterial() {
    }

    /**
     * Reads {@code paztport.keyring-path}. A file that does not read as a keyring is refused with
     * {@link IllegalStateException} naming the property, the file and the reader's reason, and without the reader's
     * exception under it; one that cannot be read at all throws as {@link KeyringFile#load} does.
     */
    public static KeyringFile loadKeyring(Path file) {
        try {
            return KeyringFile.load(file);
        } catch (IllegalArgumentException e) {
            throw malformed(KEYRING, e);
        }
    }

    /** Reads {@code paztport.root-path}, refusing a file that does not read as a root as {@link #loadKeyring} does. */
    public static SignedRoot loadRoot(Path file) {
        try {
            return SignedRoot.load(file);
        } catch (IllegalArgumentException e) {
            throw malformed(ROOT, e);
        }
    }

    /**
     * Reads {@code paztport.proofs-path}, refusing a file that does not read as a proof bundle as
     * {@link #loadKeyring} does.
     */
    public static ProofBundle loadProofs(Path file) {
        try {
            return ProofBundle.load(file);
        } catch (IllegalArgumentException e) {
            throw malformed(PROOFS, e);
        }
    }

    /**
     * Reads {@code paztport.partner.reply-cert-path}, refusing a file that does not read as a certificate as
     * {@link #loadKeyring} does.
     */
    public static ReplyCert loadReplyCert(Path file) {
        try {
            return ReplyCert.load(file);
        } catch (IllegalArgumentException e) {
            throw malformed(REPLY_CERT, e);
        }
    }

    /**
     * Reads an operation table, {@code paztport.operations.table-path} or one of
     * {@code paztport.operations.receiver-tables}, named by {@code property}, refusing a file that does not read as a
     * table as {@link #loadKeyring} does.
     */
    public static OperationTable loadTable(Path file, String property) {
        try {
            return OperationTable.load(file);
        } catch (IllegalArgumentException e) {
            throw malformed(property, e);
        }
    }

    /**
     * The reader's message names the file, then the rule or the member, never the file's text, so it is safe to log.
     * Of a value that is not a key text it also says that the file was written for an earlier wire version, as a
     * keyring left behind when keys were made again is.
     */
    private static IllegalStateException malformed(String property, IllegalArgumentException e) {
        return new IllegalStateException(property + " is malformed: " + e.getMessage());
    }

    /**
     * Refuses unless {@code keyring} and {@code root} both verify under {@code policyPin} and are current at
     * {@code nowMs}, throwing {@link IllegalStateException} that names the property and the fix; then warns once for
     * each that has {@link #WARN_WITHIN_MS} or less left. A pin that cannot be used is refused first, naming its own
     * property and its cause: one that is not a key text, as an earlier wire version wrote it, or one in a signature
     * suite this SDK does not implement or whose bytes are not a key of its suite. Nothing verifies under it, and
     * re-signing would not help. Never prints key material.
     */
    public static void require(KeyringFile keyring, Path keyringFile, SignedRoot root, Path rootFile, String policyPin,
            long nowMs) {
        if (!VerifyKey.isKeyText(policyPin)) {
            throw new IllegalStateException(POLICY_KEY + " holds a value that is not a key text (<suite>.<base64url>): "
                    + MalformedKeyTextException.EARLIER_WIRE_VERSION);
        }
        if (!VerifyKey.parse(policyPin).usable()) {
            throw new IllegalStateException(POLICY_KEY + " holds a key that cannot be used: it is in a signature suite"
                    + " this SDK does not implement, or its bytes are not a key of its suite");
        }
        List<Problem> problems = OwnMaterial.check(keyring, root, policyPin, nowMs);
        List<Subject> soon = OwnMaterial.expiringSoon(keyring, root, nowMs);
        // A file's warning is logged as its own window is checked, which comes after both signatures and before the
        // other file's window, so a refusal over a later check still leaves the earlier file's warning behind it.
        for (Subject subject : soon) {
            if (problems.isEmpty() || rank(problems.get(0)) > windowRank(subject)) {
                boolean isKeyring = subject == Subject.KEYRING;
                long notAfter = isKeyring ? keyring.notAfter() : root.notAfter();
                LOG.warn("{} {} expires soon, its notAfter {}; {} before then", isKeyring ? KEYRING : ROOT,
                        isKeyring ? keyringFile : rootFile, describe(notAfter), FIX);
            }
        }
        if (!problems.isEmpty()) {
            throw new IllegalStateException(message(problems.get(0), keyringFile, rootFile));
        }
    }

    /**
     * Refuses unless each overlap keyring and each overlap root verifies under {@code policyPin} and is current at
     * {@code nowMs}, throwing {@link IllegalStateException} that names the property, the file's place in the list and
     * the fix. {@code ownKeyring} and {@code ownRoot} stand in for the other half of core's pairwise check; they have
     * passed {@link #require} at the same {@code nowMs}, so they raise nothing, and a problem with one would name its
     * own property and file, never the overlap file's. Never prints key material.
     */
    public static void requireOverlap(List<KeyringFile> keyrings, List<Path> keyringFiles, List<SignedRoot> roots,
            List<Path> rootFiles, KeyringFile ownKeyring, Path ownKeyringFile, SignedRoot ownRoot, Path ownRootFile,
            String policyPin, long nowMs) {
        for (int i = 0; i < keyrings.size(); i++) {
            List<Problem> problems = OwnMaterial.check(keyrings.get(i), ownRoot, policyPin, nowMs);
            if (!problems.isEmpty()) {
                Problem p = problems.get(0);
                throw new IllegalStateException(p.subject() == Subject.KEYRING
                        ? message(p, OVERLAP_KEYRINGS + "[" + i + "]", keyringFiles.get(i))
                        : message(p, ownKeyringFile, ownRootFile));
            }
            if (OwnMaterial.expiringSoon(keyrings.get(i), ownRoot, nowMs)
                    .contains(Subject.KEYRING)) {
                warnOverlap(OVERLAP_KEYRINGS + "[" + i + "]", keyringFiles.get(i), keyrings.get(i).notAfter());
            }
        }
        for (int i = 0; i < roots.size(); i++) {
            List<Problem> problems = OwnMaterial.check(ownKeyring, roots.get(i), policyPin, nowMs);
            if (!problems.isEmpty()) {
                Problem p = problems.get(0);
                throw new IllegalStateException(p.subject() == Subject.ROOT
                        ? message(p, OVERLAP_ROOTS + "[" + i + "]", rootFiles.get(i))
                        : message(p, ownKeyringFile, ownRootFile));
            }
            if (OwnMaterial.expiringSoon(ownKeyring, roots.get(i), nowMs)
                    .contains(Subject.ROOT)) {
                warnOverlap(OVERLAP_ROOTS + "[" + i + "]", rootFiles.get(i), roots.get(i).notAfter());
            }
        }
    }

    private static void warnOverlap(String property, Path file, long notAfter) {
        LOG.warn("{} {} expires soon, its notAfter {}; unpin it or replace it with a renewed file before then, "
                + "or the service will not restart", property, file, describe(notAfter));
    }

    /** Reads one of {@code paztport.overlap.keyring-paths}, as {@link #loadKeyring} reads the service's own. */
    public static KeyringFile loadOverlapKeyring(Path file, int index) {
        try {
            return KeyringFile.load(file);
        } catch (IllegalArgumentException e) {
            throw malformed(OVERLAP_KEYRINGS + "[" + index + "]", e);
        }
    }

    /** Reads one of {@code paztport.overlap.root-paths}, as {@link #loadRoot} reads the service's own. */
    public static SignedRoot loadOverlapRoot(Path file, int index) {
        try {
            return SignedRoot.load(file);
        } catch (IllegalArgumentException e) {
            throw malformed(OVERLAP_ROOTS + "[" + index + "]", e);
        }
    }

    /** The integer, then its instant when there is one, so that no value however large makes the message throw. */
    public static String describe(long notAfter) {
        return OwnMaterial.describe(notAfter);
    }

    private static String message(Problem problem, Path keyringFile, Path rootFile) {
        boolean isKeyring = problem.subject() == Subject.KEYRING;
        return message(problem, isKeyring ? KEYRING : ROOT, isKeyring ? keyringFile : rootFile);
    }

    private static String message(Problem problem, String property, Path file) {
        return switch (problem.kind()) {
            case DOES_NOT_VERIFY -> property + " does not verify under paztport.policy-key-path";
            case EXPIRED -> property + " has expired, its notAfter " + describe(problem.notAfter())
                    + " being past now: " + FIX + ": " + file;
        };
    }

    /** Where a problem falls in core's order: the keyring's signature, the root's, the keyring's window, the root's. */
    private static int rank(Problem problem) {
        boolean isKeyring = problem.subject() == Subject.KEYRING;
        if (problem.kind() == Kind.DOES_NOT_VERIFY) {
            return isKeyring ? 0 : 1;
        }
        return isKeyring ? 2 : 3;
    }

    private static int windowRank(Subject subject) {
        return subject == Subject.KEYRING ? 2 : 3;
    }
}
