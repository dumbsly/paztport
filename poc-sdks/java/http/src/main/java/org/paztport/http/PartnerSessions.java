// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http;

import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import org.paztport.core.crypto.MalformedKeyTextException;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.OwnMaterial;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;
import org.paztport.core.session.SessionReply;
import org.paztport.core.session.SessionRequest;
import org.paztport.core.session.Sessions;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.InMemoryNonceCache;
import org.paztport.core.verify.NonceCache;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.core.verify.Verifier;
import org.paztport.http.internal.LogSafe;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The partner's side of the session handshake: it answers a client's request with a signed reply and remembers the
 * session it opened, for the partner's receiver to look up. HTTP has no connection to hold a session, so each
 * session is kept by its id and records the peer that opened it: the client certificate's issuer and common name, both
 * of which the TLS layer authenticated. A call is in a session only when that same issuer and name present its id; the
 * name alone is not enough, since another CA the container trusts could issue a certificate with the same name. CAs
 * are told apart by their distinguished name, not by their key, so two CAs with identical subject names are not.
 *
 * <p>A handshake adds a session and replaces none, so replicas of one client that share a certificate each keep
 * their own up to the cap, beyond which they evict each other's least recently used sessions (a call that then
 * names an evicted session is refused, and the client opens a new one on its next call), and a client re-opening
 * never cuts off calls still in flight in its earlier session. What bounds memory instead: a peer holds at most
 * {@code maxSessionsPerPeer} sessions, its least recently used evicted when it opens one more, and a session no
 * call has used for {@code sessionIdleMs} expires. A peer can evict only its own sessions, so no client can push
 * out another's. Memory is therefore bounded by the peers the trusted CAs vouch for, times the cap. An evicted or
 * expired id is simply unknown, as one from before a restart is.
 *
 * <p>Opening, eviction and lookup all run under one {@link ReentrantLock}, so concurrent handshakes from one peer
 * can never leave it over its cap. It is a lock rather than {@code synchronized} so that a virtual thread waiting on
 * it does not pin its carrier. The handshake's signature checks and the verifier are built before the lock is
 * taken; only the bookkeeping is done under it.
 *
 * <p>Replies are signed by this side's entry service with its own key, and carry the policy key's signature over the
 * keyring and the policy key's reply certificate for that key, so the policy private key stays offline. Only the
 * key is the entry's: what a reply says is still decided by the checks below, and a reply says {@code "attested"}
 * only after them. The client accepts the signature only while the certificate has not expired, so this side must
 * be given a fresh certificate before the one it holds expires.
 *
 * <p>A session is attested only when {@link Sessions#status} says so: the client's root and keyring verify under a
 * policy key this side has pinned out of band, and they and this side's own root and keyring are current. So a
 * partner left running past its own material degrades to unsafe sessions, disabled endpoints refused and the rest
 * served as for any unattested caller, rather than stopping. An attested session gets its own verifier, pinned to the
 * client's keyring and root from the handshake, with the session id as its {@code sess}, so a stamp made in one
 * session never verifies in another, and with their earlier window, so every call in it is refused
 * {@code POLICY_EXPIRED} once either has passed. Should that verifier not be buildable, the session is unsafe rather
 * than the handshake failing, because the client still has to be told. An unsafe session has no verifier, and its
 * reply lists the endpoints this side has switched off for it.
 *
 * <p>This side's extension settings ({@link Builder#extensions}) are stated once: every session verifier carries
 * them, and every reply, attested or unsafe, lists the extensions it acts on (spec sessions.md, The reply), so a
 * client that requires an extension of this side can tell whether it may call.
 */
public final class PartnerSessions {

    /** How many sessions one peer may hold at once unless told otherwise. */
    public static final int DEFAULT_MAX_SESSIONS_PER_PEER = 16;
    /** How long a session no call has used is kept unless told otherwise: 15 minutes, in milliseconds. */
    public static final long DEFAULT_SESSION_IDLE_MS = 900_000;

    private static final Logger TRACE = LoggerFactory.getLogger("PAZTPORT_TRACE");
    private static final Logger LOG = LoggerFactory.getLogger(PartnerSessions.class);

    /** Set once this side has said that its own material lapsed, so that a handshake never says it again. */
    private final AtomicBoolean ownLapseLogged = new AtomicBoolean();

    /** The extension settings of this side, which every session's verifier carries. */
    ExtensionSettings extensions() {
        return extensions;
    }

    /**
     * A session a peer opened; {@code verifier} is null when it is unsafe. Only the partner's receiver
     * ({@link PartnerReceiver}) reads it.
     */
    record Session(String sess, boolean attested, Verifier verifier) {
    }

    /** The authenticated peer a session belongs to: the client certificate's issuer, RFC 2253, and common name. */
    private record PeerKey(String issuer, String svc) {
    }

    /** A live session, its peer, and when a call last used it, by {@link #clock}; changed only under the lock. */
    private static final class Entry {
        final PeerKey peer;
        final Session session;
        long lastUsedMs;

        Entry(PeerKey peer, Session session, long lastUsedMs) {
            this.peer = peer;
            this.session = session;
            this.lastUsedMs = lastUsedMs;
        }
    }

    private final SignedRoot ownRoot;
    private final KeyringFile ownKeyring;
    private final String ownPolicyKey;
    private final VerifyKey ownPolicyPublic;
    private final SigningKey ownServiceKey;
    private final ReplyCert ownReplyCert;
    private final Set<String> pinnedClientKeys;
    private final Set<String> clientOrigins;
    private final List<String> unsafeDisabled;
    private final NonceCache nonces;
    private final LongSupplier clock;
    private final long callMaxAgeMs;
    private final long runMaxAgeMs;
    private final int maxSessionsPerPeer;
    private final long sessionIdleMs;
    private final ExtensionSettings extensions;
    /** What every reply lists: the extensions this side acts on, sorted, as the reply's schema needs. */
    private final List<String> actsOn;

    private final ReentrantLock lock = new ReentrantLock();
    /** Every session kept, by id; an expired one stays until a lookup finds it or a handshake sweeps it out. */
    private final Map<String, Entry> byId = new HashMap<>();
    /** Each peer's live sessions, least recently used first: a lookup moves its session to the end. */
    private final Map<PeerKey, LinkedHashMap<String, Entry>> byPeer = new HashMap<>();

    /**
     * The caller checks first that the keyring, the root and the certificate verify under {@code ownPolicyKey} (each
     * handshake judges the keyring only by its window and relies on this, as {@link Sessions#status} says), that
     * {@code ownServiceKey} is the key the keyring holds for {@code ownService}, and that the certificate has not
     * expired; {@link Builder#build} does. This refuses only a certificate that is not for the keyring's key for
     * {@code ownService}, whose replies no client could accept.
     *
     * @param ownService this side's entry service, whose key signs the replies
     * @param ownServiceKey that service's private key
     * @param ownReplyCert the policy key's certificate for that service's key
     * @param clock the time in milliseconds, which the session verifiers check stamps against and which ages an
     *     idle session
     * @param maxSessionsPerPeer how many sessions one peer may hold at once; at least 1
     * @param sessionIdleMs how long a session no call has used is kept, in milliseconds; positive
     * @param extensions the extensions this side acts on and the names its session verifiers carry
     */
    PartnerSessions(SignedRoot ownRoot, KeyringFile ownKeyring, String ownPolicyKey, String ownService,
            SigningKey ownServiceKey, ReplyCert ownReplyCert, Set<String> pinnedClientKeys, Set<String> clientOrigins,
            List<String> unsafeDisabled, NonceCache nonces, LongSupplier clock, long callMaxAgeMs, long runMaxAgeMs,
            int maxSessionsPerPeer, long sessionIdleMs, ExtensionSettings extensions) {
        if (maxSessionsPerPeer < 1) {
            throw new IllegalArgumentException("a peer must be allowed at least one session");
        }
        if (sessionIdleMs <= 0) {
            throw new IllegalArgumentException("the idle period must be positive");
        }
        if (!ownService.equals(ownReplyCert.svc())
                || !ownReplyCert.key().equals(ownKeyring.services().get(ownService))) {
            throw new IllegalArgumentException("the reply certificate is not for this service's key in its keyring");
        }
        this.ownRoot = ownRoot;
        this.ownKeyring = ownKeyring;
        this.ownPolicyKey = ownPolicyKey;
        this.ownPolicyPublic = VerifyKey.parse(ownPolicyKey);
        this.ownServiceKey = ownServiceKey;
        this.ownReplyCert = ownReplyCert;
        this.pinnedClientKeys = Set.copyOf(pinnedClientKeys);
        this.clientOrigins = Set.copyOf(clientOrigins);
        this.unsafeDisabled = List.copyOf(unsafeDisabled);
        this.nonces = nonces;
        this.clock = clock;
        this.callMaxAgeMs = callMaxAgeMs;
        this.runMaxAgeMs = runMaxAgeMs;
        this.maxSessionsPerPeer = maxSessionsPerPeer;
        this.sessionIdleMs = sessionIdleMs;
        this.extensions = Objects.requireNonNull(extensions, "extensions");
        this.actsOn = extensions.actsOn().stream().sorted().toList();
    }

    /**
     * Opens a session for the peer {@code peerIssuer}, {@code peerSvc}, evicting that peer's least recently used
     * one if it already holds its cap, and returns the signed reply. The caller has already checked
     * {@link Sessions#opensSession}. It throws {@link IllegalArgumentException}, with every session left as it was,
     * when the request opens no session, when the peer has no issuer or no name (so no session is ever kept under
     * a missing one), or when the id is already in use, which would take a repeated server nonce.
     *
     * <p>The peer is the one the transport authenticated, never one the request names, so that no client can open
     * a session as another; {@link HttpSessions#serve} takes it from the client certificate.
     */
    SessionReply open(SessionRequest req, String peerIssuer, String peerSvc) {
        if (peerIssuer == null || peerIssuer.isEmpty() || peerSvc == null || peerSvc.isEmpty()) {
            throw new IllegalArgumentException("a session is opened only for a peer with an issuer and a name");
        }
        String serverNonce = Sessions.newNonce();
        String sess = Sessions.deriveSessionId(req.clientRoot() == null ? null : req.clientRoot().sig(),
                ownRoot.sig(), req.nonce(), serverNonce, req.clientPolicyKey(), req.clientKeyring());
        if (sess == null) {
            throw new IllegalArgumentException("request does not open a session");
        }
        Verifier verifier = null;
        // Judged now: client material past its window, or this side's own once it has expired, opens an unsafe
        // session.
        if (Sessions.status(req, ownRoot, ownKeyring, ownPolicyPublic, pinnedClientKeys, clock.getAsLong())
                .equals("attested")) {
            try {
                // The client's keyring whole, its window included, so its signature is checked over its window. A
                // session pins its client's one keyring and one root.
                verifier = new Verifier(VerifierConfig.pinned(List.of(req.clientKeyringFile()),
                        List.of(req.clientRoot()), req.clientPolicyKey(), clock.getAsLong(), clientOrigins, sess,
                        nonces, clock, callMaxAgeMs, runMaxAgeMs, extensions));
            } catch (IllegalArgumentException e) {
                verifier = null;
            }
        }
        boolean attested = verifier != null;
        if (!attested) {
            logOwnLapse();
        }
        add(new PeerKey(peerIssuer, peerSvc), new Session(sess, attested, verifier));
        TRACE.info("PAZTPORT_TRACE session peer={} status={}", LogSafe.of(peerSvc), attested ? "attested" : "unsafe");
        // The entry-key form: the status above is this side's own decision, and the entry key signs it.
        return Sessions.signReply(new SessionReply(ownRoot, ownPolicyKey, ownKeyring.services(), ownKeyring.sig(),
                ownKeyring.notAfter(), ownReplyCert, serverNonce, sess, attested ? "attested" : "unsafe",
                attested ? List.of() : unsafeDisabled, actsOn, null), ownServiceKey);
    }

    /**
     * Says, once, that this side's own root or keyring has expired, which is why every session it opens is unsafe
     * from now on: the operator would otherwise see only callers degraded and no cause. The line is logged by the
     * first handshake to find it so, whatever else was wrong with that handshake, and is silent for the others.
     */
    private void logOwnLapse() {
        long now = clock.getAsLong();
        boolean rootLapsed = !ownRoot.isCurrent(now);
        boolean keyringLapsed = !ownKeyring.isCurrent(now);
        if ((rootLapsed || keyringLapsed) && ownLapseLogged.compareAndSet(false, true)) {
            LOG.warn("this partner's own {} has expired, so every session it opens is unsafe until it is re-signed "
                    + "with the policy tool and the service restarted",
                    rootLapsed && keyringLapsed ? "root and keyring" : rootLapsed ? "root" : "keyring");
        }
    }

    /**
     * Keeps {@code session} for {@code peer}: drops every expired session, refuses an id already in use, then adds
     * it and evicts the peer's least recently used sessions down to the cap. All of it under the lock, so the cap
     * holds however many handshakes one peer runs at once.
     */
    private void add(PeerKey peer, Session session) {
        lock.lock();
        try {
            long now = clock.getAsLong();
            dropExpired(now);
            if (byId.containsKey(session.sess())) {
                throw new IllegalArgumentException("session id already in use");
            }
            Entry entry = new Entry(peer, session, now);
            byId.put(session.sess(), entry);
            LinkedHashMap<String, Entry> own = byPeer.computeIfAbsent(peer, k -> new LinkedHashMap<>(16, 0.75f, true));
            own.put(session.sess(), entry);
            Iterator<Entry> oldest = own.values().iterator();
            while (own.size() > maxSessionsPerPeer) {
                byId.remove(oldest.next().session.sess());
                oldest.remove();
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * The session {@code sess} when it is live and was opened by exactly this peer, the same issuer and name, else
     * null: another peer's, one under the same name from another issuer (told apart by its distinguished name), an
     * evicted, expired or unknown id, or a peer with no certificate, issuer or name. A session found is used, so its
     * idle period starts again: a lookup keeps a session alive as a call in it would, so only the partner's receiver
     * ({@link PartnerReceiver}) looks one up for a call.
     */
    Session find(String peerIssuer, String peerSvc, String sess) {
        if (peerIssuer == null || peerIssuer.isEmpty() || peerSvc == null || peerSvc.isEmpty() || sess == null) {
            return null;
        }
        lock.lock();
        try {
            Entry entry = byId.get(sess);
            if (entry == null || !entry.peer.equals(new PeerKey(peerIssuer, peerSvc))) {
                return null;
            }
            long now = clock.getAsLong();
            if (expired(entry, now)) {
                remove(entry);
                return null;
            }
            entry.lastUsedMs = now;
            byPeer.get(entry.peer).get(sess); // marks it most recently used
            return entry.session;
        } finally {
            lock.unlock();
        }
    }

    private boolean expired(Entry entry, long now) {
        return now - entry.lastUsedMs >= sessionIdleMs;
    }

    /** Drops every expired session, and every peer left with none; under the lock. */
    private void dropExpired(long now) {
        Iterator<LinkedHashMap<String, Entry>> peers = byPeer.values().iterator();
        while (peers.hasNext()) {
            LinkedHashMap<String, Entry> own = peers.next();
            Iterator<Entry> sessions = own.values().iterator();
            while (sessions.hasNext()) {
                Entry e = sessions.next();
                if (expired(e, now)) {
                    byId.remove(e.session.sess());
                    sessions.remove();
                }
            }
            if (own.isEmpty()) {
                peers.remove();
            }
        }
    }

    /** Forgets one session, and its peer when it was the last; under the lock. */
    private void remove(Entry entry) {
        byId.remove(entry.session.sess());
        LinkedHashMap<String, Entry> own = byPeer.get(entry.peer);
        own.remove(entry.session.sess());
        if (own.isEmpty()) {
            byPeer.remove(entry.peer);
        }
    }

    /** The endpoints refused in an unsafe session, as the reply lists them. */
    List<String> unsafeDisabled() {
        return unsafeDisabled;
    }

    /**
     * The rule over the endpoints refused in an unsafe session: the same list the replies name, so that what
     * a client is told it may not do and what is refused are one list.
     */
    public UnsafeEndpoints unsafeEndpoints() {
        return new UnsafeEndpoints(unsafeDisabled);
    }

    /** A registry to build; see {@link Builder}. */
    public static Builder builder() {
        return new Builder();
    }

    /** What {@link Builder#build} found wrong with a partner's own material, in the order it checks. */
    public enum Fault {
        /**
         * The pinned policy key is not a key text, or is one this SDK cannot use: it is in a signature suite the SDK
         * does not implement, or its bytes are not a key of its suite. Nothing verifies under such a pin.
         */
        POLICY_KEY_UNUSABLE,
        /** The keyring or the root does not verify under the pin, or has expired. */
        OWN_MATERIAL,
        /** The keyring holds no key for the entry service. */
        NO_ENTRY_KEY,
        /** The service key is not the one the keyring holds for the entry service. */
        KEY_MISMATCH,
        /** The reply certificate does not verify under the pin. */
        CERT_UNVERIFIED,
        /** The reply certificate is for another service. */
        CERT_WRONG_SERVICE,
        /** The reply certificate is for another key. */
        CERT_WRONG_KEY,
        /** The reply certificate's {@code notAfter} has passed. */
        CERT_EXPIRED
    }

    /**
     * A partner that would sign replies no client could accept, refused at startup. It names the {@link Fault} so
     * that a framework can word it in its own settings' terms; it carries no key material.
     */
    public static final class InvalidMaterial extends IllegalArgumentException {

        private final Fault fault;

        InvalidMaterial(Fault fault) {
            super("the partner's own material is unusable: " + fault);
            this.fault = fault;
        }

        public Fault fault() {
            return fault;
        }
    }

    /**
     * Builds a registry once its material is checked. The partner's own material is required, as are at least one
     * pinned client policy key and one client origin; the rest have defaults: no endpoints switched off in unsafe
     * sessions, {@link #DEFAULT_MAX_SESSIONS_PER_PEER}, {@link #DEFAULT_SESSION_IDLE_MS}, the system clock, a run
     * age equal to the call age, a replay cache that remembers for {@link VerifierConfig#nonceTtlFor}, and
     * {@link ExtensionSettings#NONE}.
     */
    public static final class Builder {

        private SignedRoot ownRoot;
        private KeyringFile ownKeyring;
        private String ownPolicyKey;
        private String ownService;
        private SigningKey ownServiceKey;
        private ReplyCert ownReplyCert;
        private Set<String> pinnedClientKeys = Set.of();
        private Set<String> clientOrigins = Set.of();
        private List<String> unsafeDisabled = List.of();
        private NonceCache nonces;
        private LongSupplier clock = System::currentTimeMillis;
        private long callMaxAgeMs;
        private Long runMaxAgeMs;
        private int maxSessionsPerPeer = DEFAULT_MAX_SESSIONS_PER_PEER;
        private long sessionIdleMs = DEFAULT_SESSION_IDLE_MS;
        private ExtensionSettings extensions = ExtensionSettings.NONE;

        private Builder() {
        }

        /** This side's root, which its replies carry. */
        public Builder ownRoot(SignedRoot root) {
            this.ownRoot = root;
            return this;
        }

        /** This side's keyring, which must hold the entry service's key. */
        public Builder ownKeyring(KeyringFile keyring) {
            this.ownKeyring = keyring;
            return this;
        }

        /** This side's pinned policy key, a key text: the keyring, the root and the certificate verify under it. */
        public Builder ownPolicyKey(String pin) {
            this.ownPolicyKey = pin;
            return this;
        }

        /** This side's entry service, whose key signs the replies. */
        public Builder ownService(String service) {
            this.ownService = service;
            return this;
        }

        /** The entry service's private key. */
        public Builder ownServiceKey(SigningKey key) {
            this.ownServiceKey = key;
            return this;
        }

        /** The policy key's certificate for the entry service's key. */
        public Builder ownReplyCert(ReplyCert cert) {
            this.ownReplyCert = cert;
            return this;
        }

        /**
         * The policy keys, each a key text, of each organisation whose sessions may be attested, in the set's own
         * order, by which {@link #build} names one it refuses or warns of.
         */
        public Builder pinnedClientKeys(Set<String> keys) {
            this.pinnedClientKeys = new LinkedHashSet<>(keys);
            return this;
        }

        /** The services allowed to start a chain in a client's attested session. */
        public Builder clientOrigins(Set<String> origins) {
            this.clientOrigins = Set.copyOf(origins);
            return this;
        }

        /** What an unsafe session may not do, as {@code <METHOD> <path pattern>}; the reply tells the client. */
        public Builder unsafeDisabled(List<String> endpoints) {
            this.unsafeDisabled = List.copyOf(endpoints);
            return this;
        }

        /** The replay cache every session verifier shares. */
        public Builder nonces(NonceCache nonces) {
            this.nonces = nonces;
            return this;
        }

        /**
         * The time in milliseconds since the epoch: the material is judged by it here, and the sessions and their
         * calls from then on.
         */
        public Builder clock(LongSupplier clock) {
            this.clock = clock;
            return this;
        }

        /** The call freshness window, in milliseconds. */
        public Builder callMaxAgeMs(long ms) {
            this.callMaxAgeMs = ms;
            return this;
        }

        /** The run's lifetime, in milliseconds; the call window unless set. */
        public Builder runMaxAgeMs(long ms) {
            this.runMaxAgeMs = ms;
            return this;
        }

        /** How many sessions one peer may hold at once; at least 1. */
        public Builder maxSessionsPerPeer(int max) {
            this.maxSessionsPerPeer = max;
            return this;
        }

        /** How long a session no call has used is kept, in milliseconds; positive. */
        public Builder sessionIdleMs(long ms) {
            this.sessionIdleMs = ms;
            return this;
        }

        /**
         * The extensions this side acts on and the names its session verifiers carry, built and checked by
         * {@link ExtensionSettings#of}; every reply lists the extensions it acts on. {@link ExtensionSettings#NONE}
         * unless set.
         */
        public Builder extensions(ExtensionSettings extensions) {
            this.extensions = Objects.requireNonNull(extensions, "extensions");
            return this;
        }

        /**
         * The registry, once this side's material is fit to sign replies: in this order, its keyring and root verify
         * under its pin and are current; the keyring holds the entry service; that entry is the service key; the
         * reply certificate verifies under the pin, names that service and that key, and has not expired by the
         * clock. Each would otherwise sign replies no client could accept, so each is an {@link InvalidMaterial}
         * naming its {@link Fault}. A certificate that expires later is not caught here: replies then fail at the
         * client, which falls back to an unsafe session. The partner's own keyring and root are the other case: once
         * either expires, the registry opens only unsafe sessions.
         *
         * @throws NullPointerException if any of this side's material is missing
         * @throws IllegalArgumentException if no client key is pinned, a pinned client key is not a key text or is
         *     in a suite this SDK implements with bytes that are not a public key of it, no client origin is
         *     allowed, or the session cap or idle period is not positive
         */
        public PartnerSessions build() {
            Objects.requireNonNull(ownRoot, "ownRoot");
            Objects.requireNonNull(ownKeyring, "ownKeyring");
            Objects.requireNonNull(ownPolicyKey, "ownPolicyKey");
            Objects.requireNonNull(ownService, "ownService");
            Objects.requireNonNull(ownServiceKey, "ownServiceKey");
            Objects.requireNonNull(ownReplyCert, "ownReplyCert");
            Objects.requireNonNull(clock, "clock");
            if (pinnedClientKeys.isEmpty()) {
                throw new IllegalArgumentException("no client policy key is pinned, so no session could be attested");
            }
            requireClientPins(pinnedClientKeys);
            if (clientOrigins.isEmpty()) {
                throw new IllegalArgumentException("no client origin is allowed, so no call could verify");
            }
            if (!VerifyKey.isKeyText(ownPolicyKey) || !VerifyKey.parse(ownPolicyKey).usable()) {
                throw new InvalidMaterial(Fault.POLICY_KEY_UNUSABLE);
            }
            long now = clock.getAsLong();
            if (!OwnMaterial.check(ownKeyring, ownRoot, ownPolicyKey, now).isEmpty()) {
                throw new InvalidMaterial(Fault.OWN_MATERIAL);
            }
            String entryKey = ownKeyring.services().get(ownService);
            if (entryKey == null) {
                throw new InvalidMaterial(Fault.NO_ENTRY_KEY);
            }
            if (!belongsTo(ownServiceKey, entryKey)) {
                throw new InvalidMaterial(Fault.KEY_MISMATCH);
            }
            if (!ownReplyCert.verifies(ownPolicyKey)) {
                throw new InvalidMaterial(Fault.CERT_UNVERIFIED);
            }
            if (!ownReplyCert.svc().equals(ownService)) {
                throw new InvalidMaterial(Fault.CERT_WRONG_SERVICE);
            }
            if (!ownReplyCert.key().equals(entryKey)) {
                throw new InvalidMaterial(Fault.CERT_WRONG_KEY);
            }
            if (now > ownReplyCert.notAfter()) {
                throw new InvalidMaterial(Fault.CERT_EXPIRED);
            }
            long run = runMaxAgeMs != null ? runMaxAgeMs : callMaxAgeMs;
            NonceCache cache = nonces != null
                    ? nonces : new InMemoryNonceCache(VerifierConfig.nonceTtlFor(callMaxAgeMs, run));
            return new PartnerSessions(ownRoot, ownKeyring, ownPolicyKey, ownService, ownServiceKey, ownReplyCert,
                    pinnedClientKeys, clientOrigins, unsafeDisabled, cache, clock, callMaxAgeMs,
                    run, maxSessionsPerPeer, sessionIdleMs, extensions);
        }

        /**
         * Judges each pinned client policy key, naming it by its place among them and never by its text. One that is
         * not a key text, or that is in a suite this SDK implements with bytes that are not a public key of it (a
         * private key's text, say), is a mistake no session could be attested under, and is refused. One in a suite
         * this SDK does not implement is kept, since a partner may pin a client's newer key while a suite is rolled
         * out: nothing verifies under it, so sessions under it open unsafe, and one warning says so here.
         */
        private static void requireClientPins(Set<String> pins) {
            int place = 0;
            for (String pin : pins) {
                place++;
                String name = "pinned client policy key " + place + " of " + pins.size();
                if (!VerifyKey.isKeyText(pin)) {
                    throw new MalformedKeyTextException(name + " is not a key text (<suite>.<base64url>)");
                }
                VerifyKey key = VerifyKey.parse(pin);
                if (key.usable()) {
                    continue;
                }
                if (key.suite().equals(VerifyKey.ED25519)) {
                    throw new IllegalArgumentException(name + " is in the suite " + key.suite()
                            + " and its bytes are not a public key of it");
                }
                LOG.warn("{} is in the signature suite {}, which this SDK does not implement: nothing verifies under"
                        + " it, so every session under it opens unsafe", name, key.suite());
            }
        }

        /**
         * Whether {@code key} is the private half of {@code publicKey}, a key text: its own public key has that
         * text, suite included. Keys are compared as text.
         */
        private static boolean belongsTo(SigningKey key, String publicKey) {
            return key.verifyKey().text().equals(publicKey);
        }
    }
}
