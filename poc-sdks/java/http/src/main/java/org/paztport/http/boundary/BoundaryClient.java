// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http.boundary;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;
import org.paztport.core.crypto.MalformedKeyTextException;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.influence.BoundaryInfluence;
import org.paztport.core.influence.Influence;
import org.paztport.core.influence.InfluenceClass;
import org.paztport.core.influence.InfluenceEntry;
import org.paztport.core.influence.RequestInfluence;
import org.paztport.core.internal.JsonFields;
import org.paztport.core.internal.JsonReader;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.ProofBundle;
import org.paztport.core.policy.Routes;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCheck;
import org.paztport.core.session.Requirement;
import org.paztport.core.session.SessionReply;
import org.paztport.core.session.SessionRequest;
import org.paztport.core.session.Sessions;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.stamp.Stamper;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.HandOver;
import org.paztport.core.verify.ReasonCode;
import org.paztport.http.HttpSessions;
import org.paztport.http.RequestContext;
import org.paztport.http.internal.LogSafe;
import org.paztport.http.internal.WholeExchange;
import org.paztport.http.wire.HttpWire;
import org.paztport.http.wire.PaztportHeaders;
import org.paztport.http.wire.RequestBinding;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The egress: the one way a request leaves this organisation for a partner. The partner must not see the internal
 * chain, which is the map the protocol keeps private, so this sends one boundary stamp instead, signed with this
 * service's key over the request it sends, in a session opened with the partner.
 *
 * <p>The boundary stamp vouches for the request that led to it, so it is signed only over a chain that passed the
 * full live order at this hop: {@link RequestContext#verifiedChain()}, which only a receiver's result sets, and only
 * from the result that decides attestation. With no request scope, or with no verified chain (an origin, a hop
 * that is off, a chain that failed in audit, a hop with no verifier), {@link #post} throws before anything is sent,
 * the handshake included, so a request this service never accepted cannot even make it open a session.
 *
 * <p>The session is opened on the first call and shared by every call after it. The partner adds a session for
 * each handshake and replaces none, but it keeps only so many per peer and evicts the least recently used, so this
 * side opens one only when it needs one: concurrent first calls wait for the one handshake in flight rather than
 * each opening their own. The partner's reply is checked against its pinned policy key. A reply that is genuine
 * gives an attested or an unsafe session, as it says. Anything else (a reply this side cannot use, an HTTP error,
 * no answer) gives it no session it can stamp in, though the partner may have opened one, which it leaves to
 * expire there: the request is sent again with no root and a fresh nonce, which asks for an unsafe session, and
 * its {@code sess} is taken as unsafe whatever the reply says. That failure
 * may be passing (a partner restarting, a network blip), so a session from the replacement is kept for at most
 * {@link #FALLBACK_PERIOD}, and the first call after it tries the full handshake again; a genuine unsafe reply to
 * the full handshake is the partner's answer (it has not pinned this organisation), so that session is kept.
 *
 * <p>The egress may require extensions of the partner ({@link Builder#requires}), as a client does
 * (sessions.md, A client that requires extensions): the handshake's reply is checked against the requirement, and
 * {@link Requirement#callsAfter} decides whether a call is made in the session and what each call's boundary block
 * requires. A genuine attested reply that does not list a required name is not followed by the replacement, since
 * the reply was sound. Where no call may be made, after such a reply or in an unsafe session, {@link #post} throws
 * {@link RequirementUnmetException} with at most the handshake sent; no call uses that session, so it goes at the
 * end of its idle period and the next call after that asks the partner again.
 *
 * <p>A handshake holds every first caller, so it has its own timeout, {@link #HANDSHAKE_TIMEOUT}; each call has
 * the read timeout this is built with ({@link #DEFAULT_READ_TIMEOUT} unless set), so that a partner that takes a
 * call and never answers cannot hold the calling thread for ever. Each bounds the whole
 * exchange, the body included, on every JDK ({@link WholeExchange#send}), since the partner is another
 * organisation: one that sends its headers and then stops is cut off too. A handshake past its timeout counts as no
 * answer (above). A call past its timeout is cancelled and {@link #post} throws, as for any call that fails; the
 * session is kept, since the partner may have taken the call in it, and the call is not retried.
 *
 * <p>The partner also forgets a session no call has used for its idle period, and a refused call is not retried
 * (below), so a session left idle at the partner would fail the next call. So this side drops a session, attested
 * or not, once no call has used it for its own idle period, which should be below the partner's, and the next call
 * opens a new one; a replacement's session goes at the end of its period or when idle, whichever comes first.
 *
 * <p>In an attested session a call carries the boundary stamp, the proof for {@code <this service>/<partner>}, and
 * the boundary chain's one block, the stamp's own, in {@code X-Path-Extensions}. The block names influence only
 * where this egress acts on it and every stamp of the internal chain it verified names it (influence.md, Blinded
 * influence): the partner sees one stamp, so its own every-stamp rule cannot see a silent internal hop, and a block
 * that leaves the name out has the partner refuse a guarded write as a service inside the mesh would. Where it names
 * influence, its items are the request's influence, what was handed on and what this service added, in the blinded
 * form of {@link BoundaryInfluence#reduce}: one entry per class and owner, its {@code src}
 * {@code boundary:<this service>} and its {@code h} a salted commitment to the originals of its group, so the partner
 * can apply the owner-aware rule without learning the internal sources or confirming a guess at the content; with no
 * influence held there are none. The salts come from this service's boundary key, the rid, the partner and the group,
 * not from the service's name, so a boundary key belongs to one egress service and is never shared with another; its
 * replicas share it. In an unsafe session a call carries only the session id: the partner would not verify a stamp,
 * and the owners in any influence are private, so no block is sent.
 *
 * <p>The {@link BoundaryListener}, if there is one, is given the originals and the list sent before a request whose
 * boundary block names influence goes, so this organisation can keep what it needs to open any entry it sent with
 * {@link #opening}; a block that names nothing sends no entries, so it is not called then. If it throws, the call
 * stops there and nothing of the request is sent. Nothing about the originals, their owners or the hashes is logged.
 *
 * <p>The partner does not attest what it answers, so every reply is recorded as one {@code local-untrusted} entry,
 * as any unattested response is, and this request's own response is labelled {@code local-untrusted}: a handler
 * that relays the partner's answer would otherwise have it attested with no labels, and its caller would take
 * the partner's words as clean. A {@code 403 SESSION_UNKNOWN} means the partner no longer knows the session (it
 * expired there, newer sessions of this peer's evicted it, or the partner restarted), so it is dropped and the next
 * call opens a new one; the refused call is not retried, since it may have changed something. A
 * {@code 403 POLICY_EXPIRED} means this side's root or keyring, as the handshake presented them, has passed its
 * {@code notAfter}, and the partner refuses every call in that session from then on, so it is dropped too: the next
 * call's handshake gives an unsafe session, which is what this side then has until its files are renewed and it is
 * restarted. Its own lapse is logged once, the first time a handshake or such a refusal finds it.
 *
 * <p>Each handshake logs one {@code PAZTPORT_TRACE session} line and each call one {@code PAZTPORT_TRACE boundary}
 * line. It owns the JDK client it is built with, which presents this service's certificate to the partner and
 * trusts the partner's CA, and shuts it down when it is closed.
 */
public final class BoundaryClient implements AutoCloseable {

    /** The message every refusal by the guard carries. */
    static final String NO_VERIFIED_CHAIN = "no verified chain: nothing is signed at the boundary";

    /** The message of {@link RequirementUnmetException}: a call not made for this egress's requirement. */
    static final String REQUIREMENT_UNMET =
            "the session with the partner does not meet this egress's requirement: no call is made";

    /** Long enough for a handshake on a loaded partner, short enough that a silent one does not hold every caller. */
    static final Duration HANDSHAKE_TIMEOUT = Duration.ofSeconds(10);

    /**
     * How long a session from the replacement is kept: short enough that a passing failure does not leave the calls
     * unsafe for long, long enough that a partner that stays down is not asked for two handshakes on every call.
     */
    static final Duration FALLBACK_PERIOD = Duration.ofSeconds(30);

    /**
     * Each call's read timeout unless one is given: far beyond any answer a working partner gives, so it ends only
     * calls that would otherwise wait for ever.
     */
    public static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(30);

    private static final Logger TRACE = LoggerFactory.getLogger("PAZTPORT_TRACE");
    private static final Logger LOG = LoggerFactory.getLogger(BoundaryClient.class);
    /** What a session id must look like before it goes in a header: base64url, as every derived id is. */
    private static final Pattern SESSION_ID = Pattern.compile("[A-Za-z0-9_-]{1,128}");

    /**
     * A session with the partner: its id, whether calls in it are stamped, whether it came from the replacement,
     * whether calls are made in it and what each one's block requires, when it was opened and when a call last took
     * it, both by the clock that ages sessions.
     */
    private record Session(String sess, boolean attested, boolean fallback, Requirement.Calls calls, long openedAt,
            AtomicLong lastUsed) {

        Session(String sess, boolean attested, boolean fallback, Requirement.Calls calls, long now) {
            this(sess, attested, fallback, calls, now, new AtomicLong(now));
        }
    }

    /** The partner's answer: its status and body, and whether the call went out in an attested session. */
    public record Response(int status, byte[] body, boolean attested) {
    }

    private final Stamper stamper;
    private final ProofBundle bundle;
    private final SignedRoot ownRoot;
    private final KeyringFile ownKeyring;
    private final String ownPolicyKey;
    private final String partner;
    private final URI partnerUrl;
    private final String pinnedPartnerKey;
    private final byte[] blindingKey;
    private final BoundaryListener listener;
    /** What this egress acts on: the boundary block names influence only where it acts on it. */
    private final ExtensionSettings extensions;
    private final Requirement requirement;
    private final HttpClient http;
    private final Duration readTimeout;
    private final AtomicReference<Session> session = new AtomicReference<>();
    private final AtomicBoolean ownLapseLogged = new AtomicBoolean();
    private final Object handshake = new Object();
    private final LongSupplier nanos;
    private final LongSupplier millis;
    private final long sessionIdleNanos;
    private final Duration handshakeTimeout;

    /** A client with the settings {@link Builder#build} has checked. */
    private BoundaryClient(Builder b) {
        this.stamper = b.stamper;
        this.bundle = b.bundle;
        this.ownRoot = b.ownRoot;
        this.ownKeyring = b.ownKeyring;
        this.ownPolicyKey = b.ownPolicyKey;
        this.partner = b.partner;
        this.partnerUrl = b.partnerUrl;
        this.pinnedPartnerKey = b.pinnedPartnerKey;
        this.blindingKey = b.blindingKey.clone();
        this.listener = b.listener;
        this.extensions = b.extensions;
        this.requirement = b.requirement;
        this.http = b.http;
        this.readTimeout = b.readTimeout;
        this.nanos = b.nanos;
        this.millis = b.millis;
        this.sessionIdleNanos = TimeUnit.MILLISECONDS.toNanos(b.sessionIdleMs);
        this.handshakeTimeout = b.handshakeTimeout;
    }

    /** A client to build; see {@link Builder}. */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * POSTs {@code json} to {@code path} at the partner, in the session, opening it first if there is none. In an
     * attested session the influence is reduced where the block names it, the block encoded, the boundary stamp
     * signed over it, and the listener told, in that order, before the request is sent: a call whose block passes
     * the wire limit, or that cannot be signed, is never recorded. Only a call that is sent marks the session used,
     * so one refused here does not keep it past its idle period.
     *
     * @param path the raw path, and {@code ?} and the raw query if any, exactly as it is to go on the wire
     * @throws IllegalStateException with nothing sent, when this request's chain did not verify at this hop or
     *     there is no request scope; or when no session could be opened
     * @throws RequirementUnmetException with at most the handshake sent, when the session does not meet this egress's
     *     requirement, so no call is made in it; it must not be retried against this session
     * @throws IllegalArgumentException with nothing sent, when {@code path} would leave the partner's origin or
     *     would not be sent as given; with at most the handshake sent, when the block of an attested call would pass
     *     the wire limit
     * @throws UncheckedIOException when the call itself fails, or has no whole answer within the read timeout (its
     *     cause then an {@link java.net.http.HttpTimeoutException})
     * @throws RuntimeException whatever the listener throws, with the request not sent; and whatever the stamper
     *     throws when it cannot sign, with the listener not told. A partner or egress service that is not a route
     *     node never gets this far: {@link Builder#build} refuses it
     */
    public Response post(String path, byte[] json) {
        // The guard, before anything else: nothing is signed, or sent, on the strength of a chain not verified here.
        List<Stamp> verified = RequestContext.isOpen() ? RequestContext.verifiedChain() : null;
        if (verified == null || verified.isEmpty()) {
            throw new IllegalStateException(NO_VERIFIED_CHAIN);
        }
        Objects.requireNonNull(json, "json");
        URI target = target(path);
        String bind = RequestBinding.compute("POST", path, json);

        Session current = session();
        if (!current.calls().calls()) {
            throw new RequirementUnmetException();
        }
        HttpRequest.Builder request = HttpRequest.newBuilder(target)
                .header("Content-Type", "application/json")
                .header(PaztportHeaders.SESSION, current.sess())
                .timeout(readTimeout)
                .POST(HttpRequest.BodyPublishers.ofByteArray(json));
        // The entries the boundary block carries, which the trace line names.
        List<InfluenceEntry> sent = List.of();
        String rid = verified.get(0).rid();
        if (current.attested()) {
            List<String> requires = current.calls().requires();
            List<InfluenceEntry> held = held();
            Block block;
            if (held == null) {
                block = Block.of(Map.of(), requires);
            } else {
                sent = List.copyOf(BoundaryInfluence.reduce(held, blindingKey, rid, partner, stamper.svc()));
                block = Influence.block(sent, requires);
            }
            // The blocks token is made first, as HttpCaller makes it. The block was held to the wire limit when it was
            // built, above, so nothing from here on fails for its size.
            String blocks = HttpWire.encodeBlocks(List.of(block));
            // Signed next, so a call that can't be signed is never sent and never recorded.
            Stamper.Stamped stamped = stamper.boundary(verified, current.sess(), partner, bind, block, bundle);
            if (held != null && listener != null) {
                // Before anything of the request goes: if this organisation can't keep the originals, nothing is sent.
                listener.sent(rid, partner, List.copyOf(Influence.normalise(held)), sent);
            }
            request.header(PaztportHeaders.CHAIN, HttpWire.encodeChain(stamped.chain()));
            if (stamped.proof() != null) {
                request.header(PaztportHeaders.PROOF, HttpWire.encodeProof(stamped.proof()));
            }
            request.header(PaztportHeaders.EXTENSIONS, blocks);
        }

        // Only now does the call go, so only now is the session used: a call refused before this sent the partner
        // nothing, and must not keep the session past the partner's idle period. A send that fails may still have
        // gone, so it counts.
        used(current);
        HttpResponse<byte[]> response;
        try {
            response = send(request.build());
        } catch (IOException e) {
            throw new UncheckedIOException("the call to " + partner + " failed", e);
        }
        int status = response.statusCode();
        byte[] body = response.body() == null ? new byte[0] : response.body();
        // The partner does not attest its answers, so what it says counts as untrusted content.
        RequestContext.addInfluence(new InfluenceEntry(InfluenceClass.LOCAL_UNTRUSTED, "http:" + partner,
                HttpWire.resultHash(status, body), null, null));
        // And so does whatever this request answers, since a handler may relay it; the guard ensured a scope.
        RequestContext.label(InfluenceClass.LOCAL_UNTRUSTED, null);
        String reason = status == 403 ? reason(body) : null;
        if (ReasonCode.SESSION_UNKNOWN.name().equals(reason) || ReasonCode.POLICY_EXPIRED.name().equals(reason)) {
            // Only the session this call used: one a concurrent call has opened since is left alone.
            session.compareAndSet(current, null);
        }
        if (ReasonCode.POLICY_EXPIRED.name().equals(reason)) {
            logOwnLapse();
        }
        if (TRACE.isInfoEnabled()) {
            TRACE.info(boundaryLine(rid, partner, current.attested(), status, sent));
        }
        return new Response(status, body, current.attested());
    }

    /**
     * The influence the boundary block carries, before it is blinded (influence.md, Blinded influence): where this
     * egress acts on influence and every stamp of the internal chain verified here names it, what the request holds,
     * the entries handed on and those this service added, in that order; otherwise null, and the block names nothing.
     * The hand-over is the receiver's, verified only where the chain passed the live order here. An item that does
     * not read never gets this far, since the receiver refuses the request (influence.md, Entries); were one here,
     * the block would name nothing.
     */
    private List<InfluenceEntry> held() {
        HandOver handedOn = RequestContext.handedOn();
        if (!extensions.actsOn().contains(Influence.NAME) || handedOn == null || !handedOn.verified()) {
            return null;
        }
        // Null where the receiver does not act on influence: then nothing says what the stamps' blocks name.
        List<HandOver.StampItems> stamps = handedOn.under(Influence.NAME);
        if (stamps == null) {
            return null;
        }
        RequestInfluence read = Influence.readRequest(stamps);
        if (!read.reads() || !read.everyStampNames()) {
            return null;
        }
        List<InfluenceEntry> held = new ArrayList<>(read.entries());
        held.addAll(RequestContext.added());
        return held;
    }

    /**
     * What to reveal to open the entry this client sent for the group ({@code cls}, {@code owner}) of request
     * {@code rid}: the originals of that group, normalised, and the salt derived again from this client's key and
     * partner. Pass the originals the {@link BoundaryListener} was given for that call; any of another group are
     * left out. The opening opens the sent entry only if the originals are those committed to.
     *
     * @throws IllegalArgumentException when no original is in the group, so there is nothing to open
     */
    public BoundaryInfluence.Opening opening(String rid, InfluenceClass cls, String owner,
            List<InfluenceEntry> originals) {
        Objects.requireNonNull(rid, "rid");
        Objects.requireNonNull(cls, "cls");
        Objects.requireNonNull(originals, "originals");
        List<InfluenceEntry> group = Influence.normalise(originals.stream()
                .filter(e -> e.cls() == cls && Objects.equals(e.owner(), owner)).toList());
        if (group.isEmpty()) {
            throw new IllegalArgumentException("no original is in that group");
        }
        byte[] salt = BoundaryInfluence.salt(blindingKey, rid, partner, cls, owner);
        return new BoundaryInfluence.Opening(cls, owner, Base64Url.encode(salt), group);
    }

    /**
     * The partner URL with {@code path} on it, refused unless the request line will carry exactly {@code path}, so
     * the binding covers what the partner receives, and the call cannot be pointed at another host.
     */
    private URI target(String path) {
        Objects.requireNonNull(path, "path");
        if (!path.startsWith("/") || path.startsWith("//")) {
            throw new IllegalArgumentException("the path must start with a single '/'");
        }
        URI uri = URI.create(partnerUrl.getScheme() + "://" + partnerUrl.getRawAuthority() + path);
        String sent = uri.getRawQuery() == null ? uri.getRawPath() : uri.getRawPath() + "?" + uri.getRawQuery();
        if (!Objects.equals(uri.getRawAuthority(), partnerUrl.getRawAuthority()) || !path.equals(sent)) {
            throw new IllegalArgumentException("the path would not be sent as given");
        }
        return uri;
    }

    /**
     * The current session, opened if there is none or it has expired; one handshake at a time, and only when still
     * needed. It is not marked used here: {@link #post} marks it as its call goes. One in which no call may be made
     * is used by no call, so it expires at its idle period and the partner is asked again, which may by then meet the
     * requirement.
     */
    private Session session() {
        Session s = session.get();
        if (s == null || expired(s)) {
            synchronized (handshake) {
                s = session.get();
                if (s == null || expired(s)) {
                    s = open();
                    session.set(s);
                }
            }
        }
        return s;
    }

    /** Starts the session's idle period again; never moved back by a call that read the clock earlier. */
    private void used(Session s) {
        s.lastUsed().accumulateAndGet(nanos.getAsLong(), Math::max);
    }

    /** No call has used it for the idle period, or it is a replacement's that has had its period. */
    private boolean expired(Session s) {
        long now = nanos.getAsLong();
        return now - s.lastUsed().get() >= sessionIdleNanos
                || s.fallback() && now - s.openedAt() >= FALLBACK_PERIOD.toNanos();
    }

    /**
     * Opens a session: the full request, then, if its reply cannot be used, the replacement with no root, whose
     * session is kept only for {@link #FALLBACK_PERIOD}. A reply that fails only the requirement is sound, so it is
     * not replaced. Whether calls are made in the session is {@link Requirement#callsAfter}'s to say. Logs the first
     * reply's check ({@code -} when there was no reply to check) and the status the session ends with.
     */
    private Session open() {
        logOwnLapse();
        SessionRequest full = SessionRequest.of(ownRoot, ownPolicyKey, ownKeyring, Sessions.newNonce());
        ReplyCheck check = null;
        try {
            byte[] reply = handshake(full);
            check = Sessions.checkReply(reply, full, pinnedPartnerKey, partner, millis.getAsLong(), requirement);
            if (check == ReplyCheck.ATTESTED || check == ReplyCheck.UNSAFE || check == ReplyCheck.EXTENSION_REQUIRED) {
                // The check read the reply and derived the same id from both sides' inputs, so it is a real one;
                // step 5 runs only on an attested reply, so EXTENSION_REQUIRED's session is attested.
                SessionReply read = SessionReply.parse(reply);
                Session s = new Session(read.sess(), check != ReplyCheck.UNSAFE, false,
                        requirement.callsAfter(check, read.extensions()), nanos.getAsLong());
                trace(check.name(), s);
                return s;
            }
        } catch (IOException e) {
            // No usable answer: whatever the partner opened is left to expire, and the replacement is asked for.
        }
        SessionRequest replacement = SessionRequest.of(null, ownPolicyKey, ownKeyring, Sessions.newNonce());
        byte[] reply;
        try {
            reply = handshake(replacement);
        } catch (IOException e) {
            throw new IllegalStateException("no session could be opened with " + partner, e);
        }
        // Trusted either way, as unsafe: nothing is signed or carried in it, so only the id is taken from it.
        String sess = replacementSess(reply);
        if (sess == null || !SESSION_ID.matcher(sess).matches()) {
            throw new IllegalStateException("no session could be opened with " + partner);
        }
        // Unsafe, whatever the first reply's check was, or null where there was no reply to check.
        Session s = new Session(sess, false, true, requirement.callsAfter(check, List.of()), nanos.getAsLong());
        trace(check == null ? "-" : check.name(), s);
        return s;
    }

    /**
     * Sends one handshake and returns its reply's body, which the reply check reads as it arrived. Any status but
     * 200, and no whole answer within the timeout, is an {@link IOException}.
     */
    private byte[] handshake(SessionRequest req) throws IOException {
        byte[] body = req.toJson().getBytes(StandardCharsets.UTF_8);
        HttpResponse<byte[]> response = send(HttpRequest.newBuilder(
                        URI.create(partnerUrl.getScheme() + "://" + partnerUrl.getRawAuthority() + HttpSessions.PATH))
                .header("Content-Type", "application/json")
                .timeout(handshakeTimeout)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build());
        if (response.statusCode() != 200) {
            throw new IOException("the session handshake was answered " + response.statusCode());
        }
        return response.body();
    }

    /** The session id of the replacement's reply, read as any reply is, or null for a body that is not one. */
    private static String replacementSess(byte[] body) {
        try {
            return SessionReply.parse(body).sess();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Sends {@code request}, which has its timeout, and reads its whole answer within it. */
    private HttpResponse<byte[]> send(HttpRequest request) throws IOException {
        return WholeExchange.send(http, request, HttpResponse.BodyHandlers.ofByteArray());
    }

    /**
     * The {@code reason} of a refusal body, read from its wire bytes as {@code {"reason":"<code>"}} and nothing
     * more; null for any other body, which gives no reason.
     */
    private static String reason(byte[] body) {
        try {
            JsonValue.Obj o = JsonFields.object(JsonReader.wire(body));
            JsonFields.exactly(o, Set.of("reason"), Set.of());
            return JsonFields.string(o, "reason");
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Says, once, that this egress's own root or keyring has expired by its clock, which is why the partner refuses
     * its attested calls and judges its handshakes unsafe: the operator would otherwise see only refusals and unsafe
     * sessions and no cause. Checked by every handshake and every {@code POLICY_EXPIRED} refusal, and silent after the
     * first line; a refusal while both are still current by this clock (the two clocks disagree) logs nothing.
     */
    private void logOwnLapse() {
        long now = millis.getAsLong();
        boolean rootLapsed = !ownRoot.isCurrent(now);
        boolean keyringLapsed = !ownKeyring.isCurrent(now);
        if ((rootLapsed || keyringLapsed) && ownLapseLogged.compareAndSet(false, true)) {
            LOG.warn("this egress's own {} has expired, so the partner refuses its calls and opens only unsafe "
                    + "sessions until it is re-signed with the policy tool and the service restarted",
                    rootLapsed && keyringLapsed ? "root and keyring" : rootLapsed ? "root" : "keyring");
        }
    }

    private void trace(String check, Session s) {
        if (TRACE.isInfoEnabled()) {
            TRACE.info(String.format("PAZTPORT_TRACE session partner=%s check=%s status=%s", LogSafe.of(partner),
                    check, s.attested() ? "attested" : "unsafe"));
        }
    }

    /**
     * {@code PAZTPORT_TRACE boundary rid=… receiver=… session=attested|unsafe status=… classes=…|classes=-}.
     * The classes are those of the influence the call carried, so an unsafe session's are always {@code -}. The
     * rid comes from the request, so it goes through {@link LogSafe}, as do the receiver and the classes.
     */
    static String boundaryLine(String rid, String receiver, boolean attested, int status,
            List<InfluenceEntry> sent) {
        TreeSet<String> classes = new TreeSet<>();
        sent.forEach(e -> classes.add(e.cls().wire()));
        return String.format("PAZTPORT_TRACE boundary rid=%s receiver=%s session=%s status=%d classes=%s",
                rid.isEmpty() ? "-" : LogSafe.of(rid), LogSafe.of(receiver), attested ? "attested" : "unsafe",
                status, classes.isEmpty() ? "-" : LogSafe.of(String.join(",", classes)));
    }

    /** The read timeout each call has. */
    Duration readTimeout() {
        return readTimeout;
    }

    /**
     * Shuts the JDK client down, without waiting for the calls in flight, so a call with no answer cannot hold up
     * the application's shutdown; calls after this fail.
     */
    @Override
    public void close() {
        http.shutdown();
    }

    /** Why {@link Builder#build} refused a setting, for a caller that words the refusal in its own terms. */
    public enum Fault {
        /** The partner URL is not {@code https}. */
        NOT_HTTPS,
        /** The boundary key is not {@value BoundaryInfluence#KEY_LENGTH} bytes. */
        KEY_LENGTH,
        /** The read timeout is not positive. */
        READ_TIMEOUT,
        /** The partner's entry service is empty. */
        UNNAMED_PARTNER,
        /** The stamper names no service. */
        UNNAMED_EGRESS,
        /** The partner's entry service is not a route node, so no stamp for it could verify. */
        PARTNER_NOT_A_NODE,
        /** The stamper's service is not a route node, so no stamp of its could verify. */
        EGRESS_NOT_A_NODE,
        /** The session idle period is not positive. */
        IDLE_PERIOD,
        /** The partner URL has a path, a query or a fragment, or no authority. */
        NOT_AN_ORIGIN,
        /**
         * This side's policy key is not a key text, or is one this SDK cannot use: it is in a signature suite the
         * SDK does not implement, or its bytes are not a key of its suite.
         */
        POLICY_KEY_UNUSABLE,
        /** The pinned partner policy key is such a key: no reply of the partner's could verify under it. */
        PARTNER_KEY_UNUSABLE,
        /** This side's root or keyring does not verify under its policy key. */
        OWN_UNVERIFIED,
        /** This side's root or keyring has passed its {@code notAfter}. */
        OWN_EXPIRED
    }

    /**
     * Why this SDK cannot use {@code keyText} as a public key, to follow the name of the setting that holds it, or
     * null when it can: one message for each cause, none quoting the key. Text that is not a key text is most often a
     * key an earlier wire version wrote, and the message says so.
     */
    private static String unusableKey(String keyText) {
        if (!VerifyKey.isKeyText(keyText)) {
            return " is not a key text (<suite>.<base64url>): " + MalformedKeyTextException.EARLIER_WIRE_VERSION;
        }
        VerifyKey key = VerifyKey.parse(keyText);
        if (key.usable()) {
            return null;
        }
        return key.suite().equals(VerifyKey.ED25519)
                ? " is in the suite " + key.suite() + " and its bytes are not a public key of it"
                : " is in a signature suite this SDK does not implement, so nothing could be checked under it";
    }

    private static final String NODE_RULE =
            "non-empty, not \".\" or \"..\", and none of '/', '\\', '|' or a lone surrogate";

    private static boolean isRouteNode(String name) {
        try {
            Routes.requireValidNode(name);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** A setting {@link Builder#build} refused: its message says which, and {@link #fault} says why. */
    public static final class InvalidSetting extends IllegalArgumentException {

        private final Fault fault;

        InvalidSetting(Fault fault, String message) {
            super(message);
            this.fault = fault;
        }

        /** Why the setting was refused. */
        public Fault fault() {
            return fault;
        }
    }

    /**
     * Builds an egress client once its settings are checked. Everything is required but the listener (none unless
     * set), the extension settings ({@link ExtensionSettings#NONE} unless set), the requirement
     * ({@link Requirement#NONE} unless set), the read timeout ({@link #DEFAULT_READ_TIMEOUT} unless set) and the
     * clocks (the system's).
     */
    public static final class Builder {

        private Stamper stamper;
        private ProofBundle bundle;
        private SignedRoot ownRoot;
        private KeyringFile ownKeyring;
        private String ownPolicyKey;
        private String partner;
        private URI partnerUrl;
        private String pinnedPartnerKey;
        private byte[] blindingKey;
        private BoundaryListener listener;
        private ExtensionSettings extensions = ExtensionSettings.NONE;
        private Requirement requirement = Requirement.NONE;
        private HttpClient http;
        private Duration readTimeout = DEFAULT_READ_TIMEOUT;
        private long sessionIdleMs;
        private LongSupplier nanos = System::nanoTime;
        private LongSupplier millis = System::currentTimeMillis;
        private Duration handshakeTimeout = HANDSHAKE_TIMEOUT;

        private Builder() {
        }

        /** This service's stamper; the boundary stamp is signed with its key. */
        public Builder stamper(Stamper stamper) {
            this.stamper = stamper;
            return this;
        }

        /** This service's proofs, which must hold {@code <this service>/<partner>}. */
        public Builder bundle(ProofBundle bundle) {
            this.bundle = bundle;
            return this;
        }

        /** This organisation's signed root, sent in the handshake. */
        public Builder ownRoot(SignedRoot root) {
            this.ownRoot = root;
            return this;
        }

        /** This organisation's signed keyring, sent in the handshake. */
        public Builder ownKeyring(KeyringFile keyring) {
            this.ownKeyring = keyring;
            return this;
        }

        /** This organisation's policy public key, a key text, under which the root and keyring verify. */
        public Builder ownPolicyKey(String pin) {
            this.ownPolicyKey = pin;
            return this;
        }

        /** The partner's entry service, the boundary stamp's receiver. */
        public Builder partner(String entry) {
            this.partner = entry;
            return this;
        }

        /** The partner's base URL: a scheme and an authority, with no path. */
        public Builder partnerUrl(URI url) {
            this.partnerUrl = url;
            return this;
        }

        /** The partner's policy public key, a key text, pinned at onboarding. */
        public Builder pinnedPartnerKey(String pin) {
            this.pinnedPartnerKey = pin;
            return this;
        }

        /**
         * This egress service's boundary key, exactly {@value BoundaryInfluence#KEY_LENGTH} bytes, which never
         * leaves this organisation and is shared with no other service (its replicas excepted); copied when built.
         */
        public Builder blindingKey(byte[] key) {
            this.blindingKey = key;
            return this;
        }

        /**
         * Told the originals and the list sent before each call whose boundary block names influence; null for
         * none.
         */
        public Builder listener(BoundaryListener listener) {
            this.listener = listener;
            return this;
        }

        /**
         * The extensions this egress acts on and the names it carries, built and checked by
         * {@link ExtensionSettings#of}. The egress holds no verifier, so they are stated here.
         * {@link ExtensionSettings#NONE} unless set.
         */
        public Builder extensions(ExtensionSettings extensions) {
            this.extensions = Objects.requireNonNull(extensions, "extensions");
            return this;
        }

        /**
         * What this egress requires of the partner, built and checked by {@link Requirement#of}: the extensions it
         * must act on, and whether the egress goes on without them. It makes calls only in a session
         * {@link Requirement#callsAfter} allows, and each call's boundary block requires what that gives.
         * {@link Requirement#NONE} unless set.
         */
        public Builder requires(Requirement requirement) {
            this.requirement = Objects.requireNonNull(requirement, "requirement");
            return this;
        }

        /**
         * The JDK client every handshake and call goes out on: it presents this service's certificate to the
         * partner and trusts the partner's CA. The built client owns it from then on and shuts it down when closed.
         */
        public Builder http(HttpClient client) {
            this.http = client;
            return this;
        }

        /** Each call's bound on the whole exchange, the response's body included; positive. */
        public Builder readTimeout(Duration timeout) {
            this.readTimeout = timeout;
            return this;
        }

        /**
         * How long a session no call has used is kept, in milliseconds; positive, and below the partner's own idle
         * period.
         */
        public Builder sessionIdleMs(long ms) {
            this.sessionIdleMs = ms;
            return this;
        }

        /** The monotonic clock, in nanoseconds, that ages sessions; tests move it. */
        Builder nanos(LongSupplier nanos) {
            this.nanos = nanos;
            return this;
        }

        /**
         * The time of day, in milliseconds since the epoch, that this side's own root and keyring and the reply
         * certificates are judged by; tests move it.
         */
        Builder millis(LongSupplier millis) {
            this.millis = millis;
            return this;
        }

        /**
         * Each handshake's bound on the whole exchange, {@link #HANDSHAKE_TIMEOUT} unless set; tests shorten it, so
         * that a handshake with no answer is replaced without waiting the full period.
         */
        Builder handshakeTimeout(Duration timeout) {
            this.handshakeTimeout = timeout;
            return this;
        }

        /**
         * The client, once its settings are checked, in this order: the partner URL is {@code https}, since the calls
         * carry the boundary stamp and the influence's owners; the boundary key is
         * {@value BoundaryInfluence#KEY_LENGTH} bytes; the read timeout is positive; the partner and this service are
         * named; the idle period is positive; the partner URL is a scheme and an authority only; and this side's root
         * and keyring verify under its policy key and are current by the time of day. Each refusal is an
         * {@link InvalidSetting} naming its {@link Fault}.
         *
         * @throws NullPointerException if a required setting is missing
         * @throws InvalidSetting if a setting is refused
         */
        public BoundaryClient build() {
            Objects.requireNonNull(stamper, "stamper");
            Objects.requireNonNull(bundle, "bundle");
            Objects.requireNonNull(ownRoot, "ownRoot");
            Objects.requireNonNull(ownKeyring, "ownKeyring");
            Objects.requireNonNull(ownPolicyKey, "ownPolicyKey");
            Objects.requireNonNull(partner, "partner");
            Objects.requireNonNull(partnerUrl, "partnerUrl");
            Objects.requireNonNull(pinnedPartnerKey, "pinnedPartnerKey");
            // The calls carry the boundary stamp and the influence's owners, which must not cross in the clear.
            if (!"https".equalsIgnoreCase(partnerUrl.getScheme())) {
                throw new InvalidSetting(Fault.NOT_HTTPS, "the partner URL must be an https URL: " + partnerUrl);
            }
            // Refused rather than stretched or cut: every salt is keyed by it.
            if (blindingKey == null || blindingKey.length != BoundaryInfluence.KEY_LENGTH) {
                throw new InvalidSetting(Fault.KEY_LENGTH, "the boundary key must be " + BoundaryInfluence.KEY_LENGTH
                        + " bytes");
            }
            Objects.requireNonNull(http, "http");
            Objects.requireNonNull(readTimeout, "readTimeout");
            if (readTimeout.isNegative() || readTimeout.isZero()) {
                throw new InvalidSetting(Fault.READ_TIMEOUT, "the read timeout must be positive: " + readTimeout);
            }
            Objects.requireNonNull(nanos, "nanos");
            Objects.requireNonNull(millis, "millis");
            Objects.requireNonNull(handshakeTimeout, "handshakeTimeout");
            if (partner.isEmpty()) {
                throw new InvalidSetting(Fault.UNNAMED_PARTNER, "the partner's entry service must be named");
            }
            if (stamper.svc() == null || stamper.svc().isEmpty()) {
                throw new InvalidSetting(Fault.UNNAMED_EGRESS, "the egress service must be named");
            }
            // Every stamp names them, and no verifier could take a key or a route for a name that is not a node.
            if (!isRouteNode(partner)) {
                throw new InvalidSetting(Fault.PARTNER_NOT_A_NODE, "the partner's entry service must be a route node: "
                        + NODE_RULE);
            }
            if (!isRouteNode(stamper.svc())) {
                throw new InvalidSetting(Fault.EGRESS_NOT_A_NODE, "the egress service must be a route node: "
                        + NODE_RULE);
            }
            if (sessionIdleMs <= 0) {
                throw new InvalidSetting(Fault.IDLE_PERIOD, "the session idle period must be positive");
            }
            if (partnerUrl.getRawAuthority() == null
                    || !(partnerUrl.getRawPath() == null || partnerUrl.getRawPath().isEmpty()
                            || partnerUrl.getRawPath().equals("/"))
                    || partnerUrl.getRawQuery() != null || partnerUrl.getRawFragment() != null) {
                throw new InvalidSetting(Fault.NOT_AN_ORIGIN, "the partner URL must be a scheme and an authority only: "
                        + partnerUrl);
            }
            // Nothing verifies under a key that cannot be used, so neither pin is taken: the message names the
            // setting and never the key.
            String own = unusableKey(ownPolicyKey);
            if (own != null) {
                throw new InvalidSetting(Fault.POLICY_KEY_UNUSABLE, "the policy key (ownPolicyKey)" + own);
            }
            String partnerKey = unusableKey(pinnedPartnerKey);
            if (partnerKey != null) {
                throw new InvalidSetting(Fault.PARTNER_KEY_UNUSABLE,
                        "the pinned partner policy key (pinnedPartnerKey)" + partnerKey);
            }
            // A root or keyring the partner cannot verify could never open an attested session, so it fails here.
            if (!ownKeyring.verifies(ownPolicyKey) || !ownRoot.verify(VerifyKey.parse(ownPolicyKey))) {
                throw new InvalidSetting(Fault.OWN_UNVERIFIED,
                        "the root and keyring must both verify under the policy key");
            }
            // The partner would judge them unsafe, and so would every reply, so a service holding them is
            // misconfigured.
            long now = millis.getAsLong();
            if (!ownRoot.isCurrent(now) || !ownKeyring.isCurrent(now)) {
                throw new InvalidSetting(Fault.OWN_EXPIRED, "the root and keyring must both be current: "
                        + (ownRoot.isCurrent(now) ? "the keyring" : "the root") + " has expired");
            }
            return new BoundaryClient(this);
        }
    }
}
