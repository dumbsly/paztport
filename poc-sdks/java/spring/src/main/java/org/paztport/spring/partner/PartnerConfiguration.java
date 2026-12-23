// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.spring.partner;

import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import org.paztport.core.crypto.KeyFiles;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.influence.BoundaryInfluence;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.ProofBundle;
import org.paztport.core.policy.SignedRoot;
import org.paztport.core.session.ReplyCert;
import org.paztport.core.session.Requirement;
import org.paztport.core.stamp.Stamper;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.InMemoryNonceCache;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.http.PartnerSessions;
import org.paztport.http.boundary.BoundaryClient;
import org.paztport.http.boundary.BoundaryListener;
import org.paztport.spring.PaztportAutoConfiguration;
import org.paztport.spring.PaztportProperties;
import org.paztport.spring.internal.Durations;
import org.paztport.spring.internal.StartupMaterial;
import org.paztport.spring.outbound.PooledTlsClient;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * The beans for calls between organisations: the egress's {@link BoundaryClient} and what it requires of the partner,
 * and the partner entry's session registry, handshake endpoint and unsafe-session gate. Both sides take this
 * service's one {@link ExtensionSettings}. The partner's filter is registered beside the inbound
 * filter, in {@link PaztportAutoConfiguration}, which imports this; it is not for an application to use directly.
 */
@Configuration(proxyBeanMethods = false)
public class PartnerConfiguration {

    /**
     * The egress's client to the partner. Everything it needs is checked first, and the context fails naming
     * whatever is missing, rather than an egress starting that cannot sign, prove its route or open a session. A
     * partner URL that is not {@code https} fails it too, as does an idle period that is not positive (the client's
     * builder refuses both, {@link BoundaryClient.Builder#build}, and they are worded here in terms of the
     * property), or a boundary key that is not 32 bytes. It builds its own TLS client from
     * {@code paztport.boundary.tls-bundle}, never the shared one, so the partner's CA is trusted only on calls to
     * the partner; the bundle is read here, so a certificate that is missing or unreadable fails the context at
     * startup. The egress owns that client, and is the only holder of it. A {@link BoundaryListener} bean, if there
     * is one, is told what each attested call sends. With several, the one marked {@code @Primary} is told and the
     * others are not; with several and none primary, the context fails rather than pick one. The context closes the
     * client on shutdown.
     */
    @Bean
    @ConditionalOnProperty("paztport.boundary.url")
    BoundaryClient paztportBoundaryClient(PaztportProperties props, ObjectProvider<Stamper> stamper,
            ObjectProvider<ProofBundle> bundle, ObjectProvider<SslBundles> ssl,
            ObjectProvider<BoundaryListener> listener, ExtensionSettings extensions, Requirement requirement) {
        PaztportProperties.Boundary b = props.getBoundary();
        Map<String, String> needed = new LinkedHashMap<>();
        needed.put("paztport.key-path", props.getKeyPath());
        needed.put("paztport.proofs-path", props.getProofsPath());
        needed.put("paztport.keyring-path", props.getKeyringPath());
        needed.put("paztport.root-path", props.getRootPath());
        needed.put("paztport.policy-key-path", props.getPolicyKeyPath());
        needed.put("paztport.boundary.partner", b.getPartner());
        needed.put("paztport.boundary.url", b.getUrl());
        needed.put("paztport.boundary.tls-bundle", b.getTlsBundle());
        needed.put("paztport.boundary.partner-policy-key-path", b.getPartnerPolicyKeyPath());
        needed.put("paztport.boundary.blinding-key-path", b.getBlindingKeyPath());
        List<String> missing = new ArrayList<>();
        needed.forEach((name, value) -> {
            if (value == null || value.isBlank()) {
                missing.add(name);
            }
        });
        if (!missing.isEmpty()) {
            throw new IllegalStateException("paztport.boundary.url is set but these are not: "
                    + String.join(", ", missing));
        }
        URI partnerUrl = URI.create(b.getUrl());
        Duration readTimeout = Durations.readTimeout(props);
        byte[] blindingKey = BoundaryInfluence.loadKey(Path.of(b.getBlindingKeyPath()),
                "paztport.boundary.blinding-key-path");
        SslBundles bundles = ssl.getIfAvailable();
        if (bundles == null) {
            throw new IllegalStateException(
                    "paztport.boundary.tls-bundle is set but no SSL bundles are configured (spring.ssl.bundle.*)");
        }
        Path rootFile = Path.of(props.getRootPath());
        Path keyringFile = Path.of(props.getKeyringPath());
        SignedRoot ownRoot = StartupMaterial.loadRoot(rootFile);
        KeyringFile ownKeyring = StartupMaterial.loadKeyring(keyringFile);
        String ownPin = KeyFiles.loadPolicyPin(Path.of(props.getPolicyKeyPath()));
        StartupMaterial.require(ownKeyring, keyringFile, ownRoot, rootFile, ownPin, System.currentTimeMillis());
        Stamper stamping = stamper.getObject();
        ProofBundle proofs = bundle.getObject();
        String partnerPin = KeyFiles.loadPolicyPin(Path.of(b.getPartnerPolicyKeyPath()));
        BoundaryListener told = listener.getIfAvailable();
        // Last, after every lookup that can throw, so that nothing before it leaves the client open.
        HttpClient http = PooledTlsClient.of(bundles.getBundle(b.getTlsBundle()), readTimeout).httpClient();
        try {
            return BoundaryClient.builder()
                    .stamper(stamping)
                    .bundle(proofs)
                    .ownRoot(ownRoot)
                    .ownKeyring(ownKeyring)
                    .ownPolicyKey(ownPin)
                    .partner(b.getPartner())
                    .partnerUrl(partnerUrl)
                    .pinnedPartnerKey(partnerPin)
                    .blindingKey(blindingKey)
                    .listener(told)
                    .extensions(extensions)
                    .requires(requirement)
                    .http(http)
                    .readTimeout(readTimeout)
                    .sessionIdleMs(b.getSessionIdleMs())
                    .build();
        } catch (RuntimeException e) {
            http.shutdownNow();
            throw e instanceof BoundaryClient.InvalidSetting invalid ? inTermsOfTheProperty(invalid, b) : e;
        }
    }

    /**
     * What the egress requires of the partner, from {@code paztport.boundary.requires} and
     * {@code paztport.boundary.continue-without-required}: {@link Requirement#NONE} when nothing is required. It is
     * built on every service, egress or not, so a name {@link Requirement#of} refuses fails the start wherever it is
     * written, naming the property, rather than waiting for a boundary URL to be read.
     */
    @Bean
    Requirement paztportBoundaryRequirement(PaztportProperties props) {
        PaztportProperties.Boundary b = props.getBoundary();
        try {
            return Requirement.of(b.getRequires(), b.isContinueWithoutRequired());
        } catch (IllegalArgumentException refused) {
            throw new IllegalStateException("paztport.boundary.requires is refused: " + refused.getMessage(), refused);
        }
    }

    /**
     * Worded in terms of the property where one property holds it; the rest are refused above, by the property's
     * own reader, or are the client's own words, as they always were.
     */
    private static RuntimeException inTermsOfTheProperty(BoundaryClient.InvalidSetting e,
            PaztportProperties.Boundary b) {
        return switch (e.fault()) {
            case NOT_HTTPS -> new IllegalStateException("paztport.boundary.url must be an https URL: " + b.getUrl());
            case IDLE_PERIOD -> new IllegalStateException("paztport.boundary.session-idle-ms must be positive");
            case POLICY_KEY_UNUSABLE -> new IllegalStateException("paztport.policy-key-path " + UNUSABLE_KEY);
            case PARTNER_KEY_UNUSABLE ->
                    new IllegalStateException("paztport.boundary.partner-policy-key-path " + UNUSABLE_KEY);
            default -> e;
        };
    }

    /**
     * The partner's session registry. Everything it needs is checked first, and the context fails naming what is
     * wrong: a partner that also verifies as one of this organisation's services does, no clients pinned, no
     * origins allowed, or a session cap or idle period that is not positive. Its replies are signed by its own
     * entry service's key, never the policy key, so it also refuses to start, in this order, unless: its keyring and
     * root verify under its pin and are current ({@link StartupMaterial}, which names the property and the fix); the
     * keyring holds {@code paztport.service-name}; that entry is the key at {@code paztport.key-path}; the reply
     * certificate verifies under the pin, names that service and that key, and has not expired by the wall clock.
     * The checks after the first are {@link PartnerSessions.Builder#build}'s, worded here in terms of the property
     * at fault. Each would otherwise sign replies no client could accept. A certificate that expires while the
     * service runs is not caught here: replies then fail at the client, which falls back to an unsafe session, so
     * the certificate must be reissued and the service restarted before it expires. Its own keyring and root are
     * the other case: once either expires the partner keeps running and opens only unsafe sessions
     * ({@link PartnerSessions}). The time all of this is judged by, at startup and in every handshake and call
     * after it (stamp freshness included), is the system clock, fixed when the bean is made: an application bean
     * that looks like a clock cannot move it. No message carries key material.
     */
    @Bean
    @ConditionalOnProperty("paztport.partner.enabled")
    @ConditionalOnMissingBean(PartnerSessions.class)
    PartnerSessions paztportPartnerSessions(PaztportProperties props, ExtensionSettings extensions) {
        return partnerSessions(props, extensions, System::currentTimeMillis);
    }

    /**
     * The partner's session registry as {@link #paztportPartnerSessions} builds it, with {@code extensions} for every
     * session verifier and every reply's list, judged by {@code clock} (ms since the epoch) at startup and from then
     * on. Package-private, for tests, which move time. An application that
     * defines a {@link PartnerSessions} bean of its own, with {@link PartnerSessions#builder}, has it used in place
     * of this one, judged by whatever clock it gave the builder: that is a choice it makes in code, as it would be
     * for any other bean it replaces, and never one a stray clock bean makes for it.
     */
    static PartnerSessions partnerSessions(PaztportProperties props, ExtensionSettings extensions, LongSupplier clock) {
        PaztportProperties.Partner p = props.getPartner();
        if (props.isVerify()) {
            throw new IllegalStateException("paztport.partner.enabled cannot be combined with paztport.verify=true");
        }
        Map<String, String> needed = new LinkedHashMap<>();
        needed.put("paztport.service-name", props.getServiceName());
        needed.put("paztport.keyring-path", props.getKeyringPath());
        needed.put("paztport.root-path", props.getRootPath());
        needed.put("paztport.policy-key-path", props.getPolicyKeyPath());
        needed.put("paztport.key-path", props.getKeyPath());
        needed.put("paztport.partner.reply-cert-path", p.getReplyCertPath());
        List<String> missing = new ArrayList<>();
        needed.forEach((name, value) -> {
            if (value == null || value.isBlank()) {
                missing.add(name);
            }
        });
        if (p.getClientPolicyKeyPaths().isEmpty()) {
            missing.add("paztport.partner.client-policy-key-paths");
        }
        if (p.getClientOrigins().isEmpty()) {
            missing.add("paztport.partner.client-origins");
        }
        if (!missing.isEmpty()) {
            throw new IllegalStateException("paztport.partner.enabled is set but these are not: "
                    + String.join(", ", missing));
        }
        if (p.getMaxSessionsPerPeer() < 1) {
            throw new IllegalStateException("paztport.partner.max-sessions-per-peer must be at least 1");
        }
        if (p.getSessionIdleMs() <= 0) {
            throw new IllegalStateException("paztport.partner.session-idle-ms must be positive");
        }
        String service = props.getServiceName();
        String pin = KeyFiles.loadPolicyPin(Path.of(props.getPolicyKeyPath()));
        Path keyringFile = Path.of(props.getKeyringPath());
        Path rootFile = Path.of(props.getRootPath());
        KeyringFile keyring = StartupMaterial.loadKeyring(keyringFile);
        SignedRoot ownRoot = StartupMaterial.loadRoot(rootFile);
        StartupMaterial.require(keyring, keyringFile, ownRoot, rootFile, pin, clock.getAsLong());
        SigningKey serviceKey = KeyFiles.loadPrivateKey(Path.of(props.getKeyPath()));
        ReplyCert cert;
        try {
            cert = StartupMaterial.loadReplyCert(Path.of(p.getReplyCertPath()));
        } catch (UncheckedIOException e) {
            throw new IllegalStateException("paztport.partner.reply-cert-path could not be read", e);
        }
        // In the order of paztport.partner.client-policy-key-paths, which is how the registry names a pin it warns
        // of. A file that holds no key text is refused by its reader, naming the file; one that holds a key text in
        // a suite the SDK implements whose bytes are not a public key (a private key's file, say) is refused here,
        // naming the file and never its content. A pin in a suite the SDK does not implement is kept, and the
        // registry warns of it once.
        Set<String> clientKeys = new LinkedHashSet<>();
        for (String path : p.getClientPolicyKeyPaths()) {
            String clientPin = KeyFiles.loadPolicyPin(Path.of(path));
            VerifyKey key = VerifyKey.parse(clientPin);
            if (!key.usable() && key.suite().equals(VerifyKey.ED25519)) {
                throw new IllegalStateException("paztport.partner.client-policy-key-paths: " + path
                        + " holds a key text in the suite " + key.suite() + " whose bytes are not a public key of it");
            }
            clientKeys.add(clientPin);
        }
        long runMaxAgeMs = Durations.runMaxAgeMs(props);
        try {
            return PartnerSessions.builder()
                    .ownRoot(ownRoot)
                    .ownKeyring(keyring)
                    .ownPolicyKey(pin)
                    .ownService(service)
                    .ownServiceKey(serviceKey)
                    .ownReplyCert(cert)
                    .pinnedClientKeys(clientKeys)
                    .clientOrigins(Set.copyOf(p.getClientOrigins()))
                    .unsafeDisabled(p.getUnsafeDisabled())
                    .nonces(new InMemoryNonceCache(VerifierConfig.nonceTtlFor(props.getMaxAgeMs(), runMaxAgeMs)))
                    .clock(clock)
                    .callMaxAgeMs(props.getMaxAgeMs())
                    .runMaxAgeMs(runMaxAgeMs)
                    .maxSessionsPerPeer(p.getMaxSessionsPerPeer())
                    .sessionIdleMs(p.getSessionIdleMs())
                    .extensions(extensions)
                    .build();
        } catch (PartnerSessions.InvalidMaterial e) {
            throw new IllegalStateException(message(e.fault()));
        }
    }

    /** What is wrong with a pin nothing verifies under; it follows the property and never quotes the key. */
    private static final String UNUSABLE_KEY = "holds a key that cannot be used: it is in a signature suite this SDK"
            + " does not implement, or its bytes are not a key of its suite";

    /** What is wrong, in terms of the {@code paztport.*} property that holds it. */
    private static String message(PartnerSessions.Fault fault) {
        return switch (fault) {
            case POLICY_KEY_UNUSABLE -> "paztport.policy-key-path " + UNUSABLE_KEY;
            // Not reached: StartupMaterial.require has refused it already, with the property and the fix.
            case OWN_MATERIAL -> "paztport.keyring-path or paztport.root-path is not current under "
                    + "paztport.policy-key-path";
            case NO_ENTRY_KEY -> "paztport.keyring-path has no key for paztport.service-name";
            case KEY_MISMATCH ->
                    "paztport.key-path does not match the key paztport.keyring-path holds for paztport.service-name";
            case CERT_UNVERIFIED -> "paztport.partner.reply-cert-path does not verify under paztport.policy-key-path";
            case CERT_WRONG_SERVICE -> "paztport.partner.reply-cert-path is not for paztport.service-name";
            case CERT_WRONG_KEY -> "paztport.partner.reply-cert-path is not for the key at paztport.key-path";
            case CERT_EXPIRED -> "paztport.partner.reply-cert-path has expired";
        };
    }

    @Bean
    @ConditionalOnProperty("paztport.partner.enabled")
    PartnerSessionController paztportPartnerSessionController(PartnerSessions sessions) {
        return new PartnerSessionController(sessions);
    }

    /** The unsafe-session gate, as an interceptor so that it sees the handler Spring dispatched to. */
    @Bean
    @ConditionalOnProperty("paztport.partner.enabled")
    WebMvcConfigurer paztportPartnerGate(PartnerSessions sessions, PaztportProperties props) {
        PartnerGate gate = new PartnerGate(sessions, props.getServiceName());
        return new WebMvcConfigurer() {
            @Override
            public void addInterceptors(InterceptorRegistry registry) {
                registry.addInterceptor(gate);
            }
        };
    }
}
