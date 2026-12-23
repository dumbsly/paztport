// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.anything;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import io.micrometer.prometheusmetrics.PrometheusConfig;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.event.AttestationEvent;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.policy.ProofBundle;
import org.paztport.core.session.ReplyCert;
import org.paztport.core.session.Requirement;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Chains;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.stamp.Stamper;
import org.paztport.core.verify.ExtensionSettings;
import org.paztport.core.verify.InMemoryNonceCache;
import org.paztport.core.verify.NonceCache;
import org.paztport.core.verify.ReasonCode;
import org.paztport.core.verify.VerifierConfig;
import org.paztport.core.verify.Verifier;
import org.paztport.core.verify.VerifyInput;
import org.paztport.http.PartnerSessions;
import org.paztport.http.PeerCert;
import org.paztport.http.RequestContext;
import org.paztport.http.SilentPeer;
import org.paztport.http.boundary.BoundaryClient;
import org.paztport.http.event.EventAccess;
import org.paztport.http.event.EventPublisher;
import org.paztport.http.event.LoggingEventPublisher;
import org.paztport.http.event.ResponderEventPublisher;
import org.paztport.http.wire.HttpWire;
import org.paztport.http.wire.PaztportHeaders;
import org.paztport.spring.internal.StartupMaterial;
import org.paztport.spring.outbound.OutboundConfiguration;
import org.paztport.spring.outbound.OutboundInterceptor;
import org.paztport.spring.outbound.PooledTlsClient;
import org.paztport.spring.trust.AdminModeController;
import org.paztport.spring.trust.ResponseVerifier;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.AnnotatedBeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration;
import org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration;
import org.springframework.boot.micrometer.observation.autoconfigure.ObservationAutoConfiguration;
import org.springframework.boot.restclient.RestClientCustomizer;
import org.springframework.boot.restclient.autoconfigure.RestClientAutoConfiguration;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.pem.PemSslStoreBundle;
import org.springframework.boot.ssl.pem.PemSslStoreDetails;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

class PaztportAutoConfigurationTest {

    /** The validity window of the fixture roots and keyrings: 2100-01-01, beyond any clock here. */
    private static final long NOT_AFTER = 4_102_444_800_000L;

    private static final ObjectMapper JSON = new ObjectMapper();
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(PaztportAutoConfiguration.class));

    private final SigningKey gateway = SigningKey.generate();
    private final SigningKey policy = SigningKey.generate();

    private static String pub(SigningKey k) {
        return k.verifyKey().text();
    }

    /** A world shaped like keygen and policy-tool output: a signed keyring, its pin, a root and a bundle. */
    private Path writeWorld(Path dir) throws Exception {
        Files.writeString(dir.resolve("gateway.key"), gateway.text());
        Files.writeString(dir.resolve("policy.pub"), pub(policy) + "\n");
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                KeyringFile.sign(Map.of("gateway", pub(gateway)), pub(policy), NOT_AFTER, policy));
        PolicyBuilder.Result built = PolicyBuilder.build(List.of(List.of("gateway", "orders")), 4,
                NOT_AFTER, policy);
        JSON.writeValue(dir.resolve("root.json").toFile(), built.signedRoot());
        JSON.writeValue(dir.resolve("proofs-gateway.json").toFile(), built.bundles().get("gateway"));
        return dir;
    }

    private static String[] trust(Path dir) {
        return new String[] {
            "paztport.keyring-path=" + dir.resolve("keyring.json"),
            "paztport.root-path=" + dir.resolve("root.json"),
            "paztport.policy-key-path=" + dir.resolve("policy.pub"),
            "paztport.origins=gateway"};
    }

    private static final String[] VERIFIER_PROPS = {
        "paztport.service-name=payment", "paztport.verify=true"};

    @Test
    void callerGetsStamperAndRestClientCustomizerButNoVerifier(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(
                        "paztport.service-name=gateway",
                        "paztport.origin=true",
                        "paztport.key-path=" + dir.resolve("gateway.key"),
                        "paztport.proofs-path=" + dir.resolve("proofs-gateway.json"))
                .run(context -> {
                    assertThat(context).hasSingleBean(Stamper.class);
                    assertThat(context).hasSingleBean(RestClientCustomizer.class);
                    assertThat(context).hasSingleBean(FilterRegistrationBean.class);
                    assertThat(context).doesNotHaveBean(Verifier.class);
                });
    }

    @Test
    void verifierServiceGetsVerifierAndFilterButNoStamper(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .run(context -> {
                    assertThat(context).hasSingleBean(Verifier.class);
                    assertThat(context).hasSingleBean(FilterRegistrationBean.class);
                    assertThat(context).doesNotHaveBean(Stamper.class);
                });
    }

    /** A cache that counts the keys it is asked about and remembers each for {@code ttlMs}. */
    private static final class CountingCache implements NonceCache {
        private final long ttlMs;
        final List<String> keys = new ArrayList<>();

        CountingCache(long ttlMs) {
            this.ttlMs = ttlMs;
        }

        @Override
        public boolean seenBefore(String key, long now) {
            keys.add(key);
            return false;
        }

        @Override
        public long ttlMs() {
            return ttlMs;
        }
    }

    @Test
    void theApplicationsNonceCacheIsTheOneTheVerifierUses(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        CountingCache mine = new CountingCache(20_000);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withBean(NonceCache.class, () -> mine)
                .run(context -> {
                    assertThat(context).hasSingleBean(NonceCache.class);
                    assertThat(context.getBean(NonceCache.class)).isSameAs(mine);
                    Verifier verifier = context.getBean(Verifier.class);
                    assertThat(mine.ttlMs()).isEqualTo(20_000);

                    // A request through the verifier spends its key in the application's cache.
                    Stamper.Stamped sent = new Stamper("gateway", "gw-1", gateway, true,
                            () -> "rid-mine", System::currentTimeMillis)
                            .next(null, "orders", "b", Block.EMPTY,
                                    ProofBundle.load(dir.resolve("proofs-gateway.json")));
                    VerifyInput input = new VerifyInput(Chains.toJson(sent.chain()), "b", null,
                            sent.proof().toJson(), "orders", true, "rid-mine|gateway|orders|req", null);
                    assertThat(verifier.verify(input).reason()).isEqualTo(ReasonCode.OK);
                    assertThat(mine.keys).contains("rid-mine|gateway|orders|req");
                });
    }

    @Test
    void responsesAreCheckedWithTheStartersOwnCacheNotTheApplications(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        CountingCache mine = new CountingCache(60_000);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.max-age-ms=20000")
                .withBean(NonceCache.class, () -> mine)
                .run(context -> {
                    assertThat(context).hasSingleBean(Verifier.class).hasSingleBean(ResponseVerifier.class);
                    Verifier responses = context.getBean(ResponseVerifier.class).verifier();
                    assertThat(responses).isNotSameAs(context.getBean(Verifier.class));

                    // A check through the response verifier spends its key in its own cache, never in the
                    // application's, and the same key again is a replay there.
                    Stamper.Stamped sent = new Stamper("gateway", "gw-1", gateway, true,
                            () -> "rid-resp", System::currentTimeMillis)
                            .next(null, "orders", "b", Block.EMPTY,
                                    ProofBundle.load(dir.resolve("proofs-gateway.json")));
                    VerifyInput input = new VerifyInput(Chains.toJson(sent.chain()), "b", null,
                            sent.proof().toJson(), "orders", true, "rid-resp|orders|resp", null);
                    assertThat(responses.verify(input).reason()).isEqualTo(ReasonCode.OK);
                    assertThat(responses.verify(input).reason()).isEqualTo(ReasonCode.REPLAY);
                    assertThat(mine.keys).isEmpty();
                });
    }

    @Test
    void withoutOneTheStarterKeepsItsOwnNonceCacheAtTheUsualTtl(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.max-age-ms=20000")
                .run(context -> {
                    assertThat(context.getBean(NonceCache.class)).isInstanceOf(InMemoryNonceCache.class);
                    assertThat(context.getBean(NonceCache.class).ttlMs())
                            .isEqualTo(VerifierConfig.nonceTtlFor(20_000, 20_000));
                });
    }

    /** The origin's window, where it is set apart, lengthens the cache: a key is kept while its origin is accepted. */
    @Test
    void aLongerOriginWindowLengthensTheStartersNonceCache(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.max-age-ms=5000", "paztport.run-max-age-ms=30000")
                .run(context -> assertThat(context.getBean(NonceCache.class).ttlMs()).isEqualTo(35_000));
    }

    @Test
    void anApplicationCacheThatForgetsBeforeTheOriginWindowEndsFailsAtStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.max-age-ms=5000", "paztport.run-max-age-ms=30000")
                .withBean(NonceCache.class, () -> new CountingCache(15_000))
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("paztport.run-max-age-ms")
                            .hasMessageContaining("15000")
                            .hasMessageContaining("35000");
                });
    }

    @Test
    void anApplicationCacheThatForgetsSoonerThanTwiceTheWindowFailsAtStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.max-age-ms=5000")
                .withBean(NonceCache.class, () -> new CountingCache(9_999))
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("paztport.max-age-ms")
                            .hasMessageContaining("9999")
                            .hasMessageContaining("10000");
                });
    }

    @Test
    void aWindowTooLargeToDoubleFailsAtStartupNamingTheProperty(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        long huge = Long.MAX_VALUE / 2 + 1;
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.max-age-ms=" + huge)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("paztport.max-age-ms")
                            .hasMessageContaining(Long.toString(huge))
                            .hasMessageContaining("too large");
                });
    }

    @Test
    void twoNonceCacheBeansFailStartupNamingTheType(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withBean("firstCache", NonceCache.class, () -> new CountingCache(20_000))
                .withBean("secondCache", NonceCache.class, () -> new CountingCache(20_000))
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(stackTrace(context.getStartupFailure())).contains("NonceCache")
                            .contains("firstCache").contains("secondCache");
                });
    }

    @Test
    void anApplicationBeanWithAPlainNameDoesNotCollideWithTheStarters(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withBean("nonceCache", String.class, () -> "mine")
                .run(context -> {
                    assertThat(context).hasNotFailed().hasSingleBean(Verifier.class).hasSingleBean(NonceCache.class);
                    assertThat(context.getBean("nonceCache")).isEqualTo("mine");
                });
    }

    @Test
    void anApplicationCacheThatRemembersTwiceTheWindowStarts(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.max-age-ms=5000")
                .withBean(NonceCache.class, () -> new CountingCache(10_000))
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(Verifier.class));
    }

    @Test
    void theVerifierNeedsAllThreeTrustPaths(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String[] all = trust(dir);
        runner.withPropertyValues(all).run(context -> assertThat(context).hasSingleBean(Verifier.class));
        for (String path : List.of("paztport.keyring-path=", "paztport.root-path=", "paztport.policy-key-path=")) {
            String[] some = Arrays.stream(all).filter(property -> !property.startsWith(path))
                    .toArray(String[]::new);
            assertThat(some).as(path).hasSize(all.length - 1);
            runner.withPropertyValues(some)
                    .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(Verifier.class));
        }
    }

    @Test
    void verifyingWithoutTheTrustPathsFailsAtStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues("paztport.keyring-path=" + dir.resolve("keyring.json"),
                        "paztport.root-path=" + dir.resolve("root.json"))
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void trustMaterialWithoutOriginsFailsStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String[] withoutOrigins = Arrays.stream(trust(dir))
                .filter(property -> !property.startsWith("paztport.origins=")).toArray(String[]::new);
        runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(withoutOrigins)
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasStackTraceContaining("paztport.origins"));
    }

    @Test
    void adminModeControllerNeedsAToken(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir))
                .run(context -> assertThat(context).doesNotHaveBean(AdminModeController.class));
        runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir))
                .withPropertyValues("paztport.admin-token=s3cret")
                .run(context -> assertThat(context).hasSingleBean(AdminModeController.class));
    }

    @Test
    void aServiceThatOnlyChecksResponsesStillNeedsOrigins(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String[] withoutOrigins = Arrays.stream(trust(dir))
                .filter(property -> !property.startsWith("paztport.origins=")).toArray(String[]::new);
        runner.withPropertyValues("paztport.service-name=gateway", "paztport.origin=true",
                        "paztport.key-path=" + dir.resolve("gateway.key"))
                .withPropertyValues(withoutOrigins)
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasStackTraceContaining("paztport.origins"));
    }

    @Test
    void aBlankAdminTokenRegistersNoAdminModeController(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        for (String blank : new String[] {"", "  "}) {
            runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir))
                    .withPropertyValues("paztport.admin-token=" + blank)
                    .run(context -> assertThat(context).doesNotHaveBean(AdminModeController.class));
        }
    }

    @Test
    void malformedUnverifiedPathsFailStartupNamingTheEntry() {
        // Boot binds "/actuator," to [/actuator, ""], and an empty entry would leave every path unverified.
        // Each pair is the property value and the entry the message names.
        for (String[] pair : new String[][] {{"/actuator,", ""}, {",", ""}, {"/admin,,/debug", ""}, {"/", "/"},
                {"admin", "admin"}, {"/admin/", "/admin/"}, {"/admin/x", "/admin/x"}, {"/a//b", "/a//b"},
                {"//", "//"}, {"/admin;x", "/admin;x"}, {"/%61dmin", "/%61dmin"}, {"/ad\\min", "/ad\\min"},
                {"/..", "/.."}, {"/admin/../pay", "/admin/../pay"}}) {
            runner.withPropertyValues("paztport.unverified-paths=" + pair[0])
                    .run(context -> assertThat(context).as(pair[0]).hasFailed().getFailure()
                            .hasStackTraceContaining("paztport.unverified-paths")
                            .hasStackTraceContaining("the entry \"" + pair[1] + "\""));
        }
    }

    @Test
    void wellFormedUnverifiedPathsStart() {
        runner.withPropertyValues("paztport.unverified-paths=/admin,/debug,/actuator")
                .run(context -> assertThat(context).hasNotFailed());
        runner.run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void anUnsignedKeyringFailsAtStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                new KeyringFile(Map.of("gateway", pub(gateway)), pub(policy), null, NOT_AFTER));
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .run(context -> assertThat(context).hasFailed());
    }

    /**
     * wire.md, Keys and files: key material written for an earlier wire version names no signature suite, so each
     * reader refuses it and names the file. The start fails saying to make new keys, and never quotes a key: the
     * bare key's fixed header appears nowhere in the failure.
     */
    @Test
    void keyMaterialOfAnEarlierWireVersionFailsAtStartupNamingTheFile(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String pin = Files.readString(dir.resolve("policy.pub")).trim();
        Files.writeString(dir.resolve("policy.pub"), pin.substring("ed25519.".length()) + "\n");
        runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir)).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().hasMessage(dir.resolve("policy.pub")
                    + ": not a key text (<suite>.<base64url>): a key that names no signature suite was written for an"
                    + " earlier wire version, so make new keys");
            assertThat(stackTrace(context.getStartupFailure())).doesNotContain("MCowBQYDK2VwAyEA");
        });
        Files.writeString(dir.resolve("policy.pub"), pin + "\n");
        Files.writeString(dir.resolve("gateway.key"), gateway.text().substring("ed25519.".length()) + "\n");
        runner.withPropertyValues("paztport.service-name=gateway", "paztport.origin=true",
                "paztport.key-path=" + dir.resolve("gateway.key")).run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().hasMessage(dir.resolve("gateway.key")
                            + ": not a key text (<suite>.<base64url>): a key that names no signature suite was written"
                            + " for an earlier wire version, so make new keys");
                    assertThat(stackTrace(context.getStartupFailure())).doesNotContain("MC4CAQAwBQYDK2VwBCIEI");
                });
        Files.writeString(dir.resolve("gateway.key"), gateway.text() + "\n");
        KeyringFile ring = KeyringFile.load(dir.resolve("keyring.json"));
        Files.writeString(dir.resolve("keyring.json"), ring.toFile().replace("ed25519.", ""));
        runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir)).run(context -> {
            assertThat(context).hasFailed();
            // the keyring is the file most easily left behind: the refusal names it and says to make new keys
            assertThat(context.getStartupFailure()).rootCause().hasMessage("paztport.keyring-path is malformed: "
                    + dir.resolve("keyring.json") + ": member services holds a value that is not a key text: a key"
                    + " that names no signature suite was written for an earlier wire version, so make new keys");
            assertThat(stackTrace(context.getStartupFailure())).doesNotContain("MCowBQYDK2VwAyEA");
        });
    }

    /**
     * A pin in a suite this SDK does not implement reads, and nothing verifies under it: the start fails, naming it.
     */
    @Test
    void aPinTheSdkCannotUseFailsAtStartupNamingItsProperty(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String pin = Files.readString(dir.resolve("policy.pub")).trim();
        for (String unusable : List.of("mldsa44" + pin.substring("ed25519".length()), "ed25519.AAAA")) {
            Files.writeString(dir.resolve("policy.pub"), unusable + "\n");
            runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir)).run(context -> {
                assertThat(context).hasFailed();
                assertThat(context.getStartupFailure()).rootCause().hasMessage("paztport.policy-key-path holds a key"
                        + " that cannot be used: it is in a signature suite this SDK does not implement, or its bytes"
                        + " are not a key of its suite");
                assertThat(quotes(stackTrace(context.getStartupFailure()), unusable)).isFalse();
            });
        }
    }

    /** The base64url of a key text, without its suite name: what a message that quoted the key would hold. */
    private static String bare(String keyText) {
        return keyText.substring(keyText.indexOf('.') + 1);
    }

    /**
     * Whether {@code text} quotes {@code keyText}, whole or without its suite name. A value under eight characters
     * cannot be told from ordinary text, so it is not searched for.
     */
    private static boolean quotes(String text, String keyText) {
        return text.contains(keyText) || (bare(keyText).length() >= 8 && text.contains(bare(keyText)));
    }

    /**
     * A service's own private key in a suite this SDK does not implement cannot sign: the start fails, naming the
     * file and the reason and holding nothing of the key. The same file with the key in its own suite starts.
     */
    @Test
    void aPrivateKeyInAnotherSuiteFailsAtStartupNamingTheFile(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String[] caller = {"paztport.service-name=gateway", "paztport.origin=true",
            "paztport.key-path=" + dir.resolve("gateway.key")};
        runner.withPropertyValues(caller).run(context -> assertThat(context).hasNotFailed());
        Files.writeString(dir.resolve("gateway.key"), "mldsa44." + bare(gateway.text()) + "\n");
        runner.withPropertyValues(caller).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().hasMessage(dir.resolve("gateway.key")
                    + ": the private key is in a signature suite this SDK does not implement");
            assertThat(stackTrace(context.getStartupFailure())).doesNotContain(bare(gateway.text()))
                    .doesNotContain("MC4CAQAwBQYDK2VwBCIEI");
        });
    }

    @Test
    void aKeyringSignedUnderAnotherKeyFailsAtStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        SigningKey other = SigningKey.generate();
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                KeyringFile.sign(Map.of("gateway", pub(gateway)), pub(other), NOT_AFTER, other));
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .run(context -> assertThat(context).hasFailed());
    }

    /** Asserts that the verifier service fails to start naming {@code property} and the fix, and no key material. */
    private void verifierFails(Path dir, String property, String... words) {
        runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir)).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().hasMessageContaining(property)
                    .hasMessageContaining("re-sign with the policy tool");
            for (String word : words) {
                assertThat(context.getStartupFailure()).rootCause().hasMessageContaining(word);
            }
            assertThat(stackTrace(context.getStartupFailure())).doesNotContain(bare(pub(policy)))
                    .doesNotContain(bare(policy.text()));
        });
    }

    @Test
    void verifierRefusesExpiredKeyring(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        JSON.writeValue(dir.resolve("keyring.json").toFile(), KeyringFile.sign(Map.of("gateway", pub(gateway)),
                pub(policy), System.currentTimeMillis() - 1, policy));
        verifierFails(dir, "paztport.keyring-path", "expired");
    }

    @Test
    void verifierRefusesExpiredRoot(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        JSON.writeValue(dir.resolve("root.json").toFile(), PolicyBuilder.build(List.of(List.of("gateway", "orders")),
                4, System.currentTimeMillis() - 1, policy).signedRoot());
        verifierFails(dir, "paztport.root-path", "expired");
    }

    /**
     * A root or keyring without {@code notAfter} is malformed: neither a verifier nor a partner starts on it, and
     * the refusal names the property, the reader's reason and the file, with no key in it.
     */
    @Test
    void materialWithoutNotAfterFailsAtStartup(@TempDir Path dir) throws Exception {
        for (String file : List.of("root.json", "keyring.json")) {
            String message = (file.equals("root.json") ? "paztport.root-path" : "paztport.keyring-path")
                    + " is malformed: " + dir.resolve(file) + ": no member notAfter";
            writeWorld(dir);
            dropNotAfter(dir.resolve(file));
            runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir)).run(context -> {
                assertThat(context).hasFailed();
                assertThat(context.getStartupFailure()).rootCause().hasMessage(message);
                assertThat(stackTrace(context.getStartupFailure())).doesNotContain(bare(pub(policy)));
            });
            writePartner(dir);
            dropNotAfter(dir.resolve(file));
            partnerFails(dir, message);
        }
    }

    /**
     * A keyring saved with a byte order mark, as an editor on Windows may save one, is malformed: the service does
     * not start, and the refusal names the property and the file, with the reader's reason and no parser exception
     * under it.
     */
    @Test
    void aKeyringWithAByteOrderMarkIsMalformed(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        Path keyring = dir.resolve("keyring.json");
        byte[] text = Files.readAllBytes(keyring);
        byte[] marked = new byte[text.length + 3];
        marked[0] = (byte) 0xEF;
        marked[1] = (byte) 0xBB;
        marked[2] = (byte) 0xBF;
        System.arraycopy(text, 0, marked, 3, text.length);
        Files.write(keyring, marked);
        runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir)).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class)
                    .hasMessageStartingWith("paztport.keyring-path is malformed: " + keyring + ": ");
        });
    }

    /**
     * A proof bundle with a member it does not define is malformed: the caller does not start, and the refusal names
     * the property, the reader's reason and the file, with no reader exception under it.
     */
    @Test
    void aProofBundleWithAnExtraMemberIsMalformed(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        Path proofs = dir.resolve("proofs-gateway.json");
        ObjectNode bundle = (ObjectNode) JSON.readTree(proofs.toFile());
        bundle.put("note", "x");
        JSON.writeValue(proofs.toFile(), bundle);
        runner.withPropertyValues("paztport.service-name=gateway", "paztport.origin=true",
                        "paztport.key-path=" + dir.resolve("gateway.key"), "paztport.proofs-path=" + proofs)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class)
                            .hasMessage("paztport.proofs-path is malformed: " + proofs
                                    + ": a member the object does not define");
                });
    }

    /** A partner's reply certificate saved with a byte order mark is malformed, refused as a keyring is. */
    @Test
    void aReplyCertificateWithAByteOrderMarkIsMalformed(@TempDir Path dir) throws Exception {
        writePartner(dir);
        Path cert = dir.resolve("reply-cert.json");
        byte[] text = Files.readAllBytes(cert);
        byte[] marked = new byte[text.length + 3];
        marked[0] = (byte) 0xEF;
        marked[1] = (byte) 0xBB;
        marked[2] = (byte) 0xBF;
        System.arraycopy(text, 0, marked, 3, text.length);
        Files.write(cert, marked);
        runner.withPropertyValues(partner(dir)).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class)
                    .hasMessage("paztport.partner.reply-cert-path is malformed: " + cert
                            + ": JSON refused: no value, at byte 0");
        });
    }

    private static void dropNotAfter(Path file) throws IOException {
        ObjectNode o = (ObjectNode) JSON.readTree(file.toFile());
        o.remove("notAfter");
        JSON.writeValue(file.toFile(), o);
    }

    /** The warning's lines, with the file and the notAfter each names, while {@code run} runs. */
    private List<String> warningsDuring(Runnable run) {
        Logger log = (Logger) LoggerFactory.getLogger(StartupMaterial.class);
        ListAppender<ILoggingEvent> lines = new ListAppender<>();
        lines.start();
        log.addAppender(lines);
        log.setLevel(Level.WARN);
        try {
            run.run();
        } finally {
            log.detachAppender(lines);
            log.setLevel(null);
        }
        return lines.list.stream().filter(e -> e.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage)
                .toList();
    }

    @Test
    void warnsNearExpiry(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        long notAfter = System.currentTimeMillis() + StartupMaterial.WARN_WITHIN_MS - 60_000;
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                KeyringFile.sign(Map.of("gateway", pub(gateway)), pub(policy), notAfter, policy));

        List<String> warnings = warningsDuring(() -> runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(Verifier.class)));

        assertThat(warnings).hasSize(1);
        assertThat(warnings.get(0)).contains("paztport.keyring-path").contains(dir.resolve("keyring.json").toString())
                .contains("notAfter " + notAfter).contains("re-sign with the policy tool");
    }

    @Test
    void noWarningWithAQuarterOfTheLifetimeLeftOrMore(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        long notAfter = System.currentTimeMillis() + StartupMaterial.WARN_WITHIN_MS + 60_000;
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                KeyringFile.sign(Map.of("gateway", pub(gateway)), pub(policy), notAfter, policy));

        assertThat(warningsDuring(() -> runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir))
                .run(context -> assertThat(context).hasNotFailed()))).isEmpty();
    }

    @Test
    void aNotAfterBeyondTheInstantRangeStillGivesAMessage() {
        assertThat(StartupMaterial.describe(Long.MAX_VALUE)).startsWith("9223372036854775807");
        assertThat(StartupMaterial.describe(KeyringFile.MAX_NOT_AFTER)).startsWith("9007199254740991");
    }

    /**
     * Every caller spends a key per response and every attesting hop one per request, so a cache that never forgot
     * would grow without end. It must still remember for the call window and the origin's window together, here
     * twice the call window since the origin's defaults to it, or the verifier refuses everything.
     */
    @Test
    void theReplayCacheForgetsButNotBeforeTheVerifierNeedsIt(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        for (long maxAge : new long[] {5000, 20_000}) {
            runner.withPropertyValues(VERIFIER_PROPS)
                    .withPropertyValues(trust(dir))
                    .withPropertyValues("paztport.max-age-ms=" + maxAge)
                    .run(context -> {
                        Verifier verifier = context.getBean(Verifier.class);
                        long ttlMs = context.getBean(NonceCache.class).ttlMs();
                        assertThat(ttlMs).isNotEqualTo(Long.MAX_VALUE)
                                .isEqualTo(VerifierConfig.nonceTtlFor(maxAge, maxAge)).isEqualTo(2 * maxAge);
                        assertThat(Math.floorDiv(ttlMs, 2)).isGreaterThanOrEqualTo(maxAge);

                        // The guard holds, so a fresh request verifies rather than failing closed as a replay.
                        Stamper.Stamped sent = new Stamper("gateway", "gw-1", gateway, true,
                                () -> "rid-" + maxAge, System::currentTimeMillis)
                                .next(null, "orders", "b", Block.EMPTY,
                                        ProofBundle.load(dir.resolve("proofs-gateway.json")));
                        VerifyInput input = new VerifyInput(Chains.toJson(sent.chain()), "b", null,
                                sent.proof().toJson(), "orders", true, "rid-" + maxAge + "|gateway|orders|req", null);
                        assertThat(verifier.verify(input).reason()).isEqualTo(ReasonCode.OK);
                        assertThat(verifier.verify(input).reason()).isEqualTo(ReasonCode.REPLAY);

                        // The property is the call window: a stamp ten seconds old is expired under 5000 ms
                        // and current under 20000 ms.
                        Stamper.Stamped aged = new Stamper("gateway", "gw-1", gateway, true,
                                () -> "rid-aged-" + maxAge, () -> System.currentTimeMillis() - 10_000)
                                .next(null, "orders", "b", Block.EMPTY,
                                        ProofBundle.load(dir.resolve("proofs-gateway.json")));
                        VerifyInput agedInput = new VerifyInput(Chains.toJson(aged.chain()), "b", null,
                                aged.proof().toJson(), "orders", true,
                                "rid-aged-" + maxAge + "|gateway|orders|req", null);
                        assertThat(verifier.verify(agedInput).reason())
                                .isEqualTo(maxAge == 5000 ? ReasonCode.EXPIRED : ReasonCode.OK);
                    });
        }
    }

    @Test
    void runMaxAgeIsUnsetUnlessConfigured() {
        runner.run(context -> assertThat(context.getBean(PaztportProperties.class).getRunMaxAgeMs()).isNull());
        runner.withPropertyValues("paztport.run-max-age-ms=60000")
                .run(context -> assertThat(context.getBean(PaztportProperties.class).getRunMaxAgeMs())
                        .isEqualTo(60_000L));
    }

    @Test
    void responderUrlWithoutAnEventKeyFailsAtStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues("paztport.responder-url=http://responder:8080")
                .run(context -> assertThat(context).hasFailed());
    }

    // The plain client is built only once the key has been read, so a startup that fails on the key starts none:
    // a JDK HttpClient runs a selector thread from when it is built until it is shut down or collected.
    @Test
    void anUnreadableEventKeyFailsAtStartupWithNoClientLeftOpen(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        Set<Thread> before = selectorThreads();
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues(
                        "paztport.responder-url=http://responder:8080",
                        "paztport.event-key-path=" + dir.resolve("missing.key"))
                .run(context -> assertThat(context).hasFailed());
        Set<Thread> after = selectorThreads();
        after.removeAll(before);
        assertThat(after).isEmpty();
    }

    private static Set<Thread> selectorThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().startsWith("HttpClient-") && t.getName().endsWith("-SelectorManager"))
                .collect(Collectors.toCollection(HashSet::new));
    }

    @Test
    void responderUrlWithAnEventKeyGetsTheResponderPublisher(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .withPropertyValues(
                        "paztport.responder-url=http://responder:8080",
                        "paztport.event-key-path=" + dir.resolve("gateway.key"))
                .run(context -> assertThat(context.getBean(EventPublisher.class))
                        .isInstanceOf(ResponderEventPublisher.class));
    }

    // "false" is Spring's way to switch a conditional bean off, so it means no TLS client here, and the events go
    // out on a plain client of the starter's own, exactly as when the property is not set.
    @Test
    void aTlsBundleOfFalseIsOffForTheEventsToo(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://responder:8080"))
                .withPropertyValues("paztport.tls-bundle=false")
                .run(context -> {
                    assertThat(context).hasNotFailed().doesNotHaveBean(PooledTlsClient.class);
                    assertThat(eventClient(context).connectTimeout()).contains(Duration.ofSeconds(2));
                });
        withClients.withPropertyValues(stampingVerifier(dir, "http://responder:8080"))
                .run(context -> assertThat(eventClient(context).connectTimeout()).contains(Duration.ofSeconds(2)));
    }

    private static HttpClient eventClient(ConfigurableApplicationContext context) {
        return EventAccess.http((ResponderEventPublisher) context.getBean(EventPublisher.class));
    }

    @Test
    void noResponderUrlNeedsNoEventKey(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(VERIFIER_PROPS)
                .withPropertyValues(trust(dir))
                .run(context -> assertThat(context.getBean(EventPublisher.class))
                        .isInstanceOf(LoggingEventPublisher.class));
    }

    private final SigningKey psp = SigningKey.generate();
    private final SigningKey ledger = SigningKey.generate();
    private static final long DAY_MS = 86_400_000L;

    /**
     * A partner's world: its keyring naming {@code psp} and {@code ledger}, signed under its pin, {@code psp}'s key,
     * a week's reply certificate for it, a root, and the pin of the one organisation it attests.
     */
    private Path writePartner(Path dir) throws Exception {
        Files.writeString(dir.resolve("psp.key"), psp.text());
        Files.writeString(dir.resolve("ledger.key"), ledger.text());
        Files.writeString(dir.resolve("policy.pub"), pub(policy) + "\n");
        Files.writeString(dir.resolve("shop-policy.pub"), pub(SigningKey.generate()) + "\n");
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                KeyringFile.sign(Map.of("psp", pub(psp), "ledger", pub(ledger)), pub(policy),
                        NOT_AFTER, policy));
        JSON.writeValue(dir.resolve("root.json").toFile(),
                PolicyBuilder.build(List.of(List.of("psp", "ledger")), 4, NOT_AFTER, policy).signedRoot());
        writeCert(dir, ReplyCert.issue(pub(policy), "psp", pub(psp), System.currentTimeMillis() + 7 * DAY_MS,
                policy));
        return dir;
    }

    private static void writeCert(Path dir, ReplyCert cert) throws IOException {
        Files.writeString(dir.resolve("reply-cert.json"), cert.toJson());
    }

    /** Everything partner mode needs, and no policy private key. */
    private static String[] partner(Path dir) {
        return new String[] {
            "paztport.service-name=psp",
            "paztport.keyring-path=" + dir.resolve("keyring.json"),
            "paztport.root-path=" + dir.resolve("root.json"),
            "paztport.policy-key-path=" + dir.resolve("policy.pub"),
            "paztport.origins=gateway",
            "paztport.key-path=" + dir.resolve("psp.key"),
            "paztport.partner.enabled=true",
            "paztport.partner.reply-cert-path=" + dir.resolve("reply-cert.json"),
            "paztport.partner.client-policy-key-paths[0]=" + dir.resolve("shop-policy.pub"),
            "paztport.partner.client-origins[0]=payment"};
    }

    /** Asserts that partner mode fails to start, naming {@code property} and no key material. */
    private void partnerFails(Path dir, String property, String... overrides) {
        runner.withPropertyValues(partner(dir)).withPropertyValues(overrides)
                .run(context -> {
                    assertThat(context).hasFailed().getFailure().hasStackTraceContaining(property);
                    String trace = stackTrace(context.getStartupFailure());
                    for (SigningKey k : List.of(psp, ledger, policy)) {
                        assertThat(trace).doesNotContain(bare(pub(k)))
                                .doesNotContain(bare(k.text()));
                    }
                });
    }

    private static String stackTrace(Throwable t) {
        java.io.StringWriter out = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(out));
        return out.toString();
    }

    private static final String UNUSABLE = " holds a key that cannot be used: it is in a signature suite this SDK does"
            + " not implement, or its bytes are not a key of its suite";

    /** A partner whose own pin is a key text it cannot use does not start, and the refusal names the property. */
    @Test
    void partnerRefusesAnOwnPinItCannotUse(@TempDir Path dir) throws Exception {
        writePartner(dir);
        for (String unusable : List.of("mldsa44." + bare(pub(policy)), "ed25519.AAAA", policy.text())) {
            Files.writeString(dir.resolve("policy.pub"), unusable + "\n");
            runner.withPropertyValues(partner(dir)).run(context -> {
                assertThat(context).hasFailed();
                assertThat(context.getStartupFailure()).rootCause().hasMessage("paztport.policy-key-path" + UNUSABLE);
                assertThat(quotes(stackTrace(context.getStartupFailure()), unusable)).isFalse();
            });
        }
    }

    /**
     * The files of {@code paztport.partner.client-policy-key-paths}. One that holds no key text is refused, naming
     * the file. One that holds a key text in a suite this SDK implements whose bytes are not a public key of it is
     * refused, naming the property and the file: a private key's file is such a file, and nothing of the key is in
     * the failure or in a log. One in a suite this SDK does not implement is kept, and the registry warns once,
     * naming its place in the list and its suite and never its text.
     */
    @Test
    void partnerClientPinsAreRefusedKeptOrWarnedOfByWhatTheyHold(@TempDir Path dir) throws Exception {
        writePartner(dir);
        String shop = Files.readString(dir.resolve("shop-policy.pub")).trim();
        Path second = dir.resolve("second.pub");
        String[] two = {"paztport.partner.client-policy-key-paths[1]=" + second};
        ListAppender<ILoggingEvent> logged = new ListAppender<>();
        Logger root = (Logger) LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME);
        Level before = root.getLevel();
        logged.start();
        root.addAppender(logged);
        root.setLevel(Level.WARN);
        try {
            Files.writeString(second, bare(shop) + "\n");
            runner.withPropertyValues(partner(dir)).withPropertyValues(two).run(context -> {
                assertThat(context).hasFailed();
                assertThat(context.getStartupFailure()).rootCause().hasMessage(second
                        + ": not a key text (<suite>.<base64url>): a key that names no signature suite was written"
                        + " for an earlier wire version, so make new keys");
                assertThat(stackTrace(context.getStartupFailure())).doesNotContain(bare(shop));
            });
            for (String notAKey : List.of("ed25519.AAAA", "ed25519." + bare(shop).substring(0, 56))) {
                Files.writeString(second, notAKey + "\n");
                runner.withPropertyValues(partner(dir)).withPropertyValues(two).run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().hasMessage(
                            "paztport.partner.client-policy-key-paths: " + second + " holds a key text in the suite"
                                    + " ed25519 whose bytes are not a public key of it");
                });
            }
            // A private key's own file, given as a pin by mistake.
            runner.withPropertyValues(partner(dir)).withPropertyValues(
                    "paztport.partner.client-policy-key-paths[1]=" + dir.resolve("ledger.key")).run(context -> {
                        assertThat(context).hasFailed();
                        assertThat(context.getStartupFailure()).rootCause().hasMessage(
                                "paztport.partner.client-policy-key-paths: " + dir.resolve("ledger.key") + " holds a"
                                        + " key text in the suite ed25519 whose bytes are not a public key of it");
                        assertThat(stackTrace(context.getStartupFailure())).doesNotContain(bare(ledger.text()))
                                .doesNotContain("MC4CAQAwBQYDK2VwBCIEI");
                    });
            assertThat(logged.list).extracting(ILoggingEvent::getFormattedMessage)
                    .noneMatch(line -> line.contains(bare(ledger.text())) || line.contains("MC4CAQAwBQYDK2VwBCIEI")
                            || line.contains(bare(shop)));
            logged.list.clear();

            Files.writeString(second, "mldsa44." + bare(shop) + "\n");
            runner.withPropertyValues(partner(dir)).withPropertyValues(two).run(context -> {
                assertThat(context).hasNotFailed().hasSingleBean(PartnerSessions.class);
                assertThat(logged.list).filteredOn(e -> e.getLoggerName().equals(PartnerSessions.class.getName()))
                        .extracting(ILoggingEvent::getFormattedMessage).containsExactly("pinned client policy key 2"
                                + " of 2 is in the signature suite mldsa44, which this SDK does not implement:"
                                + " nothing verifies under it, so every session under it opens unsafe");
            });
            assertThat(logged.list).extracting(ILoggingEvent::getFormattedMessage)
                    .noneMatch(line -> line.contains(bare(shop)));
        } finally {
            root.detachAppender(logged);
            root.setLevel(before);
        }
    }

    /**
     * An egress whose own pin, or whose partner's pin, is a key text it cannot use does not start, and the refusal
     * names the property that holds the pin and nothing of the pin. A private key's text is one such pin. With
     * both pins usable the same egress starts.
     */
    @Test
    void anEgressRefusesAPinItCannotUseNamingItsProperty(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String[] props = egress(dir);
        withSsl.withPropertyValues(props).run(context ->
                assertThat(context).hasNotFailed().hasSingleBean(BoundaryClient.class));
        String partnerPin = Files.readString(dir.resolve("partner-policy.pub")).trim();
        SigningKey stray = SigningKey.generate();
        for (String unusable : List.of("mldsa44." + bare(partnerPin), "ed25519.AAAA", stray.text())) {
            Files.writeString(dir.resolve("partner-policy.pub"), unusable + "\n");
            withSsl.withPropertyValues(props).run(context -> {
                assertThat(context).hasFailed();
                assertThat(context.getStartupFailure()).rootCause().hasMessage(
                        "paztport.boundary.partner-policy-key-path" + UNUSABLE);
                assertThat(quotes(stackTrace(context.getStartupFailure()), unusable)).isFalse();
            });
        }
        Files.writeString(dir.resolve("partner-policy.pub"), partnerPin + "\n");
        Files.writeString(dir.resolve("policy.pub"), "mldsa44." + bare(pub(policy)) + "\n");
        withSsl.withPropertyValues(props).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().hasMessage("paztport.policy-key-path" + UNUSABLE);
            assertThat(stackTrace(context.getStartupFailure())).doesNotContain(bare(pub(policy)));
        });
    }

    // The policy private key stays offline: replies are signed by the entry service's own key.
    @Test
    void partnerStartsWithNoPolicyPrivateKey(@TempDir Path dir) throws Exception {
        writePartner(dir);
        runner.withPropertyValues(partner(dir))
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(PartnerSessions.class));
    }

    // The partner judges by the system clock alone: an application bean that looks like a clock for it, here one
    // set past the reply certificate's notAfter, would otherwise stop it starting or move its every decision.
    @Test
    void partnerIgnoresAnApplicationClock(@TempDir Path dir) throws Exception {
        writePartner(dir);
        Clock late = Clock.fixed(Instant.ofEpochMilli(System.currentTimeMillis() + 30 * DAY_MS), ZoneOffset.UTC);
        runner.withPropertyValues(partner(dir))
                .withBean("paztportClock", Clock.class, () -> late)
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(PartnerSessions.class));
    }

    @Test
    void partnerNeedsItsKeyAndCertificate(@TempDir Path dir) throws Exception {
        writePartner(dir);
        List<String> props = new ArrayList<>(List.of(partner(dir)));
        props.removeIf(p -> p.startsWith("paztport.key-path=") || p.startsWith("paztport.partner.reply-cert-path="));
        runner.withPropertyValues(props.toArray(String[]::new))
                .run(context -> assertThat(context).hasFailed().getFailure().hasStackTraceContaining(
                        "paztport.partner.enabled is set but these are not: paztport.key-path, "
                                + "paztport.partner.reply-cert-path"));
    }

    // Forged: a keyring that is not signed under the pin. The shared verifier, which every partner has, may refuse
    // it first, so only the shared part of the two messages is asserted.
    @Test
    void partnerKeyringMustVerifyUnderThePin(@TempDir Path dir) throws Exception {
        writePartner(dir);
        SigningKey other = SigningKey.generate();
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                KeyringFile.sign(Map.of("psp", pub(psp)), pub(other), NOT_AFTER, other));
        partnerFails(dir, "does not verify under");
    }

    @Test
    void partnerKeyringMustHoldTheService(@TempDir Path dir) throws Exception {
        writePartner(dir);
        JSON.writeValue(dir.resolve("keyring.json").toFile(),
                KeyringFile.sign(Map.of("ledger", pub(ledger)), pub(policy), NOT_AFTER, policy));
        partnerFails(dir, "paztport.keyring-path has no key for paztport.service-name");
    }

    @Test
    void partnerKeyMustMatchTheKeyring(@TempDir Path dir) throws Exception {
        writePartner(dir);
        partnerFails(dir, "paztport.key-path does not match", "paztport.key-path=" + dir.resolve("ledger.key"));
    }

    @Test
    void partnerRefusesExpiredAtStartup(@TempDir Path dir) throws Exception {
        writePartner(dir);
        JSON.writeValue(dir.resolve("root.json").toFile(), PolicyBuilder.build(List.of(List.of("psp", "ledger")), 4,
                System.currentTimeMillis() - 1, policy).signedRoot());
        partnerFails(dir, "paztport.root-path has expired");
        partnerFails(dir, "re-sign with the policy tool");
    }

    @Test
    void partnerCertificateMustBeThere(@TempDir Path dir) throws Exception {
        writePartner(dir);
        Files.delete(dir.resolve("reply-cert.json"));
        partnerFails(dir, "paztport.partner.reply-cert-path could not be read");
        Files.writeString(dir.resolve("reply-cert.json"), "{\"svc\":\"psp\"}");
        partnerFails(dir, "paztport.partner.reply-cert-path is malformed: " + dir.resolve("reply-cert.json")
                + ": no member key");
        // A key file named in its place: the refusal must not quote it. The key text starts with the fixed Ed25519
        // PKCS#8 header, so that header must not appear anywhere in the failure.
        runner.withPropertyValues(partner(dir))
                .withPropertyValues("paztport.partner.reply-cert-path=" + dir.resolve("psp.key"))
                .run(context -> {
                    assertThat(context).hasFailed().getFailure()
                            .hasStackTraceContaining("paztport.partner.reply-cert-path is malformed");
                    assertThat(stackTrace(context.getStartupFailure())).doesNotContain("MC4CAQAwBQYDK2VwBCIEI")
                            .doesNotContain(bare(psp.text()));
                });
    }

    // Forged: a certificate another policy key issued, made to name this one.
    @Test
    void partnerCertificateMustVerifyUnderThePin(@TempDir Path dir) throws Exception {
        writePartner(dir);
        SigningKey other = SigningKey.generate();
        ReplyCert theirs = ReplyCert.issue(pub(other), "psp", pub(psp), System.currentTimeMillis() + DAY_MS, other);
        writeCert(dir, new ReplyCert(pub(policy), theirs.svc(), theirs.key(), theirs.notAfter(), theirs.sig()));
        partnerFails(dir, "paztport.partner.reply-cert-path does not verify under paztport.policy-key-path");
    }

    @Test
    void partnerCertificateMustNotHaveExpired(@TempDir Path dir) throws Exception {
        writePartner(dir);
        writeCert(dir, ReplyCert.issue(pub(policy), "psp", pub(psp), System.currentTimeMillis() - 1,
                policy));
        partnerFails(dir, "paztport.partner.reply-cert-path has expired");
    }

    @Test
    void partnerCertificateMustBeForThisService(@TempDir Path dir) throws Exception {
        writePartner(dir);
        writeCert(dir, ReplyCert.issue(pub(policy), "ledger", pub(ledger), System.currentTimeMillis() + DAY_MS,
                policy));
        partnerFails(dir, "paztport.partner.reply-cert-path is not for paztport.service-name");
    }

    @Test
    void partnerCertificateMustBeForThisKey(@TempDir Path dir) throws Exception {
        writePartner(dir);
        writeCert(dir, ReplyCert.issue(pub(policy), "psp", pub(ledger), System.currentTimeMillis() + DAY_MS,
                policy));
        partnerFails(dir, "paztport.partner.reply-cert-path is not for the key at paztport.key-path");
    }

    /**
     * What a test server was sent: the path, the client certificate's CN (null over plain HTTP), the chain, and the
     * port the connection came from, which tells one connection from another.
     */
    private record Received(String path, String peer, String chain, int port) {
    }

    /** Answers 204 to everything, after noting what it was sent. */
    private static void record(HttpExchange exchange, String peer, BlockingQueue<Received> received)
            throws IOException {
        received.add(new Received(exchange.getRequestURI().getPath(), peer,
                exchange.getRequestHeaders().getFirst(PaztportHeaders.CHAIN), exchange.getRemoteAddress().getPort()));
        exchange.sendResponseHeaders(204, -1);
        exchange.close();
    }

    /** The shared builder, the stamping customizer and the SSL bundles as an application would have them. */
    private final ApplicationContextRunner withClients = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    PaztportAutoConfiguration.class, SslAutoConfiguration.class, RestClientAutoConfiguration.class));

    /** A verifying service that also stamps, so the shared builder would stamp anything sent through it. */
    private static String[] stampingVerifier(Path dir, String responderUrl) {
        List<String> props = new ArrayList<>(List.of(VERIFIER_PROPS));
        props.addAll(List.of(trust(dir)));
        props.addAll(List.of(
                "paztport.origin=true",
                "paztport.key-path=" + dir.resolve("gateway.key"),
                "paztport.responder-url=" + responderUrl,
                "paztport.event-key-path=" + dir.resolve("gateway.key")));
        return props.toArray(String[]::new);
    }

    private static final AttestationEvent EVENT =
            new AttestationEvent("PEER_MISMATCH", "gateway", "10.0.0.7", "rid-1", false);

    /** Publishes while a request's scope holds an inbound chain, as the filter does when it refuses one. */
    private static void publishInsideARequest(EventPublisher publisher) {
        try (RequestContext.Scope scope = RequestContext.open()) {
            RequestContext.setInboundChain(List.of(Stamp.sign("gateway", "gw-1", "rid-1", 1L, "", "payment",
                    "b", "", "", "", SigningKey.generate())));
            publisher.publish(EVENT);
        }
    }

    @Test
    void eventsAreNeverStamped(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        HttpServer responder = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        responder.createContext("/", exchange -> record(exchange, null, received));
        responder.start();
        try {
            withClients.withPropertyValues(stampingVerifier(dir,
                            "http://127.0.0.1:" + responder.getAddress().getPort()))
                    .run(context -> {
                        assertThat(context).hasBean("paztportRestClientCustomizer");
                        publishInsideARequest(context.getBean(EventPublisher.class));

                        Received event = received.poll(5, TimeUnit.SECONDS);
                        assertThat(event).isNotNull();
                        assertThat(event.path()).isEqualTo("/events");
                        assertThat(event.chain()).as("an event is not a step on the request's path").isNull();
                    });
        } finally {
            responder.stop(0);
        }
    }

    private static SslBundle fixtureBundle(String name) {
        return SslBundle.of(new PemSslStoreBundle(
                PemSslStoreDetails.forCertificate("classpath:tls/" + name + ".crt")
                        .withPrivateKey("classpath:tls/" + name + ".key"),
                PemSslStoreDetails.forCertificate("classpath:tls/ca.crt")));
    }

    /** A server on the loopback address presenting the fixture certificate {@code name}, asking for a client's. */
    private static HttpsServer mutualTlsServer(String name, BlockingQueue<Received> received) throws IOException {
        HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(fixtureBundle(name).createSslContext()) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters ssl = getSSLContext().getDefaultSSLParameters();
                ssl.setNeedClientAuth(true);
                params.setSSLParameters(ssl);
            }
        });
        server.createContext("/", exchange -> {
            String peer;
            try {
                peer = PeerCert.service(
                        (X509Certificate) ((HttpsExchange) exchange).getSSLSession().getPeerCertificates()[0]);
            } catch (SSLPeerUnverifiedException e) {
                peer = null;
            }
            record(exchange, peer, received);
        });
        server.start();
        return server;
    }

    /** The {@code mesh} bundle, presenting orders' certificate and trusting the shop's CA. */
    private static final String[] MESH_BUNDLE = {
        "spring.ssl.bundle.pem.mesh.keystore.certificate=classpath:tls/orders.crt",
        "spring.ssl.bundle.pem.mesh.keystore.private-key=classpath:tls/orders.key",
        "spring.ssl.bundle.pem.mesh.truststore.certificate=classpath:tls/ca.crt",
        "paztport.tls-bundle=mesh"};

    @Test
    void theTlsBundleIsPresentedByTheSharedClientAndTheResponderClient(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        HttpsServer server = mutualTlsServer("payment", received);
        String url = "https://127.0.0.1:" + server.getAddress().getPort();
        try {
            withClients.withPropertyValues(stampingVerifier(dir, url))
                    .withPropertyValues(MESH_BUNDLE)
                    .run(context -> {
                        context.getBean(RestClient.Builder.class).build()
                                .post().uri(url + "/call").body("{}").retrieve().toBodilessEntity();
                        Received call = received.poll(5, TimeUnit.SECONDS);
                        assertThat(call).isNotNull();
                        assertThat(call.peer()).isEqualTo("orders");
                        assertThat(call.chain()).as("and the shared client still stamps").isNotNull();

                        publishInsideARequest(context.getBean(EventPublisher.class));
                        Received event = received.poll(5, TimeUnit.SECONDS);
                        assertThat(event).isNotNull();
                        assertThat(event.path()).isEqualTo("/events");
                        assertThat(event.peer()).isEqualTo("orders");
                        assertThat(event.chain()).isNull();
                    });
        } finally {
            server.stop(0);
        }
    }

    /**
     * One client per application, so the shared builder's clients and the responder client draw on one pool: each
     * builder build and each event reuses the connection the first call opened rather than opening its own. The
     * calls are sequential, so one pool means exactly one connection; two pools would show as two.
     */
    @Test
    void theSharedClientAndTheResponderClientShareOnePool(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        HttpsServer server = mutualTlsServer("payment", received);
        String url = "https://127.0.0.1:" + server.getAddress().getPort();
        try {
            withClients.withPropertyValues(stampingVerifier(dir, url))
                    .withPropertyValues(MESH_BUNDLE)
                    .run(context -> {
                        assertThat(context).hasSingleBean(PooledTlsClient.class);
                        List<Integer> ports = new ArrayList<>();
                        for (int i = 0; i < 3; i++) {
                            context.getBean(RestClient.Builder.class).build()
                                    .post().uri(url + "/call").body("{}").retrieve().toBodilessEntity();
                            publishInsideARequest(context.getBean(EventPublisher.class));
                            for (int j = 0; j < 2; j++) {
                                Received r = received.poll(5, TimeUnit.SECONDS);
                                assertThat(r).isNotNull();
                                ports.add(r.port());
                            }
                        }
                        assertThat(ports).hasSize(6);
                        assertThat(ports.stream().distinct().count()).as("connections for 6 calls: %s", ports)
                                .isEqualTo(1);
                    });
        } finally {
            server.stop(0);
        }
    }

    /**
     * The server's certificate must name the host the call was made to. Orders' certificate is the shop CA's and
     * so trusted, but it names only {@code orders}, so a call to it at {@code 127.0.0.1} fails the handshake.
     */
    @Test
    void theSharedClientChecksTheServersNameAgainstItsCertificate(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        HttpsServer server = mutualTlsServer("orders", received);
        String url = "https://127.0.0.1:" + server.getAddress().getPort();
        try {
            withClients.withPropertyValues(stampingVerifier(dir, url))
                    .withPropertyValues(MESH_BUNDLE)
                    .run(context -> {
                        RestClient client = context.getBean(RestClient.Builder.class).build();
                        assertThatThrownBy(() -> client.post().uri(url + "/call").body("{}").retrieve()
                                .toBodilessEntity())
                                .isInstanceOf(RestClientException.class)
                                .rootCause()
                                .isInstanceOf(CertificateException.class)
                                .hasMessageContaining("127.0.0.1");
                        assertThat(received).as("the server's handler never ran").isEmpty();
                    });
        } finally {
            server.stop(0);
        }
    }

    /**
     * The bundle's files are read when the context starts, so a service whose certificate is not mounted never
     * becomes ready.
     */
    @Test
    void aTlsBundleWhoseFilesAreNotThereFailsTheStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "https://127.0.0.1:1"))
                .withPropertyValues(
                        "spring.ssl.bundle.pem.mesh.keystore.certificate=file:" + dir.resolve("absent.crt"),
                        "spring.ssl.bundle.pem.mesh.keystore.private-key=file:" + dir.resolve("absent.key"),
                        "spring.ssl.bundle.pem.mesh.truststore.certificate=classpath:tls/ca.crt",
                        "paztport.tls-bundle=mesh")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).hasStackTraceContaining("absent.crt");
                });
    }

    @Test
    void aTlsBundleThatDoesNotExistFailsAtStartup(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "https://127.0.0.1:1"))
                .withPropertyValues("paztport.tls-bundle=missing")
                .run(context -> assertThat(context).hasFailed());
    }

    // --- The wiring, as the auto-configuration lays it out ---

    /**
     * The names of the beans the starter defines, sorted. A bean is the starter's when an {@code @Bean} method
     * declared on a class in {@code org.paztport.spring} or a package below it makes it, or when it is the
     * {@link PaztportProperties} that {@code @EnableConfigurationProperties} registers. The configuration classes'
     * own beans are left out: their names follow how the wiring is split into classes, not what it wires. The
     * property sets below add no configuration of their own, so nothing else matches.
     */
    private static List<String> starterBeans(ConfigurableApplicationContext context) {
        ConfigurableListableBeanFactory factory = context.getBeanFactory();
        List<String> names = new ArrayList<>(List.of(context.getBeanNamesForType(PaztportProperties.class)));
        for (String name : factory.getBeanDefinitionNames()) {
            if (factory.getBeanDefinition(name) instanceof AnnotatedBeanDefinition bean
                    && bean.getFactoryMethodMetadata() != null
                    && bean.getFactoryMethodMetadata().getDeclaringClassName().startsWith("org.paztport.spring.")) {
                names.add(name);
            }
        }
        return names.stream().sorted().toList();
    }

    private static void assertStarterBeans(ApplicationContextRunner runner, String... expected) {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(starterBeans(context)).containsExactly(expected);
        });
    }

    /**
     * Each role's beans, by name, since a bean's name is how an application refers to it or replaces it. The lists
     * must stay as they are however the wiring is spread across configuration classes or packages.
     */
    @Test
    void theBeansEachPropertySetCreatesAreAsBefore(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        // None: every service has the inbound filter, the public-writes rule and the intent check.
        assertStarterBeans(runner,
                "paztport-org.paztport.spring.PaztportProperties",
                "paztportBoundaryRequirement",
                "paztportExtensionSettings",
                "paztportInboundFilterRegistration",
                "paztportIntentCheck",
                "paztportIntentHandlers",
                "paztportOriginIntent",
                "paztportPublicWrites");
        // A caller: a key and its proofs.
        assertStarterBeans(runner.withPropertyValues(
                        "paztport.service-name=gateway",
                        "paztport.origin=true",
                        "paztport.key-path=" + dir.resolve("gateway.key"),
                        "paztport.proofs-path=" + dir.resolve("proofs-gateway.json")),
                "paztport-org.paztport.spring.PaztportProperties",
                "paztportBoundaryRequirement",
                "paztportExtensionSettings",
                "paztportInboundFilterRegistration",
                "paztportIntentCheck",
                "paztportIntentHandlers",
                "paztportOriginIntent",
                "paztportProofBundle",
                "paztportPublicWrites",
                "paztportRestClientCustomizer",
                "paztportStamper");
        // Verify on, with a key and the three trust paths.
        assertStarterBeans(runner.withPropertyValues(VERIFIER_PROPS).withPropertyValues(trust(dir))
                        .withPropertyValues("paztport.key-path=" + dir.resolve("gateway.key")),
                "paztport-org.paztport.spring.PaztportProperties",
                "paztportBoundaryRequirement",
                "paztportEventPublisher",
                "paztportExtensionSettings",
                "paztportInboundFilterRegistration",
                "paztportIntentCheck",
                "paztportIntentHandlers",
                "paztportModeHolder",
                "paztportNonceCache",
                "paztportOriginIntent",
                "paztportPublicWrites",
                "paztportResponseVerifier",
                "paztportRestClientCustomizer",
                "paztportStamper",
                "paztportVerifier");
        // The same with a responder and paztport.tls-bundle, as an application would have its clients.
        assertStarterBeans(withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                        .withPropertyValues(MESH_BUNDLE),
                "paztport-org.paztport.spring.PaztportProperties",
                "paztportBoundaryRequirement",
                "paztportEventPublisher",
                "paztportExtensionSettings",
                "paztportInboundFilterRegistration",
                "paztportIntentCheck",
                "paztportIntentHandlers",
                "paztportModeHolder",
                "paztportNonceCache",
                "paztportOriginIntent",
                "paztportPublicWrites",
                "paztportResponseVerifier",
                "paztportRestClientCustomizer",
                "paztportStamper",
                "paztportTlsClient",
                "paztportTlsRestClientCustomizer",
                "paztportVerifier");
        // paztport.boundary.url: an egress to a partner, with everything its client needs.
        Files.writeString(dir.resolve("partner-policy.pub"), pub(SigningKey.generate()) + "\n");
        // Only the blinding key's length is checked at startup.
        Files.writeString(dir.resolve("boundary.key"), Base64Url.encode(new byte[32]) + "\n");
        assertStarterBeans(new ApplicationContextRunner()
                        .withConfiguration(AutoConfigurations.of(SslAutoConfiguration.class,
                                PaztportAutoConfiguration.class))
                        .withPropertyValues(trust(dir))
                        .withPropertyValues(
                                "paztport.service-name=gateway",
                                "paztport.key-path=" + dir.resolve("gateway.key"),
                                "paztport.proofs-path=" + dir.resolve("proofs-gateway.json"),
                                "paztport.boundary.partner=psp",
                                "paztport.boundary.url=https://127.0.0.1:1",
                                "paztport.boundary.tls-bundle=psp",
                                "paztport.boundary.partner-policy-key-path=" + dir.resolve("partner-policy.pub"),
                                "paztport.boundary.blinding-key-path=" + dir.resolve("boundary.key"),
                                "spring.ssl.bundle.pem.psp.keystore.certificate=classpath:tls/payment.crt",
                                "spring.ssl.bundle.pem.psp.keystore.private-key=classpath:tls/payment.key",
                                "spring.ssl.bundle.pem.psp.truststore.certificate=classpath:tls/ca.crt"),
                "paztport-org.paztport.spring.PaztportProperties",
                "paztportBoundaryClient",
                "paztportBoundaryRequirement",
                "paztportExtensionSettings",
                "paztportInboundFilterRegistration",
                "paztportIntentCheck",
                "paztportIntentHandlers",
                "paztportNonceCache",
                "paztportOriginIntent",
                "paztportProofBundle",
                "paztportPublicWrites",
                "paztportResponseVerifier",
                "paztportRestClientCustomizer",
                "paztportStamper",
                "paztportVerifier");
        // paztport.partner.enabled=true: a partner's entry.
        Path partnerDir = Files.createDirectory(dir.resolve("partner"));
        writePartner(partnerDir);
        assertStarterBeans(runner.withPropertyValues(partner(partnerDir)),
                "paztport-org.paztport.spring.PaztportProperties",
                "paztportBoundaryRequirement",
                "paztportExtensionSettings",
                "paztportIntentCheck",
                "paztportIntentHandlers",
                "paztportNonceCache",
                "paztportOriginIntent",
                "paztportPartnerFilterRegistration",
                "paztportPartnerGate",
                "paztportPartnerSessionController",
                "paztportPartnerSessions",
                "paztportPublicWrites",
                "paztportResponseVerifier",
                "paztportRestClientCustomizer",
                "paztportStamper",
                "paztportVerifier");
    }

    // --- Extension settings: stated once, built once, given to every builder ---

    private final ApplicationContextRunner withSsl = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SslAutoConfiguration.class, PaztportAutoConfiguration.class));

    /**
     * An egress to the partner {@code psp}, beside the world {@link #writeWorld} wrote: gateway's key and proofs, the
     * partner's pin and a boundary key, and the bundle presented to the partner. The partner is never called.
     */
    private String[] egress(Path dir) throws IOException {
        Files.writeString(dir.resolve("partner-policy.pub"), pub(SigningKey.generate()) + "\n");
        Files.writeString(dir.resolve("boundary.key"), Base64Url.encode(new byte[32]) + "\n");
        List<String> props = new ArrayList<>(List.of(trust(dir)));
        props.addAll(List.of(
                "paztport.service-name=gateway",
                "paztport.key-path=" + dir.resolve("gateway.key"),
                "paztport.proofs-path=" + dir.resolve("proofs-gateway.json"),
                "paztport.boundary.partner=psp",
                "paztport.boundary.url=https://127.0.0.1:1",
                "paztport.boundary.tls-bundle=psp",
                "paztport.boundary.partner-policy-key-path=" + dir.resolve("partner-policy.pub"),
                "paztport.boundary.blinding-key-path=" + dir.resolve("boundary.key"),
                "spring.ssl.bundle.pem.psp.keystore.certificate=classpath:tls/payment.crt",
                "spring.ssl.bundle.pem.psp.keystore.private-key=classpath:tls/payment.key",
                "spring.ssl.bundle.pem.psp.truststore.certificate=classpath:tls/ca.crt"));
        return props.toArray(String[]::new);
    }

    /**
     * A private field of {@code owner}. The builders keep the settings and the requirement they were given to
     * themselves, and what these tests check is that the one instance the context built reached each of them.
     */
    private static Object field(Object owner, String name) {
        return ReflectionTestUtils.getField(owner, name);
    }

    /** The interceptor the context's stamping customizer puts on a builder. */
    private static OutboundInterceptor interceptor(ApplicationContext context) {
        RestClient.Builder builder = RestClient.builder();
        context.getBean("paztportRestClientCustomizer", RestClientCustomizer.class).customize(builder);
        List<ClientHttpRequestInterceptor> interceptors = new ArrayList<>();
        builder.requestInterceptors(interceptors::addAll);
        assertThat(interceptors).hasSize(1);
        return (OutboundInterceptor) interceptors.get(0);
    }

    // The receiver, the caller, the partner's sessions, the egress and both verifiers hold the one instance the
    // properties built, so none can act on another set than the others (the README's Extensions section).
    @Test
    void oneSettingsInstanceReachesEveryBuilder(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withSsl.withPropertyValues(egress(dir)).withPropertyValues("paztport.extensions.acts-on=influence")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    ExtensionSettings settings = context.getBean(ExtensionSettings.class);
                    assertThat(settings.actsOn()).containsExactly("influence");
                    assertThat(context.getBean(Verifier.class).extensions()).isSameAs(settings);
                    assertThat(context.getBean(ResponseVerifier.class).verifier().extensions()).isSameAs(settings);
                    InboundFilter filter = (InboundFilter) context.getBean("paztportInboundFilterRegistration",
                            FilterRegistrationBean.class).getFilter();
                    assertThat(field(field(filter, "receiver"), "extensions")).isSameAs(settings);
                    assertThat(field(field(interceptor(context), "caller"), "extensions")).isSameAs(settings);
                    assertThat(field(context.getBean(BoundaryClient.class), "extensions")).isSameAs(settings);
                });
        Path partnerDir = Files.createDirectory(dir.resolve("partner"));
        writePartner(partnerDir);
        runner.withPropertyValues(partner(partnerDir)).withPropertyValues("paztport.extensions.acts-on=influence")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    ExtensionSettings settings = context.getBean(ExtensionSettings.class);
                    assertThat(settings.actsOn()).containsExactly("influence");
                    assertThat(field(context.getBean(PartnerSessions.class), "extensions")).isSameAs(settings);
                    assertThat(context.getBean(Verifier.class).extensions()).isSameAs(settings);
                    assertThat(context.getBean(ResponseVerifier.class).verifier().extensions()).isSameAs(settings);
                });
    }

    // ExtensionSettings.of is the one check of the names: what it refuses stops the start, naming the property.
    @Test
    void aNameThatIsNotAnExtensionNameFailsStartUp() {
        for (String property : List.of("paztport.extensions.acts-on=Influence", "paztport.extensions.allowed=a_b")) {
            runner.withPropertyValues(property).run(context -> {
                assertThat(context).hasFailed();
                assertThat(context.getStartupFailure()).hasStackTraceContaining(
                        "paztport.extensions.acts-on or paztport.extensions.allowed is refused")
                        .rootCause().hasMessage("extension settings: a name that is not an extension name");
            });
        }
    }

    // Present and empty, allowed carries no name (check 9b's allowedExtensions, set and empty), so a service cannot
    // act on influence beside it.
    @Test
    void anEmptyAllowedBesideActsOnFailsStartUp() {
        runner.withPropertyValues("paztport.extensions.acts-on=influence", "paztport.extensions.allowed=")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).hasStackTraceContaining("paztport.extensions.allowed")
                            .rootCause()
                            .hasMessage("extension settings: a name in actsOn outside the allowed list");
                });
        // Alone it is a list that carries nothing, which a service acting on nothing may state.
        runner.withPropertyValues("paztport.extensions.allowed=").run(context -> {
            assertThat(context).hasNotFailed();
            ExtensionSettings settings = context.getBean(ExtensionSettings.class);
            assertThat(settings.allowed()).isEmpty();
            assertThat(settings.carries("influence")).isFalse();
        });
    }

    // Absent, allowed is no list (check 9b's allowedExtensions unset): any name is carried, and the service acts on
    // what acts-on says.
    @Test
    void anAbsentAllowedCarriesAnyName() {
        runner.withPropertyValues("paztport.extensions.acts-on=influence").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(PaztportProperties.class).getExtensions().getAllowed()).isNull();
            ExtensionSettings settings = context.getBean(ExtensionSettings.class);
            assertThat(settings.allowed()).isNull();
            assertThat(settings.actsOn()).containsExactly("influence");
            assertThat(settings.carries("influence")).isTrue();
            assertThat(settings.carries("audit")).isTrue();
        });
        // And with nothing set the service acts on no extension, the setting for one no model's content reaches.
        runner.run(context -> assertThat(context.getBean(ExtensionSettings.class).actsOn()).isEmpty());
    }

    /** The own block of a call {@code interceptor} stamps to {@code uri}, outside any request. */
    private static Block ownBlock(OutboundInterceptor interceptor, String uri) throws IOException {
        List<HttpHeaders> sent = new ArrayList<>();
        interceptor.intercept(new MockClientHttpRequest(HttpMethod.POST, URI.create(uri)), new byte[0],
                (request, body) -> {
                    sent.add(HttpHeaders.copyOf(request.getHeaders()));
                    return new MockClientHttpResponse(new byte[0], HttpStatus.OK);
                }).close();
        List<Block> blocks = Block.parseAll(HttpWire.decodeBlocks(sent.get(0).getFirst(PaztportHeaders.EXTENSIONS)));
        return blocks.get(blocks.size() - 1);
    }

    // What a call requires of its receiver goes in its own block's requires (wire.md, Blocks: Requiring), per
    // receiver policy name. Without proofs-path the starter cannot know which receivers the service calls, so a key
    // is not checked against them: payment is the name of no route here.
    @Test
    void requiresPerReceiverReachesTheCaller(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String[] caller = {
            "paztport.service-name=gateway", "paztport.origin=true", "paztport.key-path=" + dir.resolve("gateway.key")};
        runner.withPropertyValues(caller).withPropertyValues("paztport.extensions.requires.payment=influence")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    OutboundInterceptor interceptor = interceptor(context);
                    assertThat(ownBlock(interceptor, "https://payment/pay").requires()).containsExactly("influence");
                    assertThat(ownBlock(interceptor, "https://search/q").requires()).isEmpty();
                });
        runner.withPropertyValues(caller).withPropertyValues("paztport.extensions.requires.payment=Influence")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasStackTraceContaining("paztport.extensions.requires.payment is refused");
                });
    }

    /** The refusal of a {@code requires} key that names no receiver the service's proofs reach. */
    private static String noSuchReceiver(String receiver) {
        return "paztport.extensions.requires." + receiver + " names no receiver this service's proofs reach "
                + "(paztport.proofs-path), so it would require nothing of any call: the key is the receiver's policy "
                + "name, the service a route in the bundle ends at";
    }

    // With proofs, a requires key must be a receiver they reach. The gateway's one route is gateway/orders, so a
    // misspelt orders is refused, and so are two valid service names it does not end at: gateway, a node of that
    // route, and payment, on none.
    @Test
    void withProofsARequiresKeyMustBeAReceiverTheyReach(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        String[] caller = {
            "paztport.service-name=gateway", "paztport.origin=true", "paztport.key-path=" + dir.resolve("gateway.key"),
            "paztport.proofs-path=" + dir.resolve("proofs-gateway.json")};
        runner.withPropertyValues(caller).withPropertyValues("paztport.extensions.requires.orders=influence")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(ownBlock(interceptor(context), "https://orders/o").requires())
                            .containsExactly("influence");
                });
        for (String receiver : List.of("ordrs", "gateway", "payment")) {
            runner.withPropertyValues(caller)
                    .withPropertyValues("paztport.extensions.requires." + receiver + "=influence")
                    .run(context -> {
                        assertThat(context).hasFailed();
                        assertThat(context.getStartupFailure()).rootCause().hasMessage(noSuchReceiver(receiver));
                    });
        }
    }

    // A route that names an operation ends at the operation's service, which is the key: the receiver's policy name.
    @Test
    void aRouteEndingAtAnOperationIsReachedByItsService(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        PolicyBuilder.Result built = PolicyBuilder.build(List.of(List.of("gateway", "orders#place")), 4,
                NOT_AFTER, policy);
        JSON.writeValue(dir.resolve("proofs-ops.json").toFile(), built.bundles().get("gateway"));
        String[] caller = {
            "paztport.service-name=gateway", "paztport.origin=true", "paztport.key-path=" + dir.resolve("gateway.key"),
            "paztport.proofs-path=" + dir.resolve("proofs-ops.json")};
        runner.withPropertyValues(caller).withPropertyValues("paztport.extensions.requires.orders=influence")
                .run(context -> assertThat(context).hasNotFailed());
        runner.withPropertyValues(caller).withPropertyValues("paztport.extensions.requires.gateway=influence")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().hasMessage(noSuchReceiver("gateway"));
                });
    }

    // The egress's requirement and its switch come from paztport.boundary.*, through Requirement.of alone.
    @Test
    void theBoundaryRequirementAndItsSwitchReachTheEgress(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withSsl.withPropertyValues(egress(dir))
                .withPropertyValues("paztport.boundary.requires=influence",
                        "paztport.boundary.continue-without-required=true")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    Requirement requirement = context.getBean(Requirement.class);
                    assertThat(requirement.extensions()).containsExactly("influence");
                    assertThat(requirement.continueWithout()).isTrue();
                    assertThat(field(context.getBean(BoundaryClient.class), "requirement")).isSameAs(requirement);
                });
        withSsl.withPropertyValues(egress(dir)).run(context -> {
            assertThat(context).hasNotFailed();
            Requirement requirement = context.getBean(Requirement.class);
            assertThat(requirement.extensions()).isEmpty();
            assertThat(requirement.continueWithout()).isFalse();
            assertThat(field(context.getBean(BoundaryClient.class), "requirement")).isSameAs(requirement);
        });
        runner.withPropertyValues("paztport.boundary.requires=Influence").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasStackTraceContaining("paztport.boundary.requires is refused")
                    .rootCause().hasMessage("a name that is not an extension name");
        });
    }

    /** Whichever filter a service has runs before any other, so nothing sees a request it has not checked. */
    @Test
    void bothFiltersRegisterFirst(@TempDir Path dir) throws Exception {
        runner.run(context -> {
            FilterRegistrationBean<?> inbound = context.getBean("paztportInboundFilterRegistration",
                    FilterRegistrationBean.class);
            assertThat(inbound.getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE);
            assertThat(inbound.getUrlPatterns()).containsExactly("/*");
        });
        writePartner(dir);
        runner.withPropertyValues(partner(dir)).run(context -> {
            FilterRegistrationBean<?> entry = context.getBean("paztportPartnerFilterRegistration",
                    FilterRegistrationBean.class);
            assertThat(entry.getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE);
            assertThat(entry.getUrlPatterns()).containsExactly("/*");
        });
    }

    /**
     * The order the shared builder is given the starter's two customizers in, which is the order Spring Boot's
     * builder applies them: neither carries an order of its own, so it is the order they are defined in.
     */
    @Test
    void theRestClientCustomizersApplyInTheirOrder(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(
                        "paztport.service-name=gateway", "paztport.key-path=" + dir.resolve("gateway.key"))
                .withPropertyValues(MESH_BUNDLE)
                .run(context -> {
                    Map<String, RestClientCustomizer> byName = context.getBeansOfType(RestClientCustomizer.class);
                    List<String> order = context.getBeanProvider(RestClientCustomizer.class).orderedStream()
                            .map(c -> byName.entrySet().stream().filter(e -> e.getValue() == c)
                                    .map(Map.Entry::getKey).findFirst().orElseThrow())
                            .filter(name -> name.startsWith("paztport"))
                            .toList();
                    assertThat(order)
                            .containsExactly("paztportRestClientCustomizer", "paztportTlsRestClientCustomizer");
                });
    }

    /**
     * {@code paztport.receiver-names} maps the host a call goes to onto the policy name its stamp names, a dotted
     * host as much as a plain one, and in lower case; a host not listed is its own name, lower-cased.
     */
    @Test
    void theReceiverNamesMapAHostToItsPolicyName(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        runner.withPropertyValues(
                        "paztport.service-name=gateway", "paztport.origin=true",
                        "paztport.key-path=" + dir.resolve("gateway.key"),
                        "paztport.receiver-names.orders-internal=orders",
                        "paztport.receiver-names.pay.svc.cluster.local=payment")
                .run(context -> {
                    assertThat(context.getBean(PaztportProperties.class).getReceiverNames())
                            .containsExactlyInAnyOrderEntriesOf(Map.of(
                                    "orders-internal", "orders", "pay.svc.cluster.local", "payment"));
                    RestClient.Builder builder = RestClient.builder();
                    context.getBean(RestClientCustomizer.class).customize(builder);
                    List<String> receivers = new ArrayList<>();
                    MockRestServiceServer.bindTo(builder).build()
                            .expect(ExpectedCount.times(3), anything()).andRespond(request -> {
                                receivers.add(Chains.parse(HttpWire.decodeChain(
                                        request.getHeaders().getFirst(PaztportHeaders.CHAIN)))
                                        .stamps().get(0).rcv());
                                return withSuccess().createResponse(request);
                            });
                    RestClient client = builder.build();
                    for (String uri : List.of("http://orders-internal:8080/x", "https://PAY.svc.cluster.local/x",
                            "http://search:8080/x")) {
                        client.get().uri(uri).retrieve().toBodilessEntity();
                    }
                    assertThat(receivers).containsExactly("orders", "payment", "search");
                });
    }

    /** An application's own sessions take the starter's place, which then defines none. */
    @Test
    void anApplicationsPartnerSessionsReplacesTheStartersOwn(@TempDir Path dir) throws Exception {
        writePartner(dir);
        AtomicReference<PartnerSessions> application = new AtomicReference<>();
        runner.withPropertyValues(partner(dir)).run(context -> application.set(context.getBean(PartnerSessions.class)));
        assertThat(application.get()).isNotNull();

        runner.withPropertyValues(partner(dir))
                .withBean("applicationPartnerSessions", PartnerSessions.class, application::get)
                .run(context -> {
                    assertThat(context).hasNotFailed().hasSingleBean(PartnerSessions.class)
                            .hasBean("applicationPartnerSessions").doesNotHaveBean("paztportPartnerSessions");
                    assertThat(context.getBean(PartnerSessions.class)).isSameAs(application.get());
                });
    }

    // --- Timeouts ---

    /** Far above the small timeouts these tests set, far below a call that waits for ever. */
    private static final Duration PROMPTLY = Duration.ofSeconds(3);

    @Test
    void theTimeoutsDefaultToThirtySecondsForCallsAndTwoForEvents(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .run(context -> {
                    PaztportProperties props = context.getBean(PaztportProperties.class);
                    assertThat(props.getReadTimeoutMs()).isEqualTo(30_000L);
                    assertThat(props.getEventTimeoutMs()).isEqualTo(2_000L);
                    assertThat(context.getBean(PooledTlsClient.class).readTimeout())
                            .isEqualTo(Duration.ofSeconds(30)).isEqualTo(PooledTlsClient.DEFAULT_READ_TIMEOUT);
                    assertThat(EventAccess.timeout((ResponderEventPublisher) context.getBean(EventPublisher.class)))
                            .isEqualTo(Duration.ofSeconds(2));
                });
    }

    @Test
    void theTimeoutsCanBeSet(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .withPropertyValues("paztport.read-timeout-ms=1234", "paztport.event-timeout-ms=567")
                .run(context -> {
                    assertThat(context.getBean(PooledTlsClient.class).readTimeout()).isEqualTo(Duration.ofMillis(1234));
                    assertThat(EventAccess.timeout((ResponderEventPublisher) context.getBean(EventPublisher.class)))
                            .isEqualTo(Duration.ofMillis(567));
                });
    }

    @Test
    void theMeshClientsConnectTimeoutIsOneSecondUnlessSet(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .run(context -> {
                    assertThat(context.getBean(PaztportProperties.class).getConnectTimeoutMs()).isEqualTo(1_000L);
                    assertThat(context.getBean(PooledTlsClient.class).connectTimeout())
                            .isEqualTo(Duration.ofMillis(1000));
                });
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .withPropertyValues("paztport.connect-timeout-ms=250")
                .run(context -> assertThat(context.getBean(PooledTlsClient.class).connectTimeout())
                        .isEqualTo(Duration.ofMillis(250)));
    }

    @Test
    void aConnectTimeoutThatIsNotPositiveFailsAtStartupNamingIt(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .withPropertyValues("paztport.connect-timeout-ms=0")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .hasMessageContaining("paztport.connect-timeout-ms").hasMessageContaining("positive");
                });
    }

    // Two attempts must fit the origin's window: max-age-ms 5000 holds two connects of 2499 ms, not of 2500.
    @Test
    void aConnectTimeoutNotUnderHalfTheOriginWindowFailsAtStartupWhileRetrying(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .hasMessageContaining("paztport.connect-timeout-ms (2500)")
                            .hasMessageContaining("origin window").hasMessageContaining("5000 ms")
                            .hasMessageContaining("paztport.retry-unconnected=false");
                });
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .withPropertyValues("paztport.connect-timeout-ms=2499", "paztport.max-age-ms=5000")
                .run(context -> assertThat(context).hasNotFailed());
        // The origin's window is run-max-age-ms where it is set.
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000",
                        "paztport.run-max-age-ms=6000")
                .run(context -> assertThat(context).hasNotFailed());
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000",
                        "paztport.retry-unconnected=false")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBean(PaztportProperties.class).isRetryUnconnected()).isFalse();
                });
    }

    // Without the starter's TLS client the application's request factory carries the calls,
    // and it may retry on its own.
    @Test
    void withoutTheTlsBundleThereIsNoRetryAndNoCheck(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(retryLinesFromACallToAClosedPort(context, "http")).isEmpty();
                });
        // false is unset, as the TLS client's own condition reads it.
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000",
                        "paztport.tls-bundle=false")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(retryLinesFromACallToAClosedPort(context, "http")).isEmpty();
                });
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .run(context -> assertThat(retryLinesFromACallToAClosedPort(context, "https"))
                        .singleElement().asString().endsWith("receiver=127.0.0.1 failure=connect outcome=retried"));
    }

    // The retry follows paztport.tls-bundle, not any PooledTlsClient bean: without it the shared builder keeps the
    // application's request factory.
    @Test
    void anApplicationsOwnPooledTlsClientGetsNoRetry(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000")
                .withBean(PooledTlsClient.class, () -> PooledTlsClient.of(fixtureBundle("orders")))
                .run(context -> {
                    assertThat(context).hasNotFailed().hasSingleBean(PooledTlsClient.class);
                    assertThat(retryLinesFromACallToAClosedPort(context, "http")).isEmpty();
                });
    }

    /**
     * Under the JDK's jdk.httpclient.enableAllMethodRetry the JDK re-sends a POST too after its connection dies, so the
     * starter builds no retry: a connect timeout that its check would refuse starts, and one line says why.
     */
    @Test
    void theJdksAllMethodRetryTurnsTheRetryOff(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        // The JDK reads the property once, as its exchange class loads: loaded first, no call here sees it on.
        Class.forName("jdk.internal.net.http.MultiExchange");
        String name = "jdk.httpclient.enableAllMethodRetry";
        String before = System.getProperty(name);
        try {
            for (String on : List.of("", "true", "TRUE")) {
                System.setProperty(name, on);
                List<String> lines = infoDuring(OutboundConfiguration.class, () -> withClients
                        .withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                        .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000")
                        .run(context -> assertThat(context).as("[%s]", on).hasNotFailed()));
                assertThat(lines).as("[%s]", on).singleElement().asString()
                        .contains("does not retry calls that never connected").contains(name);
            }
            System.setProperty(name, "false");
            List<String> lines = infoDuring(OutboundConfiguration.class, () -> {
                withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                        .withPropertyValues(MESH_BUNDLE)
                        .withPropertyValues("paztport.connect-timeout-ms=2500", "paztport.max-age-ms=5000")
                        .run(context -> assertThat(context).hasFailed());
                withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                        .withPropertyValues(MESH_BUNDLE)
                        .run(context -> assertThat(retryLinesFromACallToAClosedPort(context, "https")).hasSize(1));
            });
            assertThat(lines).isEmpty();
        } finally {
            if (before == null) {
                System.clearProperty(name);
            } else {
                System.setProperty(name, before);
            }
        }
    }

    /** The INFO lines {@code type}'s logger writes while {@code run} runs. */
    private static List<String> infoDuring(Class<?> type, Runnable run) {
        Logger log = (Logger) LoggerFactory.getLogger(type);
        ListAppender<ILoggingEvent> lines = new ListAppender<>();
        lines.start();
        log.addAppender(lines);
        log.setLevel(Level.INFO);
        try {
            run.run();
        } finally {
            log.detachAppender(lines);
            log.setLevel(null);
        }
        return lines.list.stream().filter(e -> e.getLevel() == Level.INFO).map(ILoggingEvent::getFormattedMessage)
                .toList();
    }

    /** POSTs through the shared builder to a loopback port nothing listens on, and answers the retry lines logged. */
    private static List<String> retryLinesFromACallToAClosedPort(ApplicationContext context, String scheme)
            throws IOException {
        int port;
        try (ServerSocket probe = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            port = probe.getLocalPort();
        }
        Logger trace = (Logger) LoggerFactory.getLogger("PAZTPORT_TRACE");
        ListAppender<ILoggingEvent> lines = new ListAppender<>();
        lines.start();
        trace.addAppender(lines);
        trace.setLevel(Level.INFO);
        trace.setAdditive(false);
        try {
            RestClient client = context.getBean(RestClient.Builder.class).build();
            assertThatThrownBy(() -> client.post().uri(scheme + "://127.0.0.1:" + port + "/call").body("{}")
                    .retrieve().toBodilessEntity()).isInstanceOf(ResourceAccessException.class);
        } finally {
            trace.detachAppender(lines);
            trace.setLevel(null);
            trace.setAdditive(true);
        }
        return lines.list.stream().map(ILoggingEvent::getFormattedMessage)
                .filter(line -> line.startsWith("PAZTPORT_TRACE retry")).toList();
    }

    /** The POST to a closed port is retried once; the scrape names the series the demos' suites read. */
    @Test
    void aRetryShowsInAPrometheusScrapeUnderTheNameTheDemosRead(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients
                .withConfiguration(AutoConfigurations.of(ObservationAutoConfiguration.class,
                        MetricsAutoConfiguration.class, CompositeMeterRegistryAutoConfiguration.class))
                .withBean(PrometheusMeterRegistry.class, () -> new PrometheusMeterRegistry(PrometheusConfig.DEFAULT))
                .withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(retryLinesFromACallToAClosedPort(context, "https")).hasSize(1);

                    String scrape = context.getBean(PrometheusMeterRegistry.class).scrape();
                    assertThat(scrape.lines().filter(line -> line.startsWith("paztport_outbound_retry_seconds_count{")))
                            .singleElement().asString()
                            .contains("failure=\"connect\"").contains("outcome=\"retried\"").endsWith(" 1");
                });
    }

    @Test
    void retryingUnconnectedCallsIsOnByDefault(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                .run(context -> assertThat(context.getBean(PaztportProperties.class).isRetryUnconnected()).isTrue());
    }

    @Test
    void aTimeoutThatIsNotPositiveFailsAtStartupNamingIt(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        for (String value : List.of("0", "-1")) {
            withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                    .withPropertyValues(MESH_BUNDLE).withPropertyValues("paztport.read-timeout-ms=" + value)
                    .run(context -> {
                        assertThat(context).hasFailed();
                        assertThat(context.getStartupFailure()).rootCause()
                                .hasMessageContaining("paztport.read-timeout-ms").hasMessageContaining("positive");
                    });
            // The event client is built with a TLS bundle or without, and refuses it either way.
            for (String[] bundle : List.of(new String[0], MESH_BUNDLE)) {
                withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1"))
                        .withPropertyValues(bundle)
                        .withPropertyValues("paztport.event-timeout-ms=" + value)
                        .run(context -> {
                            assertThat(context).hasFailed();
                            assertThat(context.getStartupFailure()).rootCause()
                                    .hasMessageContaining("paztport.event-timeout-ms")
                                    .hasMessageContaining("positive");
                        });
            }
        }
    }

    /**
     * A responder that takes the connection and never answers must not hold a refusal: the event is given up at
     * the event timeout, the failure logged and swallowed, and the request still refused. Without a TLS bundle,
     * the event client is the starter's own plain one.
     */
    @Test
    @Timeout(10)
    void aRejectedRequestIsRefusedPromptlyWhileTheResponderIsSilent(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        try (SilentPeer responder = new SilentPeer(SilentPeer.Stall.BEFORE_HEADERS)) {
            runner.withPropertyValues(VERIFIER_PROPS)
                    .withPropertyValues(trust(dir))
                    .withPropertyValues(
                            "paztport.responder-url=" + responder.url(),
                            "paztport.event-key-path=" + dir.resolve("gateway.key"),
                            "paztport.event-timeout-ms=300")
                    .run(context -> {
                        @SuppressWarnings("unchecked")
                        InboundFilter filter = ((FilterRegistrationBean<InboundFilter>)
                                context.getBean("paztportInboundFilterRegistration", FilterRegistrationBean.class))
                                .getFilter();
                        MockHttpServletRequest forged = new MockHttpServletRequest("POST", "/pay");
                        forged.setContent("{}".getBytes());
                        MockHttpServletResponse response = new MockHttpServletResponse();

                        long start = System.nanoTime();
                        filter.doFilter(forged, response, new MockFilterChain());
                        Duration took = Duration.ofNanos(System.nanoTime() - start);

                        assertThat(response.getStatus()).isEqualTo(403);
                        assertThat(response.getContentAsString()).contains("CHAIN_MISSING");
                        assertThat(responder.connections()).as("the event was sent").isEqualTo(1);
                        assertThat(took).isGreaterThanOrEqualTo(Duration.ofMillis(250)).isLessThan(PROMPTLY);
                    });
        }
    }

    /** Over the TLS bundle, the event client shares the pooled client, and is still bounded by its own timeout. */
    @Test
    @Timeout(10)
    void anEventOverTheTlsBundleIsGivenUpAtTheEventTimeout(@TempDir Path dir) throws Exception {
        writeWorld(dir);
        try (SilentPeer responder = new SilentPeer(SilentPeer.Stall.BEFORE_HEADERS)) {
            withClients.withPropertyValues(stampingVerifier(dir, responder.url())).withPropertyValues(MESH_BUNDLE)
                    .withPropertyValues("paztport.event-timeout-ms=300")
                    .run(context -> {
                        long start = System.nanoTime();
                        publishInsideARequest(context.getBean(EventPublisher.class));
                        Duration took = Duration.ofNanos(System.nanoTime() - start);

                        assertThat(responder.connections()).isEqualTo(1);
                        assertThat(took).isGreaterThanOrEqualTo(Duration.ofMillis(250)).isLessThan(PROMPTLY);
                    });
        }
    }

    /**
     * A call on the shared builder, which stamps, to a peer that never finishes answering, before its headers or part
     * way through the body, fails at the read timeout, as a timeout. On JDK 27 the JDK's own request timeout would
     * also end the stalled body, so there this passes even without the starter's whole-exchange bound; on JDK 25,
     * which applies a request's timeout only to the headers, it shows that bound.
     */
    @ParameterizedTest
    @EnumSource(SilentPeer.Stall.class)
    @Timeout(10)
    void aCallOnTheSharedBuilderFailsAtTheReadTimeout(SilentPeer.Stall stall, @TempDir Path dir) throws Exception {
        writeWorld(dir);
        try (SilentPeer peer = new SilentPeer(stall)) {
            withClients.withPropertyValues(stampingVerifier(dir, "http://127.0.0.1:1")).withPropertyValues(MESH_BUNDLE)
                    .withPropertyValues("paztport.read-timeout-ms=300")
                    .run(context -> {
                        RestClient client = context.getBean(RestClient.Builder.class).build();
                        long start = System.nanoTime();
                        assertThatThrownBy(() -> client.post().uri(peer.url() + "/call").body("{}").retrieve()
                                .toBodilessEntity())
                                .isInstanceOf(ResourceAccessException.class)
                                .rootCause().isInstanceOfAny(TimeoutException.class, HttpTimeoutException.class);
                        Duration took = Duration.ofNanos(System.nanoTime() - start);
                        assertThat(took).isGreaterThanOrEqualTo(Duration.ofMillis(250)).isLessThan(PROMPTLY);
                    });
        }
    }
}
