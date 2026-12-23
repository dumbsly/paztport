// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.bench;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;
import org.paztport.core.crypto.Crypto;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.policy.Keyring;
import org.paztport.core.policy.KeyringFile;
import org.paztport.core.policy.MerkleProof;
import org.paztport.core.policy.PolicyBuilder;
import org.paztport.core.policy.ProofBundle;
import org.paztport.core.policy.Routes;
import org.paztport.core.stamp.Block;
import org.paztport.core.stamp.Stamp;
import org.paztport.core.stamp.Stamper;
import org.paztport.http.wire.RequestBinding;

/**
 * The primitives a verifying hop pays for, each timed on its own: one benchmark per timed figure in the cost table
 * of the mesh demo's README. The inputs are built as the mesh builds them, at {@code payment} on the legitimate path
 * {@code gateway -> orders -> payment}: a keyring signed by a policy key, a root over the mesh's routes at the
 * mesh's proof depth, and the two-stamp chain {@code gateway} and {@code orders} sign, with its proof.
 *
 * <p>The settings below are the ones the README's numbers were taken with; JMH's command-line options override
 * them.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(1)
@Warmup(iterations = 3, time = 5)
@Measurement(iterations = 5, time = 5)
public class PrimitivesBenchmark {

    /** Service-level routes: those of the mesh demo's {@code policy/paths.yaml} with every service named alone. */
    private static final List<List<String>> ROUTES = List.of(
            List.of("gateway", "orders", "payment"),
            List.of("gateway", "orders"),
            List.of("gateway", "search"),
            List.of("payment", "psp"),
            List.of("gateway", "tickets"),
            List.of("gateway", "tickets", "assistant"),
            List.of("gateway", "tickets", "assistant", "orders"),
            List.of("gateway", "tickets", "assistant", "payment"),
            List.of("gateway", "tickets", "assistant", "mailer"));

    /** The policy tool's default {@code PAZTPORT_PROOF_DEPTH}. */
    private static final int DEPTH = 8;

    private static final long DAY_MS = 24L * 60 * 60 * 1000;

    private String payMethod;
    private String payTarget;
    private byte[] payBody;
    private String route;
    private byte[] root;
    private MerkleProof proof;
    /** The stamp {@code orders} signed for {@code payment}: the one signed again and verified below. */
    private Stamp stamp;
    private SigningKey ordersKey;
    private VerifyKey ordersPublic;

    @Setup
    public void setUp() {
        SigningKey policy = SigningKey.generate();
        SigningKey gateway = SigningKey.generate();
        SigningKey orders = SigningKey.generate();
        SigningKey payment = SigningKey.generate();
        long notAfter = System.currentTimeMillis() + 7 * DAY_MS;

        Map<String, String> services = new LinkedHashMap<>();
        services.put("gateway", gateway.verifyKey().text());
        services.put("orders", orders.verifyKey().text());
        services.put("payment", payment.verifyKey().text());
        String policyPin = policy.verifyKey().text();
        KeyringFile ringFile = KeyringFile.sign(services, policyPin, notAfter, policy);
        require(ringFile.verifies(policyPin), "the keyring verifies under its pin");
        Keyring keyring = Keyring.fromFile(ringFile);

        PolicyBuilder.Result policyResult = PolicyBuilder.build(ROUTES, DEPTH, notAfter, policy);
        require(policyResult.signedRoot().verify(policy.verifyKey()), "the root verifies under the policy key");
        root = policyResult.signedRoot().rootBytes();
        ProofBundle gatewayBundle = policyResult.bundles().get("gateway");
        ProofBundle ordersBundle = policyResult.bundles().get("orders");

        Stamper gatewayStamper = stamper("gateway", gateway, true);
        Stamper ordersStamper = stamper("orders", orders, false);
        Stamper.Stamped toOrders = gatewayStamper.next(List.of(), "orders",
                RequestBinding.compute("POST", "/orders", utf8("{\"item\":\"widget\"}")), Block.EMPTY, gatewayBundle);
        payMethod = "POST";
        payTarget = "/pay";
        payBody = utf8("{\"amount\":100}");
        Stamper.Stamped toPayment = ordersStamper.next(toOrders.chain(), "payment",
                RequestBinding.compute(payMethod, payTarget, payBody), Block.EMPTY, ordersBundle);
        require(toPayment.chain().size() == 2, "the chain at payment has two stamps");

        route = Routes.join(List.of("gateway", "orders", "payment"));
        proof = MerkleProof.decode(toPayment.proof().encode());
        require(proof.verify(route, root), "the route's proof verifies");

        stamp = toPayment.chain().get(1);
        ordersKey = orders;
        ordersPublic = keyring.keyFor("orders");
        require(stamp.verifiesUnder(ordersPublic), "orders' stamp verifies");
        // Ed25519 signs deterministically, so signing the stamp's fields again gives the stamp itself: the two
        // benchmarks below sign and verify exactly that stamp's signed bytes.
        require(signedAgain().equals(stamp), "the stamp signed again is the stamp");
    }

    /** The stamp's own fields signed again by {@code orders}' key, through the stamp's signer. */
    private Stamp signedAgain() {
        return Stamp.sign(stamp.svc(), stamp.inst(), stamp.rid(), stamp.ts(), stamp.sess(), stamp.rcv(), stamp.bind(),
                stamp.ext(), stamp.proof(), stamp.prev(), ordersKey);
    }

    /** Merkle proof verify (depth 8): the leaf from the salt and the route, then eight node hashes to the root. */
    @Benchmark
    public boolean merkleProofVerify() {
        return proof.verify(route, root);
    }

    /**
     * The request binding of the {@code POST /pay} that {@code orders} sends, the base64url SHA-256 of its method,
     * target and body joined by newlines: what the caller computes to stamp the request and {@code payment}
     * recomputes to check it.
     */
    @Benchmark
    public String requestBinding() {
        return RequestBinding.compute(payMethod, payTarget, payBody);
    }

    /**
     * Ed25519 sign of one stamp, through the stamp's own signer and the suite of the signer's key: the stamp's body
     * is written, the signed bytes are put together (the domain prefix, the suite's name and the body) and signed
     * with the JDK's provider, and the signature is written as base64url.
     */
    @Benchmark
    public Stamp ed25519Sign() {
        return signedAgain();
    }

    /**
     * Ed25519 verify of one stamp's signature, through the stamp's own check and the suite of the signer's key: the
     * stamp's body is written, the signed bytes are put together, the encodings checked by the strict rule, and the
     * equation checked with the JDK's provider.
     */
    @Benchmark
    public boolean ed25519Verify() {
        return stamp.verifiesUnder(ordersPublic);
    }

    /**
     * A stamper as the Spring starter makes one in the mesh: the instance is the container's hostname (12 hex
     * characters under Docker), a random UUID per request id, and the wall clock in milliseconds.
     */
    private static Stamper stamper(String svc, SigningKey key, boolean origin) {
        String inst = HexFormat.of().formatHex(Crypto.randomBytes(6));
        return new Stamper(svc, inst, key, origin, () -> UUID.randomUUID().toString(), System::currentTimeMillis);
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static void require(boolean holds, String what) {
        if (!holds) {
            throw new IllegalStateException("benchmark setup: expected that " + what);
        }
    }
}
