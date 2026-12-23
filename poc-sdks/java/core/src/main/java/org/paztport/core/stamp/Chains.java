// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.stamp;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.internal.JsonFields;
import org.paztport.core.internal.JsonReader;
import org.paztport.core.internal.JsonValue;
import org.paztport.core.internal.JsonWriter;
import org.paztport.core.policy.Routes;
import org.paztport.core.verify.ReasonCode;

/**
 * Reads a chain off the wire, strictly: check 1 of the live order (spec verification.md, The live order). The
 * chain's text must be the JCS text of an array of stamps, each with exactly the stamp's members, and it never
 * throws; every malformed input, text that is not JSON included, comes back as a {@link ParsedChain} carrying
 * {@code CHAIN_MISSING}.
 */
public final class Chains {

    private static final Set<String> MEMBERS =
            Set.of("v", "svc", "inst", "rid", "ts", "sess", "rcv", "bind", "ext", "proof", "prev", "sig");

    private Chains() {
    }

    /**
     * Check 1: the chain is read from its bytes (spec wire.md, Chains and Stamp field rules): the JCS text of a
     * non-empty array of stamps, each with exactly the stamp's members, {@code v} {@link Stamp#VERSION}, {@code ts} a
     * protocol integer, the rest strings, {@code sig} canonical base64url. Anything else, null included, is
     * {@code CHAIN_MISSING}: a stamp of an earlier version, or one with no {@code proof}, among them. A field holding
     * {@code |} reads, and no length is checked: a {@code sig}'s is its key's suite's to judge, and {@code ext},
     * {@code proof} and {@code prev} are never decoded, only compared as text.
     */
    public static ParsedChain parse(String json) {
        if (json == null) {
            return ParsedChain.fail(ReasonCode.CHAIN_MISSING);
        }
        List<Stamp> out = new ArrayList<>();
        try {
            List<JsonValue> stamps = JsonFields.array(JsonReader.wireText(json));
            if (stamps.isEmpty()) {
                return ParsedChain.fail(ReasonCode.CHAIN_MISSING);
            }
            for (JsonValue item : stamps) {
                out.add(stamp(item));
            }
        } catch (IllegalArgumentException e) {
            return ParsedChain.fail(ReasonCode.CHAIN_MISSING);
        }
        return new ParsedChain(out, null);
    }

    /**
     * Whether a stamp's {@code rcv} addresses the service {@code svc}: the name itself, or the name, {@code #} and an
     * operation name ({@link Routes#isValidOperation}). An empty or invalid operation, or a longer service name, is
     * not addressed to it.
     */
    public static boolean addressedTo(String rcv, String svc) {
        return rcv.equals(svc)
                || (rcv.startsWith(svc + "#") && Routes.isValidOperation(rcv.substring(svc.length() + 1)));
    }

    /**
     * The route a chain takes: the first stamp's service, then each stamp's {@code rcv}, so an operation a hop names
     * is part of the route. With {@code receiverInRoute} false the last {@code rcv} is left off.
     */
    public static String route(List<Stamp> stamps, boolean receiverInRoute) {
        List<String> nodes = new ArrayList<>();
        nodes.add(stamps.get(0).svc());
        for (int i = 0; i < stamps.size(); i++) {
            if (receiverInRoute || i + 1 < stamps.size()) {
                nodes.add(stamps.get(i).rcv());
            }
        }
        return Routes.join(nodes);
    }

    /** The wire form of a chain: a JSON array of the stamps, origin first, each as {@link Stamp#toJson()}. */
    public static String toJson(List<Stamp> chain) {
        return JsonWriter.text(tree(chain));
    }

    /** The chain as a JSON value. */
    static JsonValue.Arr tree(List<Stamp> chain) {
        return new JsonValue.Arr(chain.stream().map(s -> (JsonValue) s.tree()).toList());
    }

    /** One stamp by the stamp's schema; throws {@link IllegalArgumentException} naming the member it refuses. */
    private static Stamp stamp(JsonValue item) {
        JsonValue.Obj o = JsonFields.object(item);
        JsonFields.exactly(o, MEMBERS, Set.of());
        if (JsonFields.integer(o, "v") != Stamp.VERSION) {
            throw new IllegalArgumentException("member v is not " + Stamp.VERSION);
        }
        String sig = JsonFields.string(o, "sig");
        try {
            Base64Url.decode(sig);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("member sig is not canonical base64url");
        }
        return new Stamp(JsonFields.string(o, "svc"), JsonFields.string(o, "inst"), JsonFields.string(o, "rid"),
                JsonFields.integer(o, "ts"), JsonFields.string(o, "sess"), JsonFields.string(o, "rcv"),
                JsonFields.string(o, "bind"), JsonFields.string(o, "ext"), JsonFields.string(o, "proof"),
                JsonFields.string(o, "prev"), sig);
    }
}
