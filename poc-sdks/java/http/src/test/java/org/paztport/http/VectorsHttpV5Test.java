// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Replays the committed {@code spec/vectors/http-v5.json} against the keys and policies in {@code v5.json}.
 * {@link VectorsHttpV5Export} holds the replay, so the builder and this test run the same code; the committed file is
 * pinned to the builder, so neither can drift from it.
 */
class VectorsHttpV5Test {

    private static JsonNode http;
    private static JsonNode core;

    @BeforeAll
    static void load() throws IOException {
        http = VectorsHttpV5Export.load("http-v5.json");
        core = VectorsHttpV5Export.load("v5.json");
    }

    @Test
    void committedMatchesBuilder() throws IOException {
        assertArrayEquals(
                VectorsHttpV5Export.loadBytes("http-v5.json"), VectorsHttpV5Export.render(VectorsHttpV5Export.build()));
    }

    @Test
    void everyCaseGivesTheRecordedAnswer() {
        VectorsHttpV5Export.assertAll(http, core);
    }

    /**
     * Each section holds the cases the replay was written for: the builder and the replay loop over the same
     * sections, so one that had lost its cases in both would check nothing and pass. A case added is added here.
     */
    @Test
    void everySectionHoldsItsCases() {
        Map<String, Integer> want = new LinkedHashMap<>();
        want.put("resultHash", 4);
        want.put("requestBinding", 6);
        want.put("headerNames", 16);
        want.put("responses", 25);
        want.put("boundaryInfluence.salts", 3);
        want.put("boundaryInfluence.reduced", 3);
        want.put("boundaryInfluence.openings", 2);
        want.put("rules.requests", 40);
        want.put("rules.influenceItems", 11);
        want.put("rules.servedUnverified", 23);
        want.put("rules.attestation", 11);
        want.put("rules.peerCertificates", 15);
        want.put("rules.sessionHeader", 11);
        want.put("rules.sessionRegistry", 6);
        want.put("rules.unsafeEndpoints", 8);
        want.put("rules.handshakeErrors", 20);
        want.put("rules.egress", 22);
        want.put("rules.callerInfluence", 12);
        want.put("rules.sessionExpiry", 3);
        want.put("rules.refusals", 7);
        want.put("rules.boundaryRefusals", 12);
        want.put("rules.trustedRecord", 11);
        want.put("rules.partnerTrustedRecord", 10);
        want.put("operations.refused", 34);
        want.put("operations.match", 17);
        want.put("operations.keys", 15);
        want.put("operations.receive", 11);
        Map<String, Integer> got = new LinkedHashMap<>();
        for (String path : want.keySet()) {
            JsonNode section = http;
            for (String part : path.split("\\.")) {
                section = section == null ? null : section.get(part);
            }
            got.put(path, section == null ? -1 : section.size());
        }
        assertEquals(want, got);
    }
}
