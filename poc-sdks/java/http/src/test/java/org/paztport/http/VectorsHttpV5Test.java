// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.http;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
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
}
