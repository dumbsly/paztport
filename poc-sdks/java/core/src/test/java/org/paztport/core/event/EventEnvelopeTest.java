// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.event;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.paztport.core.RawEd25519;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;

class EventEnvelopeTest {

    private final SigningKey key = SigningKey.generate();
    private final byte[] json = "{\"reason\":\"X\"}".getBytes(StandardCharsets.UTF_8);

    @Test
    void signedEnvelopeVerifiesAndCarriesThePayload() {
        EventEnvelope env = EventEnvelope.sign("payment", json, key);
        assertTrue(env.verifiesWith(key.verifyKey()));
        assertArrayEquals(json, env.payloadBytes());
    }

    @Test
    void signatureCoversTheDomainPrefixTheSuiteThenThePayloadString() {
        EventEnvelope env = EventEnvelope.sign("payment", json, key);
        byte[] expected = ("paztport-event\ned25519\n" + env.payload()).getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(expected, EventEnvelope.signingBytes("ed25519", env.payload()));
        assertTrue(RawEd25519.verify(key.verifyKey(), expected, Base64Url.decode(env.sig())));
        // the bare payload, as a stamp-style signature would cover, does not verify
        assertFalse(RawEd25519.verify(key.verifyKey(),
                env.payload().getBytes(StandardCharsets.UTF_8), Base64Url.decode(env.sig())));
    }

    /** An envelope signed over an earlier wire version's bytes, the same but for the suite line, does not verify. */
    @Test
    void anEnvelopeSignedWithoutTheSuiteLineDoesNotVerify() {
        String payload = Base64Url.encode(json);
        byte[] version4 = ("paztport-event\n" + payload).getBytes(StandardCharsets.UTF_8);
        String sig = Base64Url.encode(RawEd25519.sign(key, version4));
        assertTrue(RawEd25519.verify(key.verifyKey(), version4, Base64Url.decode(sig)), "the control");
        assertFalse(new EventEnvelope("payment", payload, sig).verifiesWith(key.verifyKey()));
    }

    /** A key that cannot be used verifies nothing, whichever suite line the signature was made over. */
    @Test
    void nothingVerifiesUnderAKeyInAnotherSuite() {
        EventEnvelope env = EventEnvelope.sign("payment", json, key);
        VerifyKey relabelled = VerifyKey.parse("mldsa44" + key.verifyKey().text().substring(7));
        assertFalse(env.verifiesWith(relabelled), "signed over the ed25519 line");
        String overItsOwn = Base64Url.encode(RawEd25519.sign(key, EventEnvelope.signingBytes("mldsa44",
                env.payload())));
        assertFalse(new EventEnvelope("payment", env.payload(), overItsOwn).verifiesWith(relabelled));
        assertTrue(env.verifiesWith(key.verifyKey()), "the control");
    }

    @Test
    void tamperedOrMalformedEnvelopesDoNotVerify() {
        EventEnvelope env = EventEnvelope.sign("payment", json, key);
        assertFalse(new EventEnvelope("payment", env.payload() + "A", env.sig()).verifiesWith(key.verifyKey()));
        assertFalse(new EventEnvelope("payment", env.payload(), "!!").verifiesWith(key.verifyKey()));
        assertFalse(env.verifiesWith(SigningKey.generate().verifyKey()));
        assertNull(new EventEnvelope("payment", "!!", env.sig()).payloadBytes());
    }

    @Test
    void toJsonIsTheEnvelopesJcsText() {
        EventEnvelope env = new EventEnvelope("pay\u00e9", "e30", "AAAA");
        assertEquals("{\"payload\":\"e30\",\"sig\":\"AAAA\",\"signer\":\"pay\u00e9\"}", env.toJson());
    }
}
