// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.event;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.paztport.core.RawEd25519;
import org.paztport.core.Vectors;
import org.paztport.core.crypto.SigningKey;
import org.paztport.core.crypto.VerifyKey;
import org.paztport.core.encoding.Base64Url;
import org.paztport.core.policy.Keyring;

/**
 * Builds {@code spec/vectors/events.json} and replays it. It is deterministic: the times and ids are fixed, the
 * keys are derived by {@code v5.json}'s rule, and Ed25519 signs deterministically, so {@link #build} reproduces the
 * committed bytes and {@code EventVectorsTest} pins them. The writer is opt-in, and this class is not matched by
 * Surefire's default includes, so name it: {@code (cd poc-sdks/java && mvn -q -pl core test
 * -Dtest=EventVectorsExport -Dpaztport.exportEventVectors=true
 * -Dvectors.out=<repo>/poc-sdks/spec/vectors/events.json -Dsurefire.failIfNoSpecifiedTests=false)}. Every answer,
 * the refusal or acceptance of each {@code verify} case and the verdict of each {@code attributable} case, is written
 * here by hand, from the spec, and {@link #build} replays every case read back from the text it is written as, so the
 * build fails where the verifier gives another. What this SDK computes is an envelope case's {@code payload},
 * {@code signingBytes} and {@code sig}, and the signatures inside the bodies the cases carry; the TypeScript and Go
 * replays compute an envelope's again and hold them to the file.
 */
class EventVectorsExport {

    private static final String ABOUT = "Paztport event conformance vectors: the signed events a verifying service"
            + " sends its responder. Each key's private key is the PKCS#8 DER 302e020100300506032b657004220420 || seed,"
            + " where seed = SHA-256(utf8(\"paztport-v3-vector-key:\" + name)), and its public key is the SPKI DER"
            + " export, each written as its key text, `ed25519.` then the base64url: v5.json's rule, so `payment` is"
            + " the key http-v5.json names `payment`. A key in `keys` with no `priv` is not one of the file's own keys:"
            + " `payment-mldsa44` holds payment's public key bytes under `mldsa44`, a suite no implementation builds,"
            + " and `payment-short` is `ed25519.` over the first 43 of them, which are not a key. Each reads as a key"
            + " text and verifies nothing, so a signer whose only key it is is known and its signature fails"
            + " (BAD_SIGNATURE, not UNKNOWN_SIGNER). An"
            + " envelope case signs `eventJson`, the JCS text of `event`, as `signer` with that signer's key: `payload`"
            + " is the base64url of its UTF-8 bytes, `signingBytes` (base64url) the bytes signed, which are"
            + " utf8(\"paztport-event\\n\") || utf8(\"ed25519\") || 0x0A || utf8(payload), and `sig` the"
            + " signature. Each verify case runs against a fresh `responder`, with its `keyring` (service to public"
            + " key, or, when the case has `keyrings`, those instead: a list of maps from service to the name of a key"
            + " in `keys`, which the responder holds together), its `allowedSigners` and an empty memory of event ids:"
            + " each `earlier` body is offered at its `now`, in order, then `body` is offered `uses` times at the"
            + " case's `now`, and the last result is the one expected: an accepted event has a null `refusal` and the"
            + " `event` read, and a refused one the refusal's name and a null `event`. Bodies are the exact text"
            + " received, and the envelope and the event are each read from their bytes as wire bytes, which must be"
            + " exactly the object's JCS bytes, so a replay hands each body over unchanged. The window is 30000 ms"
            + " either way, and an accepted id is remembered for 60000 ms. Each `attributable` case gives an `event`"
            + " (its seven fields) and whether a responder may act on it, `expected`: the spec's allow-list of reasons,"
            + " with an audit event and an event naming no service or no instance excluded. Ed25519 is deterministic,"
            + " so the file is reproduced byte for byte. Cases may be added; a recorded answer changes only with a"
            + " protocol change.";

    private static final long NOW = 1_767_225_600_000L;
    private static final long WINDOW_MS = 30_000;
    private static final String DOMAIN = "paztport-event\n";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** The key v5.json's rule gives {@code name}: the seed is a hash of the name, the public key follows from it. */
    static SigningKey derive(String name) {
        return RawEd25519.derive(name);
    }

    /** The event a verifier sends for a refusal it attributes, at {@code ts} with id {@code eventId}. */
    private static ResponderEvent event(long ts, String eventId) {
        return new ResponderEvent("PATH_NOT_ALLOWED", "search", "search-1", "rid-event-1", false, ts, eventId);
    }

    private static String signed(String signer, SigningKey key, String eventJson) {
        return EventEnvelope.sign(signer, eventJson.getBytes(StandardCharsets.UTF_8), key).toJson();
    }

    private static String signed(String signer, SigningKey key, ResponderEvent event) {
        return signed(signer, key, event.toJson());
    }

    /** An envelope over {@code payload} as given, signed with the prefix, whatever the payload decodes to. */
    private static String overPayload(String signer, SigningKey key, String payload) {
        String sig = Base64Url.encode(RawEd25519.sign(key, EventEnvelope.signingBytes("ed25519", payload)));
        return new EventEnvelope(signer, payload, sig).toJson();
    }

    private static String b64(String text) {
        return Base64Url.encode(text.getBytes(StandardCharsets.UTF_8));
    }

    private static JsonNode tree(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static ObjectNode build() throws IOException {
        SigningKey payment = derive("payment");
        SigningKey search = derive("search");
        SigningKey paymentNext = derive("payment-next");
        SigningKey pay = payment;

        ObjectNode out = JsonNodeFactory.instance.objectNode();
        out.put("about", ABOUT);
        ObjectNode keys = out.putObject("keys");
        Map<String, SigningKey> pairs = new LinkedHashMap<>();
        pairs.put("payment", payment);
        pairs.put("search", search);
        pairs.put("payment-next", paymentNext);
        for (Map.Entry<String, SigningKey> k : pairs.entrySet()) {
            ObjectNode o = keys.putObject(k.getKey());
            o.put("pub", k.getValue().verifyKey().text());
            o.put("priv", k.getValue().text());
        }
        // Key texts that are not the file's keys, and so have no private key: payment's bytes under another suite's
        // name, and ed25519 over bytes one short of a key.
        String paymentSpki = payment.verifyKey().text().substring("ed25519.".length());
        keys.putObject("payment-mldsa44").put("pub", "mldsa44." + paymentSpki);
        keys.putObject("payment-short").put("pub", "ed25519." + Base64Url.encode(
                Arrays.copyOf(Base64Url.decode(paymentSpki), 43)));

        ArrayNode envelopes = out.putArray("envelope");
        envelopes.add(envelopeCase("attributed refusal", "payment", pay, event(NOW, "event-1")));
        envelopes.add(envelopeCase("audit event naming no one", "payment", pay,
                new ResponderEvent("EXPIRED", "", "", "", true, NOW, "event-2")));
        envelopes.add(envelopeCase("non-ASCII text", "payment", pay,
                new ResponderEvent("PEER_MISMATCH", "search", "10.0.0.7:41000", "rid-é-😀", false, NOW,
                        "event-3")));

        ObjectNode responder = out.putObject("responder");
        ObjectNode keyring = responder.putObject("keyring");
        keyring.put("payment", keys.get("payment").get("pub").asText());
        keyring.put("search", keys.get("search").get("pub").asText());
        responder.putArray("allowedSigners").add("orders").add("payment");

        String good = signed("payment", pay, event(NOW, "event-1"));
        ResponderEvent prefixless = event(NOW, "event-1");
        String prefixlessPayload = b64(prefixless.toJson());
        String bare = new EventEnvelope("payment", prefixlessPayload,
                Base64Url.encode(RawEd25519.sign(pay, prefixlessPayload.getBytes(StandardCharsets.UTF_8)))).toJson();
        // The suites. Each signature here is payment's own Ed25519 signature, so only the bytes signed, or the key
        // the responder holds, is at fault.
        String goodPayload = b64(event(NOW, "event-1").toJson());
        String overVersion4 = new EventEnvelope("payment", goodPayload, Base64Url.encode(RawEd25519.sign(pay,
                (DOMAIN + goodPayload).getBytes(StandardCharsets.UTF_8)))).toJson();
        String overMldsa44 = new EventEnvelope("payment", goodPayload, Base64Url.encode(RawEd25519.sign(pay,
                EventEnvelope.signingBytes("mldsa44", goodPayload)))).toJson();
        EventEnvelope a = EventEnvelope.sign("payment", event(NOW, "event-1").toJson()
                .getBytes(StandardCharsets.UTF_8), pay);
        EventEnvelope b = EventEnvelope.sign("payment", event(NOW, "event-2").toJson()
                .getBytes(StandardCharsets.UTF_8), pay);
        String tampered = new EventEnvelope("payment", b.payload(), a.sig()).toJson();
        String noId = "{\"audit\":false,\"reason\":\"PATH_NOT_ALLOWED\",\"rid\":\"rid-event-1\","
                + "\"suspectInst\":\"search-1\",\"suspectSvc\":\"search\",\"ts\":" + NOW + "}";

        ArrayNode verify = out.putArray("verify");
        verify.add(verifyCase(ACCEPTED, "accepted", out, List.of(), good, NOW, 1));
        verify.add(verifyCase(ACCEPTED, "audit event accepted", out, List.of(),
                signed("payment", pay, new ResponderEvent("EXPIRED", "", "", "", true, NOW, "event-2")), NOW, 1));
        verify.add(verifyCase(ACCEPTED, "at the window, in the past", out, List.of(),
                signed("payment", pay, event(NOW - WINDOW_MS, "event-1")), NOW, 1));
        verify.add(verifyCase(ACCEPTED, "at the window, in the future", out, List.of(),
                signed("payment", pay, event(NOW + WINDOW_MS, "event-1")), NOW, 1));
        verify.add(verifyCase("OUTSIDE_WINDOW", "1 ms past the window, in the past", out, List.of(),
                signed("payment", pay, event(NOW - WINDOW_MS - 1, "event-1")), NOW, 1));
        verify.add(verifyCase("OUTSIDE_WINDOW", "1 ms past the window, in the future", out, List.of(),
                signed("payment", pay, event(NOW + WINDOW_MS + 1, "event-1")), NOW, 1));
        verify.add(verifyCase("REPEATED_EVENT_ID", "replayed", out, List.of(), good, NOW, 2));
        verify.add(verifyCase("REPEATED_EVENT_ID", "same id, new payload", out, List.of(new Earlier(good, NOW)),
                signed("payment", pay, event(NOW + 1, "event-1")), NOW, 1));
        String future = signed("payment", pay, event(NOW + WINDOW_MS, "event-1"));
        verify.add(verifyCase("REPEATED_EVENT_ID", "id remembered while its ts is in the window", out,
                List.of(new Earlier(future, NOW)), future, NOW + 2 * WINDOW_MS, 1));
        verify.add(verifyCase("OUTSIDE_WINDOW", "replay after the window", out, List.of(new Earlier(good, NOW)), good,
                NOW + WINDOW_MS + 1, 1));
        verify.add(verifyCase(ACCEPTED, "a bad signature spends no id", out,
                List.of(new Earlier(new EventEnvelope("payment", a.payload(), "AAAA").toJson(), NOW)), good, NOW, 1));
        String early = signed("payment", pay, event(NOW + WINDOW_MS + 1, "event-1"));
        verify.add(verifyCase(ACCEPTED, "an event outside the window spends no id", out,
                List.of(new Earlier(early, NOW)), early, NOW + 1, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "not JSON", out, List.of(), "not json", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "empty body", out, List.of(), "", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "a JSON array", out, List.of(), "[]", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "JSON null", out, List.of(), "null", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "the event unwrapped",
                out, List.of(), event(NOW, "event-1").toJson(), NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "no sig", out, List.of(),
                "{\"payload\":\"" + a.payload() + "\",\"signer\":\"payment\"}", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "null signer", out, List.of(),
                "{\"payload\":\"" + a.payload() + "\",\"sig\":\"" + a.sig() + "\",\"signer\":null}", NOW, 1));
        verify.add(verifyCase("SIGNER_NOT_ALLOWED", "signer not allowed", out, List.of(),
                signed("search", search, event(NOW, "event-1")), NOW, 1));
        verify.add(verifyCase("SIGNER_NOT_ALLOWED", "signer not allowed, before its signature", out, List.of(),
                new EventEnvelope("search", a.payload(), "AAAA").toJson(), NOW, 1));
        verify.add(verifyCase("UNKNOWN_SIGNER", "allowed signer with no key", out, List.of(),
                signed("orders", pay, event(NOW, "event-1")), NOW, 1));
        verify.add(verifyCase("BAD_SIGNATURE", "wrong signer", out, List.of(),
                signed("payment", search, event(NOW, "event-1")), NOW, 1));
        verify.add(verifyCase("BAD_SIGNATURE", "tampered payload", out, List.of(), tampered, NOW, 1));
        verify.add(verifyCase("BAD_SIGNATURE", "signed without the prefix", out, List.of(), bare, NOW, 1));
        verify.add(verifyCase("BAD_SIGNATURE", "sig not base64url", out, List.of(),
                new EventEnvelope("payment", a.payload(), "!!").toJson(), NOW, 1));
        verify.add(verifyCase("BAD_SIGNATURE", "bad signature, before the window", out, List.of(),
                signed("payment", search, event(NOW - WINDOW_MS - 1, "event-1")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "payload not base64url",
                out, List.of(), overPayload("payment", pay, "!!"),
                NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "payload not JSON", out, List.of(),
                overPayload("payment", pay, b64("not json")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "payload a JSON array", out, List.of(),
                overPayload("payment", pay, b64("[]")), NOW, 1));
        verify.add(verifyCase("NO_EVENT_ID", "no eventId", out, List.of(), signed("payment", pay, noId), NOW, 1));
        verify.add(verifyCase("NO_EVENT_ID", "empty eventId", out, List.of(),
                signed("payment", pay, event(NOW, "")), NOW, 1));
        verify.add(verifyCase("NO_EVENT_ID", "no eventId, outside the window", out, List.of(),
                signed("payment", pay, noId.replace(Long.toString(NOW), Long.toString(NOW - WINDOW_MS - 1))),
                NOW, 1));

        // Read strictly: nothing coerced, filled in or left trailing, in the envelope or the event. Each crafted
        // body and payload is JCS but for the one flaw its name states, so it is refused for that flaw.
        String base = event(NOW, "event-1").toJson();
        String payloadOk = "\"payload\":\"" + a.payload() + "\"";
        String sigOk = "\"sig\":\"" + a.sig() + "\"";
        verify.add(verifyCase("MALFORMED_ENVELOPE", "envelope with trailing text",
                out, List.of(), good + " x", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "envelope with a second value",
                out, List.of(), good + "{}", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "signer as a number", out, List.of(),
                "{" + payloadOk + "," + sigOk + ",\"signer\":1}", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "envelope with another member", out, List.of(),
                "{\"kid\":\"k\"," + payloadOk + "," + sigOk + ",\"signer\":\"payment\"}", NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "event with trailing text", out, List.of(),
                signed("payment", pay, base + " x"), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "ts as a string", out, List.of(), signed("payment", pay,
                base.replace("\"ts\":" + NOW, "\"ts\":\"" + NOW + "\"")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "audit as a number", out, List.of(), signed("payment", pay,
                base.replace("\"audit\":false", "\"audit\":0")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "reason as a number", out, List.of(), signed("payment", pay,
                base.replace("\"reason\":\"PATH_NOT_ALLOWED\"", "\"reason\":3")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "no reason", out, List.of(), signed("payment", pay,
                base.replace("\"reason\":\"PATH_NOT_ALLOWED\",", "")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "no ts", out, List.of(), signed("payment", pay,
                base.replace(",\"ts\":" + NOW, "")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "null reason", out, List.of(), signed("payment", pay,
                base.replace("\"reason\":\"PATH_NOT_ALLOWED\"", "\"reason\":null")), NOW, 1));
        verify.add(verifyCase("NO_EVENT_ID", "null eventId", out, List.of(), signed("payment", pay,
                base.replace("\"eventId\":\"event-1\"", "\"eventId\":null")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "eventId as a number", out, List.of(), signed("payment", pay,
                base.replace("\"eventId\":\"event-1\"", "\"eventId\":1")), NOW, 1));
        verify.add(verifyCase(ACCEPTED, "whitespace eventId", out, List.of(),
                signed("payment", pay, event(NOW, " ")), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "event with another member", out, List.of(), signed("payment", pay,
                base.replace("\"reason\":", "\"peer\":\"search\",\"reason\":")), NOW, 1));
        for (String[] ts : new String[][] {
                {"ts with a fraction", NOW + ".5", "MALFORMED_EVENT"},
                {"ts written with .0", NOW + ".0", "MALFORMED_EVENT"},
                {"ts written with an exponent", "1.7672256E12", "MALFORMED_EVENT"},
                {"ts of 2^53", "9007199254740992", "MALFORMED_EVENT"},
                {"ts of -(2^53)", "-9007199254740992", "MALFORMED_EVENT"},
                {"ts of -(2^63)", "-9223372036854775808", "MALFORMED_EVENT"},
                {"ts of 2^53 - 1, in range", "9007199254740991", "OUTSIDE_WINDOW"},
                {"ts of -(2^53 - 1)", "-9007199254740991", "MALFORMED_EVENT"},
                {"ts with a fraction that rounds to 2^53 - 1", "9007199254740991.4", "MALFORMED_EVENT"},
                {"null ts", "null", "MALFORMED_EVENT"}}) {
            verify.add(verifyCase(ts[2], ts[0], out, List.of(), signed("payment", pay,
                    base.replace("\"ts\":" + NOW, "\"ts\":" + ts[1])), NOW, 1));
        }
        byte[] invalid = base.replace("search-1", "search-\u0001").getBytes(StandardCharsets.UTF_8);
        invalid[base.indexOf("search-1") + "search-".length()] = (byte) 0xFF;
        verify.add(verifyCase("MALFORMED_EVENT", "payload not UTF-8", out, List.of(),
                overPayload("payment", pay, Base64Url.encode(invalid)), NOW, 1));
        byte[] json = base.getBytes(StandardCharsets.UTF_8);
        byte[] bom = new byte[json.length + 3];
        bom[0] = (byte) 0xEF;
        bom[1] = (byte) 0xBB;
        bom[2] = (byte) 0xBF;
        System.arraycopy(json, 0, bom, 3, json.length);
        verify.add(verifyCase("MALFORMED_EVENT", "payload with a byte order mark", out, List.of(),
                overPayload("payment", pay, Base64Url.encode(bom)), NOW, 1));

        // Wire bytes are exactly the object's JCS bytes, so whitespace around one is refused, as a byte order mark is.
        verify.add(verifyCase("MALFORMED_ENVELOPE", "whitespace around the body",
                out, List.of(), " \n\t" + good + "\r\n ", NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "whitespace around the payload", out, List.of(),
                signed("payment", pay, " \n" + base + "\n"), NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "body with a byte order mark",
                out, List.of(), "\uFEFF" + good, NOW, 1));
        // The signature is checked before the payload is read, and the event's members before its id.
        verify.add(verifyCase("BAD_SIGNATURE", "bad signature, payload not base64url", out, List.of(),
                new EventEnvelope("payment", "!!", a.sig()).toJson(), NOW, 1));
        verify.add(verifyCase("BAD_SIGNATURE", "bad signature, payload not JSON", out, List.of(),
                new EventEnvelope("payment", b64("not json"), a.sig()).toJson(), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "no eventId and no reason", out, List.of(), signed("payment", pay,
                noId.replace("\"reason\":\"PATH_NOT_ALLOWED\",", "")), NOW, 1));
        // RFC 3629 UTF-8: "-" written in two bytes, and U+D800 encoded as if it were a character.
        verify.add(verifyCase("MALFORMED_EVENT", "payload with an overlong form",
                out, List.of(), overPayload("payment", pay,
                Base64Url.encode(splice(base, "search-1", new byte[] {'s', 'e', 'a', 'r', 'c', 'h', (byte) 0xC0,
                        (byte) 0xAD, '1'}))), NOW, 1));
        verify.add(verifyCase("MALFORMED_EVENT", "payload with an encoded surrogate",
                out, List.of(), overPayload("payment", pay,
                Base64Url.encode(splice(base, "search-1", new byte[] {'s', (byte) 0xED, (byte) 0xA0, (byte) 0x80}))),
                NOW, 1));
        // Each member's type, one at a time.
        for (String[] t : new String[][] {
                {"null suspectSvc", "\"suspectSvc\":\"search\"", "\"suspectSvc\":null"},
                {"suspectSvc as a number", "\"suspectSvc\":\"search\"", "\"suspectSvc\":1"},
                {"null suspectInst", "\"suspectInst\":\"search-1\"", "\"suspectInst\":null"},
                {"suspectInst as a number", "\"suspectInst\":\"search-1\"", "\"suspectInst\":1"},
                {"null rid", "\"rid\":\"rid-event-1\"", "\"rid\":null"},
                {"rid as a number", "\"rid\":\"rid-event-1\"", "\"rid\":1"},
                {"audit as a string", "\"audit\":false", "\"audit\":\"true\""},
                {"no audit", "\"audit\":false,", ""}}) {
            verify.add(verifyCase("MALFORMED_EVENT", t[0], out, List.of(),
                    signed("payment", pay, base.replace(t[1], t[2])), NOW, 1));
        }
        verify.add(verifyCase("MALFORMED_ENVELOPE", "payload as a number", out, List.of(),
                "{\"payload\":1," + sigOk + ",\"signer\":\"payment\"}", NOW, 1));
        verify.add(verifyCase("MALFORMED_ENVELOPE", "sig as a number", out, List.of(),
                "{" + payloadOk + ",\"sig\":1,\"signer\":\"payment\"}", NOW, 1));

        // A responder may hold several keyrings: a case's `keyrings` replace the file's one, naming keys in `keys`.
        verify.add(verifyCase(ACCEPTED, "a signer known only to the second keyring", out, List.of(),
                signed("payment", paymentNext, event(NOW, "event-1")), NOW, 1,
                List.of(Map.of("search", "search"), Map.of("payment", "payment-next"))));
        verify.add(verifyCase(ACCEPTED, "a signer whose key is the second of two keyrings naming it", out, List.of(),
                signed("payment", paymentNext, event(NOW, "event-1")), NOW, 1,
                List.of(Map.of("payment", "payment"), Map.of("payment", "payment-next"))));
        verify.add(verifyCase("UNKNOWN_SIGNER", "a signer in no keyring", out, List.of(), good, NOW, 1,
                List.of(Map.of("search", "search"), Map.of("orders", "payment-next"))));

        // wire.md, Suites, and verification.md, Receiving an event, checks 3 and 4: answers written by hand.
        verify.add(verifyCase("BAD_SIGNATURE", "signed over version 4's bytes, with no suite line", out,
                List.of(), overVersion4, NOW, 1));
        verify.add(verifyCase("BAD_SIGNATURE",
                "a signer whose only key is in a suite the responder does not implement", out, List.of(),
                overMldsa44, NOW, 1, List.of(Map.of("payment", "payment-mldsa44"))));
        verify.add(verifyCase("BAD_SIGNATURE",
                "a signer whose only key is in a suite the responder does not implement, signed as ed25519", out,
                List.of(), good, NOW, 1, List.of(Map.of("payment", "payment-mldsa44"))));
        verify.add(verifyCase("BAD_SIGNATURE", "a signer whose only key is ed25519 bytes that are not a key",
                out, List.of(), good, NOW, 1, List.of(Map.of("payment", "payment-short"))));
        verify.add(verifyCase(ACCEPTED, "a signer with one unusable and one good key across two keyrings", out,
                List.of(), good, NOW, 1,
                List.of(Map.of("payment", "payment-mldsa44"), Map.of("payment", "payment"))));
        verify.add(verifyCase(ACCEPTED, "a keyring holding a key the responder cannot use still verifies its"
                + " other signers", out, List.of(), good, NOW, 1,
                List.of(ordered("payment", "payment", "search", "payment-mldsa44", "orders", "payment-short"))));
        verify.add(verifyCase("UNKNOWN_SIGNER", "a signer in no keyring, beside a key the responder cannot"
                + " use", out, List.of(), good, NOW, 1, List.of(Map.of("search", "payment-mldsa44"))));

        ArrayNode attributable = out.putArray("attributable");
        for (String reason : List.of("CHAIN_MISSING", "BAD_ORIGIN", "BAD_SIGNATURE", "BROKEN_LINK", "EXPIRED",
                "RID_MISMATCH", "BINDING_MISMATCH", "REPLAY", "PATH_NOT_ALLOWED", "SESSION_UNKNOWN",
                "CLIENT_PATH_NOT_ALLOWED", "EXTENSION_MISMATCH", "PEER_MISMATCH")) {
            attributable.add(attributableCase(reason, reason, "search", "search-1", false, true));
        }
        // wire.md, The event: PROOF_MISMATCH reports what the sender did, so it is attributable when it names one.
        ObjectNode proofMismatch = attributableCase("PROOF_MISMATCH", "PROOF_MISMATCH", "search", "search-1", false,
                true);
        assertTrue(proofMismatch.get("expected").asBoolean() && new ResponderEvent("PROOF_MISMATCH", "search",
                "search-1", "rid-event-1", false, NOW, "event-1").attributable(), "PROOF_MISMATCH is attributable");
        attributable.add(proofMismatch);
        attributable.add(attributableCase("excluded: PROOF_MISMATCH naming no one", "PROOF_MISMATCH", "", "", false,
                false));
        for (String reason : List.of("OK", "INFLUENCE_DENIED", "UNSAFE_SESSION",
                "INFLUENCE_MISMATCH", "EXTENSION_NOT_ALLOWED", "EXTENSION_REQUIRED", "POLICY_EXPIRED", "SCOPE_DENIED",
                "UNCHECKABLE", "TIME_MISMATCH", "OUTSIDE_SESSION", "NOT_A_CODE", "")) {
            attributable.add(attributableCase("excluded: " + (reason.isEmpty() ? "empty reason" : reason), reason,
                    "search", "search-1", false, false));
        }
        attributable.add(attributableCase("excluded: reason in lower case", "path_not_allowed", "search",
                "search-1", false, false));
        attributable.add(attributableCase("excluded: an audit event", "PATH_NOT_ALLOWED", "search", "search-1", true,
                false));
        attributable.add(attributableCase("excluded: no suspectSvc", "PATH_NOT_ALLOWED", "", "search-1", false,
                false));
        attributable.add(attributableCase("excluded: no suspectInst", "PATH_NOT_ALLOWED", "search", "", false,
                false));

        // Replay what was just built, read back from the text it is written as.
        assertAll(Vectors.read(new String(render(out), StandardCharsets.UTF_8)));
        return out;
    }

    private static ObjectNode attributableCase(String name, String reason, String svc, String inst, boolean audit,
            boolean expected) {
        ObjectNode c = JsonNodeFactory.instance.objectNode();
        c.put("name", name);
        c.set("event", tree(new ResponderEvent(reason, svc, inst, "rid-event-1", audit, NOW, "event-1").toJson()));
        c.put("expected", expected);
        return c;
    }

    private record Earlier(String body, long now) {
    }

    /** A keyring of more than one service, in the order given, so the file is the same on every run. */
    private static Map<String, String> ordered(String... servicesAndKeys) {
        Map<String, String> out = new LinkedHashMap<>();
        for (int i = 0; i < servicesAndKeys.length; i += 2) {
            out.put(servicesAndKeys[i], servicesAndKeys[i + 1]);
        }
        return out;
    }

    /** {@code text}'s UTF-8 bytes with the first {@code target} replaced by raw {@code bytes}, valid or not. */
    private static byte[] splice(String text, String target, byte[] bytes) {
        byte[] before = text.substring(0, text.indexOf(target)).getBytes(StandardCharsets.UTF_8);
        byte[] after = text.substring(text.indexOf(target) + target.length()).getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[before.length + bytes.length + after.length];
        System.arraycopy(before, 0, out, 0, before.length);
        System.arraycopy(bytes, 0, out, before.length, bytes.length);
        System.arraycopy(after, 0, out, before.length + bytes.length, after.length);
        return out;
    }

    private static ObjectNode envelopeCase(String name, String signer, SigningKey key, ResponderEvent event) {
        String eventJson = event.toJson();
        EventEnvelope env = EventEnvelope.sign(signer, eventJson.getBytes(StandardCharsets.UTF_8), key);
        ObjectNode c = JsonNodeFactory.instance.objectNode();
        c.put("name", name);
        c.put("signer", signer);
        c.set("event", tree(eventJson));
        c.put("eventJson", eventJson);
        c.put("payload", env.payload());
        c.put("signingBytes", Base64Url.encode(EventEnvelope.signingBytes("ed25519", env.payload())));
        c.put("sig", env.sig());
        return c;
    }

    /** The answer of a verify case whose event is accepted: no refusal. */
    private static final String ACCEPTED = null;

    /**
     * A verify case and its answer, written by hand from verification.md, Receiving an event: {@code refusal}, the
     * first check that fails, or {@link #ACCEPTED}, when the answer is the event the body's payload holds. Nothing
     * here is found by running the verifier; the replay at the end of {@link #build} fails where it gives another.
     */
    private static ObjectNode verifyCase(String refusal, String name, ObjectNode file, List<Earlier> earlier,
            String body, long now, int uses) {
        return verifyCase(refusal, name, file, earlier, body, now, uses, List.of());
    }

    /** As above, with {@code keyrings} (service to key name, one map per keyring) when it has any. */
    private static ObjectNode verifyCase(String refusal, String name, ObjectNode file, List<Earlier> earlier,
            String body, long now, int uses, List<Map<String, String>> keyrings) {
        ObjectNode c = JsonNodeFactory.instance.objectNode();
        c.put("name", name);
        if (!keyrings.isEmpty()) {
            ArrayNode ks = c.putArray("keyrings");
            keyrings.forEach(k -> {
                ObjectNode o = ks.addObject();
                k.forEach(o::put);
            });
        }
        ArrayNode e = c.putArray("earlier");
        for (Earlier x : earlier) {
            e.addObject().put("body", x.body()).put("now", x.now());
        }
        c.put("body", body);
        c.put("now", now);
        c.put("uses", uses);
        ObjectNode want = c.putObject("expected");
        if (refusal == null) {
            want.putNull("refusal");
            // An accepted body is an envelope, and the event accepted is the one its payload's bytes write.
            want.set("event", tree(new String(Base64Url.decode(tree(body).get("payload").asText()),
                    StandardCharsets.UTF_8)));
        } else {
            want.put("refusal", refusal);
            want.putNull("event");
        }
        return c;
    }

    /**
     * Runs a verify case as its fields say, against a fresh responder, the {@code file}'s: the earlier bodies, then
     * the body. The case's {@code keyrings}, each service to a key name in the file's {@code keys}, replace the
     * responder's one {@code keyring} when it has them.
     */
    static EventVerifier.Outcome run(JsonNode file, JsonNode c) {
        JsonNode responder = file.get("responder");
        List<Keyring> keyrings = new ArrayList<>();
        if (c.has("keyrings")) {
            JsonNode keys = file.get("keys");
            c.get("keyrings").forEach(k -> keyrings.add(keyring(k, name -> keys.get(name.asText()).get("pub"))));
        } else {
            keyrings.add(keyring(responder.get("keyring"), pub -> pub));
        }
        Set<String> allowed = new LinkedHashSet<>();
        responder.get("allowedSigners").forEach(s -> allowed.add(s.asText()));
        AtomicLong clock = new AtomicLong();
        EventVerifier verifier = new EventVerifier(keyrings, allowed, clock::get);
        for (JsonNode x : c.get("earlier")) {
            clock.set(x.get("now").asLong());
            verifier.accept(x.get("body").asText());
        }
        clock.set(c.get("now").asLong());
        EventVerifier.Outcome got = null;
        for (int i = 0; i < c.get("uses").asInt(); i++) {
            got = verifier.accept(c.get("body").asText());
        }
        return got;
    }

    /** A keyring of {@code services}, each value giving its service's public key text by {@code pub}. */
    private static Keyring keyring(JsonNode services, UnaryOperator<JsonNode> pub) {
        Map<String, VerifyKey> keys = new TreeMap<>();
        services.properties().forEach(f -> keys.put(f.getKey(),
                VerifyKey.parse(pub.apply(f.getValue()).asText())));
        return Keyring.of(keys);
    }

    /** Checks every case in {@code vectors}, a tree {@link Vectors#read} built, so each text is the file's own. */
    static void assertAll(JsonNode vectors) {
        for (JsonNode c : vectors.get("envelope")) {
            String name = c.get("name").asText();
            SigningKey key = SigningKey.parse(vectors.get("keys").get(c.get("signer").asText()).get("priv").asText());
            String eventJson = c.get("eventJson").asText();
            JsonNode e = c.get("event");
            ResponderEvent fields = new ResponderEvent(e.get("reason").asText(), e.get("suspectSvc").asText(),
                    e.get("suspectInst").asText(), e.get("rid").asText(), e.get("audit").asBoolean(),
                    e.get("ts").asLong(), e.get("eventId").asText());
            assertEquals(eventJson, fields.toJson(), name + ": the event as a sender writes it");
            EventEnvelope env = EventEnvelope.sign(c.get("signer").asText(),
                    eventJson.getBytes(StandardCharsets.UTF_8), key);
            assertEquals(c.get("payload").asText(), env.payload(), name);
            byte[] signing = EventEnvelope.signingBytes("ed25519", env.payload());
            assertEquals(c.get("signingBytes").asText(), Base64Url.encode(signing), name);
            assertEquals(DOMAIN + "ed25519\n" + env.payload(), new String(signing, StandardCharsets.UTF_8), name);
            assertEquals(c.get("sig").asText(), env.sig(), name);
        }
        for (JsonNode c : vectors.get("attributable")) {
            JsonNode e = c.get("event");
            ResponderEvent event = new ResponderEvent(e.get("reason").asText(), e.get("suspectSvc").asText(),
                    e.get("suspectInst").asText(), e.get("rid").asText(), e.get("audit").asBoolean(),
                    e.get("ts").asLong(), e.get("eventId").asText());
            assertEquals(c.get("expected").asBoolean(), event.attributable(), c.get("name").asText());
        }
        for (JsonNode c : vectors.get("verify")) {
            String name = c.get("name").asText();
            EventVerifier.Outcome got = run(vectors, c);
            JsonNode want = c.get("expected");
            if (want.get("refusal").isNull()) {
                assertNull(got.refusal(), name);
                assertEquals(want.get("event"), tree(got.event().toJson()), name);
            } else {
                assertEquals(want.get("refusal").asText(), got.refusal() == null ? null : got.refusal().name(),
                        name);
                assertNull(got.event(), name);
            }
        }
    }

    /** The exact bytes the writer puts in the file: indented JSON and a final newline. */
    static byte[] render(JsonNode built) throws IOException {
        byte[] json = MAPPER.copy().enable(SerializationFeature.INDENT_OUTPUT).writeValueAsBytes(built);
        byte[] out = Arrays.copyOf(json, json.length + 1);
        out[json.length] = '\n';
        return out;
    }

    /** The committed file's bytes, found by walking up from the working directory as {@link Vectors} does. */
    static byte[] loadBytes(String name) throws IOException {
        Path dir = Path.of(System.getProperty("user.dir")).toAbsolutePath();
        for (Path d = dir; d != null; d = d.getParent()) {
            Path candidate = d.resolve("spec/vectors/" + name);
            if (Files.isRegularFile(candidate)) {
                return Files.readAllBytes(candidate);
            }
        }
        throw new IllegalStateException("spec/vectors/" + name + " not found above " + dir);
    }

    @Test
    @EnabledIfSystemProperty(named = "paztport.exportEventVectors", matches = "true")
    void export() throws IOException {
        Path file = Path.of(System.getProperty("vectors.out", "target/events.json"));
        Files.createDirectories(file.toAbsolutePath().getParent());
        Files.write(file, render(build()));
    }
}
