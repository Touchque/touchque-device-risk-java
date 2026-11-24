package com.touchque.devicerisk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.devicerisk.internal.Crypto;
import com.touchque.devicerisk.internal.Json;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import org.junit.jupiter.api.Test;

/** Device risk webhooks: the shared vectors, the freshness window and the replay cache, as in the main SDK. */
class WebhookTest {
    @Test
    void webhookVectors() {
        ObjectNode fx = Support.fixture("webhook-vectors.json");
        DeviceRiskWebhook webhook = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret(fx.get("secret").asText())).webhook();
        for (JsonNode v : fx.get("vectors")) {
            String body = v.get("delivered_body").asText();
            assertEquals(v.get("expected_canonical").asText(), DeviceRiskWebhook.canonicalize(body));
            // The fixtures carry a fixed past timestamp: no freshness check.
            ObjectNode payload = webhook.verify(body, null, 0);
            assertEquals(Json.str(v.get("payload"), "requestId"), Json.str(payload, "requestId"));
        }
    }

    private static String signed(String secret, ObjectNode payload) {
        payload.put("signature", Crypto.hmacHex(secret, DeviceRiskWebhook.canonicalize(Json.write(payload))));
        return Json.write(payload);
    }

    @Test
    void aDeviceRiskEventIsVerifiedOnceAndAChangedOneIsRefused() {
        String secret = "whsec_test";
        DeviceRiskWebhook webhook = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret(secret)).webhook();
        String now = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC).format(Instant.now());
        ObjectNode event = Json.object().put("event", DeviceRiskWebhook.EVENT_DEVICE_RISK_SIGNAL).put("integrationId", "int_1")
                .put("requestId", "dre_aaaaaaaaaaaaaaaaaaaaaa").put("visitorId", "tqv_aaaaaaaaaaaaaaaaaaaa").put("report", "ok")
                .put("timestamp", now).put("jti", "j1");
        event.set("signals", Json.array().add(Json.object().put("code", "device_tampered").put("enforced", true).put("strength", "number_match")));
        String fresh = signed(secret, event);
        DeviceRiskWebhook.MemoryReplayCache cache = new DeviceRiskWebhook.MemoryReplayCache();
        ObjectNode payload = webhook.verify(fresh, null, 300, cache);
        assertEquals("DEVICE_RISK_SIGNAL", Json.str(payload, "event"));
        assertTrue(DeviceRiskWebhook.EVENTS.contains(Json.str(payload, "event")));
        assertEquals("DEVICE_RISK_ALERT", DeviceRiskWebhook.EVENT_DEVICE_RISK_ALERT);
        TouchqueWebhookReplayException replay = assertThrows(TouchqueWebhookReplayException.class, () -> webhook.verify(fresh, null, 300, cache));
        assertEquals("j1", replay.jti());

        String old = signed(secret, Json.object().put("event", "DEVICE_RISK_ALERT").put("timestamp", "2020-01-01T00:00:00.000Z"));
        assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(old, null));
        String tampered = fresh.replace("\"ok\"", "\"replayed\"");
        TouchqueWebhookSignatureException e = assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(tampered, null));
        assertFalse(e.getMessage().toLowerCase().contains("expected"));
        assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify("not json", null));
        assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(signed(secret, Json.object().put("event", "DEVICE_RISK_ALERT")), null));
    }
}
