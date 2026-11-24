package com.touchque.devicerisk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.devicerisk.internal.TouchqueHttp;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * The transport copied from the main Touchque SDK: it signs like the server and the other SDKs (the shared
 * fixtures), refuses swapped keys and plain http, never follows a redirect, and maps errors the same way.
 */
class TransportTest {
    private static final String RID = "dre_aaaaaaaaaaaaaaaaaaaaaa";

    @Test
    void signatureVectors() {
        ObjectNode fx = Support.fixture("signature-vectors.json");
        assertFalse(fx.get("vectors").isEmpty());
        for (JsonNode v : fx.get("vectors")) {
            String sig = TouchqueHttp.sign(fx.get("secret").asText(), v.get("method").asText(), v.get("signed_path").asText(), v.get("body").asText(),
                    v.get("timestamp").asText(), v.get("nonce").asText());
            assertEquals(v.get("expected_signature").asText(), sig);
        }
    }

    @Test
    void configRefusesSwappedKeysAndPlainHttp() {
        assertThrows(TouchqueConfigException.class, () -> new DeviceRiskClient(new DeviceRiskOptions().apiKey("secret").apiSecret("tq_key")));
        assertThrows(TouchqueConfigException.class, () -> new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_k").apiSecret("s").baseUrl("http://api.example.com")));
        assertNotNull(new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_k").apiSecret("s").baseUrl("http://127.0.0.1:9")));
        assertEquals("https://api.touchque.com", DeviceRiskClient.DEFAULT_BASE_URL);
    }

    @Test
    void requestsAreSignedAndSentToTheBaseUrl() throws Exception {
        AtomicReference<Support.Seen> seen = new AtomicReference<>();
        try (Support.Stub stub = new Support.Stub(s -> {
            seen.set(s);
            return Support.Answer.json(200, Map.of("report", "ok", "stepUp", false));
        })) {
            DeviceRiskClient dr = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl + "/"));
            assertFalse(dr.check(RID).stepUp());
        }
        Support.Seen s = seen.get();
        assertEquals(List.of("POST", "/device-risk/check"), List.of(s.method(), s.path()));
        assertEquals("tq_x", s.header("x-api-key"));
        assertEquals(TouchqueHttp.sign("s", "POST", "/device-risk/check", s.body(), s.header("x-timestamp"), s.header("x-nonce")), s.header("x-signature"));
        assertTrue(s.header("User-Agent").startsWith("touchque-device-risk-java-sdk/"));
    }

    @Test
    void errorsCarryCodeCaseCodeAndRetryAfter() throws Exception {
        try (Support.Stub stub = new Support.Stub(seen -> new Support.Answer(429,
                Map.of("code", "rate_limited", "error", "too_many_requests", "caseCode", "REF-USE"), Map.of("Retry-After", "60")))) {
            DeviceRiskClient dr = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> dr.check(RID));
            assertEquals(List.of(429, "rate_limited", "REF-USE", 60), List.of(e.status(), e.code(), e.caseCode(), e.retryAfter()));
        }
        try (Support.Stub stub = new Support.Stub(seen -> Support.Answer.json(409, Map.of("code", "device_risk_off", "error", "Turn Device risk on in the dashboard.")))) {
            DeviceRiskClient dr = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> dr.check("x"));
            assertEquals(List.of(409, "device_risk_off"), List.of(e.status(), e.code()));
        }
        DeviceRiskClient down = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret("s").baseUrl("http://127.0.0.1:9"));
        assertThrows(TouchqueNetworkException.class, () -> down.getEvent(RID));
        try (Support.Stub stub = new Support.Stub(seen -> new Support.Answer(302, null, Map.of("Location", "https://evil.example/")))) {
            DeviceRiskClient dr = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
            assertEquals(302, assertThrows(TouchqueApiException.class, () -> dr.getEvent(RID)).status());
        }
    }

    @Test
    void eachFeatureRefusalHasItsOwnException() {
        Support.FakeApi api = Support.FakeApi.get();
        Object[][] cases = {
            {"feature_not_in_plan", TouchqueFeatureNotInPlanException.class, TouchqueFeatureException.Reason.NOT_IN_PLAN},
            {"feature_read_only", TouchqueFeatureReadOnlyException.class, TouchqueFeatureException.Reason.READ_ONLY},
            {"feature_off", TouchqueFeatureOffException.class, TouchqueFeatureException.Reason.OFF},
        };
        for (Object[] c : cases) {
            api.reset();
            api.opts(Map.of("featureRefused", c[0], "feature", "device_risk"));
            TouchqueFeatureException e = assertThrows(TouchqueFeatureException.class, () -> api.client().check(RID));
            assertEquals(c[1], e.getClass());
            assertInstanceOf(TouchqueApiException.class, e);
            assertEquals(403, e.status());
            assertEquals("device_risk", e.feature());
            assertEquals(c[2], e.featureReason());
        }
        api.reset();
    }
}
