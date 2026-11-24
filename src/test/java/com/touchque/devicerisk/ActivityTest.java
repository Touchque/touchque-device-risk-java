package com.touchque.devicerisk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.touchque.devicerisk.internal.Json;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** POST /device-risk/activity against the fake API: what the visitor did, never a card number. */
class ActivityTest {
    private final Support.FakeApi api = Support.FakeApi.get();

    @BeforeEach
    void reset() {
        api.reset();
    }

    @Test
    void aFailedSignInIsRecordedAndSentAsItCame() {
        DeviceRiskClient.ActivityResult r = api.client().activity(new DeviceRiskClient.ActivityOptions("login_failed")
                .clientIp("203.0.113.7").externalUsername("ayse@acme.com"));
        assertEquals(new DeviceRiskClient.ActivityResult(true, null, null, List.of()), r);
        assertEquals(Json.parse("{\"type\":\"login_failed\",\"clientIp\":\"203.0.113.7\",\"externalUsername\":\"ayse@acme.com\"}"),
                api.get("/__test/last-device-risk-activity"));
    }

    @Test
    void aFlaggedVisitorTestingCardsRaisesCardTesting() {
        DeviceRiskClient.ActivityResult r = api.client().activity(new DeviceRiskClient.ActivityOptions("payment_attempt")
                .requestId("dre_flaggedaaaaaaaaaaaaaaa").outcome("declined").card("411111", "1111"));
        assertTrue(r.recorded());
        assertEquals("tqv_fakeVisitor00000001", r.visitorId());
        assertEquals(List.of("abuse_card_testing"), r.signals());
        assertEquals(Json.parse("{\"type\":\"payment_attempt\",\"requestId\":\"dre_flaggedaaaaaaaaaaaaaaa\",\"outcome\":\"declined\",\"card\":{\"bin\":\"411111\",\"last4\":\"1111\"}}"),
                api.get("/__test/last-device-risk-activity"));
    }

    @Test
    void aProbedPathAnswersItsClass() {
        DeviceRiskClient.ActivityResult r = api.client().activity(new DeviceRiskClient.ActivityOptions("not_found")
                .visitorId("tqv_aaaaaaaaaaaaaaaaaaaa").path("/admin/login.php"));
        assertEquals("admin", r.pathClass());
        assertEquals("tqv_fakeVisitor00000001", r.visitorId());
    }

    @Test
    void aCardNumberIsRefusedBeforeAnyRequest() {
        String[][] cards = {{"4111111111111111", "1111"}, {"4111 1111 1111 1111", "1111"}, {"411111", "4111-1111-1111-1111"}};
        for (String[] c : cards) {
            TouchqueConfigException e = assertThrows(TouchqueConfigException.class, () -> api.client().activity(
                    new DeviceRiskClient.ActivityOptions("payment_attempt").clientIp("203.0.113.7").card(c[0], c[1])));
            assertTrue(e.getMessage().contains("card number"), e.getMessage());
        }
        assertTrue(api.calls().isEmpty());
    }

    @Test
    void badInputFailsBeforeAnyRequest() {
        DeviceRiskClient dr = api.client();
        List<DeviceRiskClient.ActivityOptions> bad = List.of(
                new DeviceRiskClient.ActivityOptions("tracking").clientIp("203.0.113.7"),
                new DeviceRiskClient.ActivityOptions(null).clientIp("203.0.113.7"),
                new DeviceRiskClient.ActivityOptions("login_failed"),
                new DeviceRiskClient.ActivityOptions("payment_attempt").clientIp("203.0.113.7").outcome("maybe"),
                new DeviceRiskClient.ActivityOptions("payment_attempt").clientIp("203.0.113.7").card("4111", "1111"),
                new DeviceRiskClient.ActivityOptions("payment_attempt").clientIp("203.0.113.7").card("411111", "11"),
                new DeviceRiskClient.ActivityOptions("payment_attempt").clientIp("203.0.113.7").card(null, null),
                new DeviceRiskClient.ActivityOptions("otp_sent").clientIp("203.0.113.7").phone("call me"),
                new DeviceRiskClient.ActivityOptions("not_found").clientIp("203.0.113.7").path("/" + "a".repeat(2048)));
        for (DeviceRiskClient.ActivityOptions o : bad) assertThrows(TouchqueConfigException.class, () -> dr.activity(o));
        assertThrows(TouchqueConfigException.class, () -> dr.activity(null));
        assertTrue(api.calls().isEmpty());
    }

    @Test
    void theAnswerIsReadStrictly() {
        DeviceRiskClient.ActivityResult r = DeviceRiskClient.parseActivity(Json.parse("{\"recorded\":\"yes\",\"visitorId\":7,\"signals\":[\"abuse_probing\",3,\"\",null]}"));
        assertFalse(r.recorded());
        assertNull(r.visitorId());
        assertEquals(List.of("abuse_probing"), r.signals());
        assertFalse(DeviceRiskClient.parseActivity(null).recorded());
    }
}
