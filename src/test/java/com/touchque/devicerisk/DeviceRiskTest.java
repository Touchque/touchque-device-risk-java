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

/**
 * Check, read and search against the fake API: the report goes through untouched and the answer fails toward
 * asking. Same scenarios as the main Touchque SDK's former DeviceRisk tests.
 */
class DeviceRiskTest {
    private final Support.FakeApi api = Support.FakeApi.get();

    @BeforeEach
    void reset() {
        api.reset();
    }

    @Test
    void theFormFieldAsItCameIsAnsweredNeverThrown() {
        for (String value : new String[] {null, ""}) {
            DeviceRiskClient.CheckResult r = api.client().check(DeviceRiskClient.CheckOptions.ofRequest(value).externalUsername("ayse@acme.com"));
            assertEquals("missing", r.report());
            assertEquals(null, r.visitorId());
            assertEquals(List.of("device_identification_missing"), r.signals().stream().map(DeviceRiskClient.Signal::code).toList());
            assertFalse(r.stepUp());
            assertTrue(r.wouldStepUp());
        }
        assertEquals("missing", api.client().check(DeviceRiskClient.CheckOptions.ofReport("")).report());
        assertEquals("unknown", api.client().check("nope").report());
    }

    @Test
    void checkSendsTheReportAndReadsTheAnswer() {
        DeviceRiskClient dr = api.client();
        DeviceRiskClient.CheckResult r = dr.check(DeviceRiskClient.CheckOptions.ofRequest("dre_flaggedaaaaaaaaaaaaaaa").event("sign_up")
                .externalUsername("ayse@acme.com").clientIp("203.0.113.7"));
        assertEquals("ok", r.report());
        assertEquals("tqv_fakeVisitor00000001", r.visitorId());
        assertEquals("DRK-2QX", r.caseCode());
        assertFalse(r.signals().get(0).enforced());
        assertEquals(Json.parse("{\"requestId\":\"dre_flaggedaaaaaaaaaaaaaaa\",\"event\":\"sign_up\",\"externalUsername\":\"ayse@acme.com\",\"clientIp\":\"203.0.113.7\"}"),
                api.calls().get(api.calls().size() - 1).get("body"));
        assertEquals("tqv_fakeVisitor00000001", dr.getEvent("dre_aaaaaaaaaaaaaaaaaaaaaa").get("visitorId").asText());
        assertTrue(dr.check(DeviceRiskClient.CheckOptions.ofReport("REPORT")).signals().isEmpty());
        assertEquals(List.of("device_many_accounts"), r.signals().stream().map(DeviceRiskClient.Signal::code).toList());
        assertFalse(r.stepUp());
        assertTrue(r.wouldStepUp());
        assertEquals("shadow", r.mode());
    }

    @Test
    void badInputFailsBeforeAnyRequest() {
        assertThrows(TouchqueConfigException.class, () -> api.client().check(DeviceRiskClient.CheckOptions.ofReport("r").event("tracking")));
        assertThrows(TouchqueConfigException.class, () -> api.client().check(DeviceRiskClient.CheckOptions.ofReport("r").event(null)));
        assertThrows(TouchqueConfigException.class, () -> api.client().getEvent("../users"));
        assertTrue(api.calls().isEmpty());
    }

    @Test
    void theAnswerFailsTowardAsking() {
        assertTrue(DeviceRiskClient.parseCheck(Json.object()).stepUp());
        assertFalse(DeviceRiskClient.parseCheck(Json.object().put("stepUp", false)).stepUp());
        DeviceRiskClient.CheckResult r = DeviceRiskClient.parseCheck(Json.parse("{\"signals\":[{\"code\":\"device_tampered\",\"text\":\"t\"},null,{\"text\":\"x\"}],\"requires\":\"passkey\"}"));
        assertEquals(1, r.signals().size());
        assertEquals("number_match", r.signals().get(0).strength());
        assertEquals("passkey", r.requires());
        assertEquals("invalid", r.report());
    }

    @Test
    void engineUnavailableComesThroughAndANormalAnswerHasNull() {
        DeviceRiskClient.CheckResult down = DeviceRiskClient.parseCheck(Json.parse("{\"report\":\"ok\",\"signals\":[],\"stepUp\":true,\"wouldStepUp\":true,\"requires\":\"number_match\",\"mode\":\"enforce\",\"engine\":\"unavailable\"}"));
        assertEquals("unavailable", down.engine());
        assertTrue(down.stepUp());
        assertEquals("number_match", down.requires());
        DeviceRiskClient.CheckResult normal = DeviceRiskClient.parseCheck(Json.parse("{\"report\":\"ok\",\"signals\":[],\"stepUp\":false,\"requires\":\"none\",\"mode\":\"shadow\"}"));
        assertNull(normal.engine());
        assertFalse(normal.stepUp());
        assertNull(DeviceRiskClient.parseCheck(Json.parse("{\"engine\":42}")).engine());
    }

    @Test
    void theAddressTheCountsAndABotAnswerComeThrough() {
        DeviceRiskClient.CheckResult r = DeviceRiskClient.parseCheck(Json.parse("{\"report\":\"ok\",\"network\":{\"type\":\"hosting\"},\"velocity\":{\"identifications1h\":2},\"bot\":{\"result\":\"suspected\"}}"));
        assertEquals("hosting", r.network().get("type").asText());
        assertEquals(2, r.velocity().get("identifications1h").asInt());
        assertEquals("suspected", r.bot().get("result").asText());
        assertNull(DeviceRiskClient.parseCheck(Json.parse("{\"network\":\"x\"}")).network());
    }

    @Test
    void theSuspectScoreAndTheAccountDeviceComeThrough() {
        DeviceRiskClient.CheckResult r = DeviceRiskClient.parseCheck(Json.parse("{\"report\":\"ok\",\"visitor\":{\"matchedBy\":\"fpc\"},"
                + "\"accountDevice\":{\"status\":\"likely\",\"visitorId\":\"tqv_aaaaaaaaaaaaaaaaaaaa\"},"
                + "\"suspect\":{\"score\":64,\"band\":\"high\",\"wouldDo\":\"passkey\",\"mode\":\"shadow\",\"reasons\":["
                + "{\"code\":\"abuse_card_testing\",\"points\":40,\"by\":\"site\",\"text\":\"Cards tested\"},"
                + "{\"code\":\"known_browser\",\"points\":-10,\"by\":\"server\",\"text\":\"Known\"},{\"points\":5}]}}"));
        assertEquals("fpc", r.visitor().get("matchedBy").asText());
        assertTrue(DeviceRiskClient.MATCHED_BY.contains("fpc"));
        assertEquals(new DeviceRiskClient.AccountDevice("likely", "tqv_aaaaaaaaaaaaaaaaaaaa", null), r.accountDevice());
        assertEquals(new DeviceRiskClient.Suspect(64, "high", "passkey", "shadow", List.of(
                new DeviceRiskClient.SuspectReason("abuse_card_testing", 40, "site", "Cards tested"),
                new DeviceRiskClient.SuspectReason("known_browser", -10, "server", "Known"))), r.suspect());

        DeviceRiskClient.CheckResult odd = DeviceRiskClient.parseCheck(Json.parse("{\"accountDevice\":{\"status\":\"maybe\"},\"suspect\":{\"score\":250,\"band\":\"extreme\",\"wouldDo\":\"panic\"}}"));
        assertNull(odd.accountDevice());
        assertEquals(new DeviceRiskClient.Suspect(100, null, null, "shadow", List.of()), odd.suspect());
        DeviceRiskClient.CheckResult old = DeviceRiskClient.parseCheck(Json.parse("{\"report\":\"ok\"}"));
        assertNull(old.accountDevice());
        assertNull(old.suspect());
        assertNull(DeviceRiskClient.parseSuspect(Json.parse("\"x\"")));
        assertNull(DeviceRiskClient.parseAccountDevice(Json.parse("{}")));
    }

    @Test
    void searchEventsPagesWithTheOpaqueCursorAndSendsTheFilters() {
        DeviceRiskClient dr = api.client();
        DeviceRiskClient.SearchResult first = dr.searchEvents(new DeviceRiskClient.SearchOptions().account("ada@example.com").stepUp(false).ip("203.0.113.0/24").limit(1));
        assertEquals(List.of("dre_fakeEvent00000000002"), first.events().stream().map(e -> e.get("requestId").asText()).toList());
        assertNull(first.nextCursor());
        assertEquals(Json.parse("{\"account\":\"ada@example.com\",\"stepUp\":\"false\",\"ip\":\"203.0.113.0/24\",\"limit\":\"1\"}"), api.get("/__test/last-device-risk-search"));
        List<String> seen = new java.util.ArrayList<>();
        String cursor = null;
        do {
            DeviceRiskClient.SearchResult page = dr.searchEvents(new DeviceRiskClient.SearchOptions().limit(1).cursor(cursor));
            page.events().forEach(e -> seen.add(e.get("requestId").asText()));
            cursor = page.nextCursor();
        } while (cursor != null);
        assertEquals(List.of("dre_fakeEvent00000000003", "dre_fakeEvent00000000002", "dre_fakeEvent00000000001"), seen);
        assertThrows(TouchqueConfigException.class, () -> new DeviceRiskClient.SearchOptions().limit(101));
    }
}
