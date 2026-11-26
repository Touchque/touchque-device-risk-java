package com.touchque.devicerisk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.touchque.devicerisk.internal.Json;
import java.io.IOException;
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

    /** A school network shared by many browsers, as a newer server answers it (network kind and the shared fields). */
    private static final String SCHOOL_NETWORK = "{\"countryCode\":\"TR\",\"region\":null,\"city\":null,\"accuracyKm\":null,\"timeZone\":\"Europe/Istanbul\","
            + "\"asn\":64500,\"asnOrg\":\"Example University Network\",\"type\":\"isp\",\"proxy\":true,\"tor\":false,\"hosting\":false,\"hostingProvider\":null,"
            + "\"timezoneMismatch\":false,\"kind\":\"education\",\"kindSource\":\"network\",\"vpn\":false,\"shared\":true,"
            + "\"sharedVisitors24h\":100,\"sharedAccounts24h\":10,\"lookAlikeMatching\":false}";

    @Test
    void theNetworkKindAndTheSharedFieldsComeThroughEveryAnswer() throws IOException {
        String rid = "dre_" + "a".repeat(22);
        try (Support.Stub stub = new Support.Stub(s -> Support.Answer.json(200, Json.parse(
                s.path().startsWith("/device-risk/check") ? "{\"report\":\"ok\",\"stepUp\":false,\"network\":" + SCHOOL_NETWORK + "}"
                        : s.path().startsWith("/device-risk/events/") ? "{\"requestId\":\"" + rid + "\",\"network\":" + SCHOOL_NETWORK + "}"
                                : "{\"events\":[{\"requestId\":\"" + rid + "\",\"network\":" + SCHOOL_NETWORK + "}],\"nextCursor\":null}")))) {
            DeviceRiskClient dr = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
            JsonNode n = dr.check(rid).network();
            assertEquals(Json.parse(SCHOOL_NETWORK), n);
            assertEquals(List.of("education", "network"), List.of(n.get("kind").asText(), n.get("kindSource").asText()));
            assertEquals(List.of(false, true, true, false), List.of(n.get("vpn").booleanValue(), n.get("proxy").booleanValue(),
                    n.get("shared").booleanValue(), n.get("lookAlikeMatching").booleanValue()));
            assertEquals(List.of(100, 10), List.of(n.get("sharedVisitors24h").intValue(), n.get("sharedAccounts24h").intValue()));
            assertEquals(Json.parse(SCHOOL_NETWORK), dr.getEvent(rid).get("network"));
            assertEquals(Json.parse(SCHOOL_NETWORK), dr.searchEvents(new DeviceRiskClient.SearchOptions().networkKind("education").shared(true))
                    .events().get(0).get("network"));
        }
        assertTrue(DeviceRiskClient.NETWORK_KINDS.containsAll(List.of("residential", "mobile_carrier", "education", "business", "public_wifi",
                "hosting", "proxy", "vpn", "tor", "relay", "unknown")));
        assertEquals(11, DeviceRiskClient.NETWORK_KINDS.size());

        // Apple's relay, a VPN company, and a kind this SDK does not list yet: each as it came (an open list).
        JsonNode relay = DeviceRiskClient.parseCheck(Json.parse("{\"network\":{\"type\":\"relay\",\"kind\":\"relay\",\"kindSource\":\"address\","
                + "\"vpn\":false,\"shared\":null,\"sharedVisitors24h\":null,\"sharedAccounts24h\":null,\"lookAlikeMatching\":null}}")).network();
        assertEquals(List.of("relay", "relay", "address"), List.of(relay.get("type").asText(), relay.get("kind").asText(), relay.get("kindSource").asText()));
        assertTrue(relay.get("shared").isNull() && relay.get("sharedVisitors24h").isNull() && relay.get("lookAlikeMatching").isNull());
        JsonNode vpn = DeviceRiskClient.parseCheck(Json.parse("{\"network\":{\"type\":\"hosting\",\"kind\":\"vpn\",\"kindSource\":\"network\",\"vpn\":true}}")).network();
        assertTrue(vpn.get("vpn").booleanValue());
        JsonNode future = DeviceRiskClient.parseCheck(Json.parse("{\"network\":{\"type\":\"isp\",\"kind\":\"satellite\",\"kindSource\":\"network\"}}")).network();
        assertEquals("satellite", future.get("kind").asText());
        assertFalse(DeviceRiskClient.NETWORK_KINDS.contains("satellite"));

        // An identification made before network kind (null), and an older server (absent): never a guess from type.
        JsonNode before = DeviceRiskClient.parseCheck(Json.parse("{\"network\":{\"type\":\"isp\",\"kind\":null,\"kindSource\":null,\"vpn\":null}}")).network();
        assertTrue(before.get("kind").isNull() && before.get("vpn").isNull());
        JsonNode old = DeviceRiskClient.parseCheck(Json.parse("{\"network\":{\"type\":\"hosting\",\"tor\":false,\"hosting\":true}}")).network();
        assertTrue(old.path("kind").isMissingNode() && old.path("shared").isMissingNode() && old.path("proxy").isMissingNode());
    }

    @Test
    void searchEventsSendsTheNetworkKindAndSharedFilters() {
        DeviceRiskClient dr = api.client();
        dr.searchEvents(new DeviceRiskClient.SearchOptions().networkKind("education").shared(true).limit(5));
        assertEquals(Json.parse("{\"networkKind\":\"education\",\"shared\":\"true\",\"limit\":\"5\"}"), api.get("/__test/last-device-risk-search"));
        dr.searchEvents(new DeviceRiskClient.SearchOptions().kind("sign_up").networkKind("public_wifi").shared(false));
        assertEquals(Json.parse("{\"kind\":\"sign_up\",\"networkKind\":\"public_wifi\",\"shared\":\"false\"}"), api.get("/__test/last-device-risk-search"));

        // Null and empty leave them out; shared(null) takes the filter back.
        dr.searchEvents(new DeviceRiskClient.SearchOptions().networkKind(null).networkKind("").shared(true).shared(null).account("ada@example.com"));
        assertEquals(Json.parse("{\"account\":\"ada@example.com\"}"), api.get("/__test/last-device-risk-search"));

        // A kind this SDK does not list yet is sent as it is: the server knows its own list.
        dr.searchEvents(new DeviceRiskClient.SearchOptions().networkKind("satellite"));
        assertEquals(Json.parse("{\"networkKind\":\"satellite\"}"), api.get("/__test/last-device-risk-search"));
    }

    @Test
    void anAiAgentsToolsAndTheNewBotReasonsComeThrough() {
        String bot = "{\"result\":\"detected\",\"reasons\":[\"tool_claude_agent\",\"tool_playwright\",\"input_synthetic\",\"agent_pace\",\"headless_window\","
                + "\"emulator\",\"cdp\",\"cdp_input\",\"input_no_focus\",\"insert_text_bulk\",\"scripted_click\",\"agent_claimed\"],\"type\":\"ai_agent\","
                + "\"tools\":[\"claude_agent\",\"comet_agent\",\"genspark_agent\",\"browser_use\",\"stagehand\",\"skyvern\",\"playwright\"],"
                + "\"agent\":null,\"input\":[\"insert_no_keys\",\"agent_pace\"]}";
        DeviceRiskClient.CheckResult r = DeviceRiskClient.parseCheck(Json.parse("{\"report\":\"ok\",\"bot\":" + bot + ",\"signals\":["
                + "{\"code\":\"device_ai_agent\",\"text\":\"An AI agent's marks on the page it drives\",\"strength\":\"number_match\",\"enforced\":false}]}"));
        assertEquals(Json.parse(bot), r.bot());
        assertEquals("ai_agent", r.bot().get("type").asText());
        List<String> tools = new java.util.ArrayList<>();
        r.bot().get("tools").forEach(t -> tools.add(t.asText()));
        assertEquals(List.of("claude_agent", "comet_agent", "genspark_agent", "browser_use", "stagehand", "skyvern", "playwright"), tools);
        List<String> reasons = new java.util.ArrayList<>();
        r.bot().get("reasons").forEach(c -> reasons.add(c.asText()));
        assertTrue(reasons.containsAll(List.of("tool_claude_agent", "headless_window", "emulator", "cdp_input", "input_no_focus", "insert_text_bulk",
                "scripted_click")));
        assertEquals(List.of("device_ai_agent"), r.signals().stream().map(DeviceRiskClient.Signal::code).toList());

        // A tool or a reason this SDK does not know yet comes through as it is.
        JsonNode later = DeviceRiskClient.parseCheck(Json.parse("{\"bot\":{\"result\":\"suspected\",\"reasons\":[\"tool_new_agent\",\"new_reason\"],"
                + "\"tools\":[\"new_agent\"]}}")).bot();
        assertEquals(List.of("tool_new_agent", "new_reason", "new_agent"), List.of(later.get("reasons").get(0).asText(),
                later.get("reasons").get(1).asText(), later.get("tools").get(0).asText()));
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

    @Test
    void theVisitorMarkIsTheMarkApplied() {
        DeviceRiskClient dr = api.client();
        String id = "dre_" + "a".repeat(22);
        String flagged = "dre_flagged" + "a".repeat(15);
        com.fasterxml.jackson.databind.JsonNode v = dr.check(id).visitor();
        assertTrue(v.has("mark") && v.get("mark").isNull(), v.toString());
        assertEquals("none", v.path("status").asText());

        api.opts(java.util.Map.of("deviceMark", "trusted"));
        v = dr.check(id).visitor();
        assertEquals(List.of("trusted", "trusted", "key"), List.of(v.path("status").asText(), v.path("mark").asText(), v.path("matchedBy").asText()));
        v = dr.check(flagged).visitor();
        assertEquals("trusted", v.path("status").asText());
        assertTrue(v.get("mark").isNull(), "never trusted by traits");
        assertEquals("trusted", dr.getEvent(id).path("visitor").path("mark").asText());

        api.opts(java.util.Map.of("deviceMark", "step_up"));
        assertEquals("step_up", dr.check(flagged).visitor().path("mark").asText());

        // A mark other than trusted or step_up reads as null; the answer itself is not changed.
        com.fasterxml.jackson.databind.JsonNode odd = Json.parse("{\"report\":\"ok\",\"visitor\":{\"status\":\"none\",\"mark\":\"allow\"}}");
        assertTrue(DeviceRiskClient.parseCheck(odd).visitor().get("mark").isNull());
        assertEquals("allow", odd.path("visitor").path("mark").asText());
    }
}
