package com.touchque.devicerisk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.touchque.devicerisk.internal.Json;
import com.touchque.devicerisk.internal.TouchqueHttp;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * POST /device-risk/bot-check against a local stub: the request is the contract's, secret headers go empty with their
 * names and places kept, the order received is kept, the limits hold before any request, and the answer is read
 * without losing what this SDK does not know yet.
 */
class BotCheckTest {
    private static final String UA = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot";

    /** A ChatGPT-User proven by OpenAI's published addresses. */
    private static final String VERIFIED = "{\"bot\":{\"result\":\"detected\",\"category\":\"ai_assistant\",\"provider\":\"OpenAI\","
            + "\"name\":\"ChatGPT-User\",\"identity\":\"verified\",\"verifiedBy\":\"ip_list\",\"confidence\":\"high\","
            + "\"rule\":\"directory.chatgpt_user\",\"reasons\":[{\"code\":\"ua_token\",\"text\":\"The user agent names ChatGPT-User.\"},"
            + "{\"code\":\"ip_list\",\"text\":\"The address is on OpenAI's published list for ChatGPT-User.\"}]},"
            + "\"network\":{\"asn\":8075,\"asnOrg\":\"Microsoft Corporation\",\"countryCode\":\"US\",\"hosting\":true},"
            + "\"suggestion\":\"allow\",\"rulesVersion\":\"2026.11.25-1\"}";

    /** A local stub giving every request the same answer, and the requests it saw. */
    private static final class Api implements AutoCloseable {
        final List<Support.Seen> seen = new CopyOnWriteArrayList<>();
        final Support.Stub stub;
        final DeviceRiskClient client;

        Api(Support.Answer answer) throws IOException {
            stub = new Support.Stub(s -> {
                seen.add(s);
                return answer;
            });
            client = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
        }

        static Api verified() throws IOException {
            return new Api(Support.Answer.json(200, Json.parse(VERIFIED)));
        }

        /** The JSON body of the last request. */
        JsonNode body() {
            return Json.parse(seen.get(seen.size() - 1).body());
        }

        @Override
        public void close() {
            stub.close();
        }
    }

    @Test
    void theRequestIsTheContractsAndTheAnswerIsTyped() throws IOException {
        try (Api api = Api.verified()) {
            BotCheckResult r = api.client.botCheck(BotCheckRequest.builder()
                    .ip(" 9.129.4.20 ")
                    .header("Host", "shop.example")
                    .header("User-Agent", UA)
                    .header("Accept", "*/*")
                    .method("GET")
                    .url("https://ada:hunter2@shop.example:8443/checkout/cart?email=ada%40example.com#pay")
                    .httpVersion("HTTP/1.1")
                    .tls("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", "t13d1516h2_8daaf6152771_02713d6af862")
                    .build());
            Support.Seen s = api.seen.get(0);
            assertEquals(List.of("POST", "/device-risk/bot-check"), List.of(s.method(), s.path()));
            assertEquals(TouchqueHttp.sign("s", "POST", "/device-risk/bot-check", s.body(), s.header("x-timestamp"), s.header("x-nonce")),
                    s.header("x-signature"));
            assertEquals(Json.parse("{\"ip\":\"9.129.4.20\",\"headers\":[[\"Host\",\"shop.example\"],[\"User-Agent\"," + Json.jsString(UA) + "],"
                    + "[\"Accept\",\"*/*\"]],\"method\":\"GET\",\"url\":\"https://shop.example:8443/checkout/cart\",\"httpVersion\":\"1.1\","
                    + "\"tls\":{\"ciphers\":\"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384\",\"ja4\":\"t13d1516h2_8daaf6152771_02713d6af862\"}}"),
                    api.body());
            for (String dropped : new String[] {"hunter2", "email=", "#pay"}) assertFalse(s.body().contains(dropped), dropped);

            assertEquals(new BotCheckResult.Bot("detected", "ai_assistant", "OpenAI", "ChatGPT-User", "verified", "ip_list", "high",
                    "directory.chatgpt_user", List.of(new BotCheckResult.Reason("ua_token", "The user agent names ChatGPT-User."),
                            new BotCheckResult.Reason("ip_list", "The address is on OpenAI's published list for ChatGPT-User."))), r.bot());
            assertEquals(new BotCheckResult.Network(8075L, "Microsoft Corporation", "US", true), r.network());
            assertEquals(List.of("allow", "2026.11.25-1"), List.of(r.suggestion(), r.rulesVersion()));
            assertEquals(Json.parse(VERIFIED), r.raw());

            // Only ip and headers are required; the rest is left out, never sent empty.
            api.client.botCheck(BotCheckRequest.builder().ip("2001:db8::7").header("User-Agent", "curl/8.7.1").method(" ").url("").build());
            assertEquals(Json.parse("{\"ip\":\"2001:db8::7\",\"headers\":[[\"User-Agent\",\"curl/8.7.1\"]]}"), api.body());
        }
    }

    @Test
    void secretHeadersGoEmptyWithTheirNamesAndPlacesKept() throws IOException {
        try (Api api = Api.verified()) {
            api.client.botCheck(BotCheckRequest.builder().ip("203.0.113.7")
                    .header("Authorization", "Bearer s3cret-token")
                    .header("cookie", "sid=s3cret-session")
                    .header("Accept", "*/*")
                    .header("Proxy-Authorization", "Basic czNjcmV0")
                    .header("X-API-KEY", "tq_s3cret")
                    .header("Set-Cookie", "a=s3cret")
                    .header("User-Agent", "curl/8.7.1")
                    .build());
            assertEquals(Json.parse("{\"ip\":\"203.0.113.7\",\"headers\":[[\"Authorization\",\"\"],[\"cookie\",\"\"],[\"Accept\",\"*/*\"],"
                    + "[\"Proxy-Authorization\",\"\"],[\"X-API-KEY\",\"\"],[\"Set-Cookie\",\"\"],[\"User-Agent\",\"curl/8.7.1\"]]}"), api.body());

            Map<String, Object> unordered = new LinkedHashMap<>();
            unordered.put("Cookie", List.of("a=s3cret", "b=s3cret"));
            unordered.put("x-api-key", "tq_s3cret");
            unordered.put("Host", "shop.example");
            api.client.botCheck(BotCheckRequest.builder().ip("203.0.113.7").unorderedHeaders(unordered).build());
            assertEquals(Json.parse("{\"ip\":\"203.0.113.7\",\"headers\":{\"Cookie\":\"\",\"x-api-key\":\"\",\"Host\":\"shop.example\"}}"), api.body());

            assertEquals(2, api.seen.size());
            for (Support.Seen s : api.seen) assertFalse(s.body().contains("s3cret") || s.body().contains("czNjcmV0"), s.body());
        }
    }

    @Test
    void theOrderReceivedIsKept() throws IOException {
        try (Api api = Api.verified()) {
            List<Map.Entry<String, String>> lines = List.of(Map.entry("user-agent", "python-requests/2.32.3"), Map.entry("Accept-Encoding", "gzip, deflate"),
                    Map.entry("accept", "*/*"), Map.entry("Connection", "keep-alive"), Map.entry("Accept-Encoding", "br"));
            Map<String, List<String>> multi = new LinkedHashMap<>();
            multi.put("Accept-Language", List.of("tr-TR", "en;q=0.8"));
            multi.put("Host", List.of("shop.example"));
            BotCheckRequest req = BotCheckRequest.builder().ip("203.0.113.7")
                    .header("X-First", "1").headers(lines).headers(multi.entrySet()).header("X-Last", "2").build();
            assertTrue(req.headersInOrder());
            api.client.botCheck(req);
            // A JSON array compares in order: names keep their case, a name received twice stays two lines.
            assertEquals(Json.parse("[[\"X-First\",\"1\"],[\"user-agent\",\"python-requests/2.32.3\"],[\"Accept-Encoding\",\"gzip, deflate\"],"
                    + "[\"accept\",\"*/*\"],[\"Connection\",\"keep-alive\"],[\"Accept-Encoding\",\"br\"],[\"Accept-Language\",\"tr-TR\"],"
                    + "[\"Accept-Language\",\"en;q=0.8\"],[\"Host\",\"shop.example\"],[\"X-Last\",\"2\"]]"), api.body().get("headers"));

            // A map without order goes as an object (Touchque reads nothing from its order); a repeated name is joined.
            Map<String, Object> unordered = new LinkedHashMap<>();
            unordered.put("Accept", "text/html");
            unordered.put("accept", List.of("*/*"));
            unordered.put("Host", new String[] {"shop.example"});
            BotCheckRequest u = BotCheckRequest.builder().ip("203.0.113.7").header("User-Agent", "curl/8.7.1").unorderedHeaders(unordered).build();
            assertFalse(u.headersInOrder());
            api.client.botCheck(u);
            assertTrue(api.body().get("headers").isObject());
            assertEquals(Json.parse("{\"User-Agent\":\"curl/8.7.1\",\"Accept\":\"text/html, */*\",\"Host\":\"shop.example\"}"), api.body().get("headers"));
        }
    }

    @Test
    void whatTheVisitorSentIsKeptToTheLimitsNeverRefused() throws IOException {
        try (Api api = Api.verified()) {
            BotCheckRequest.Builder many = BotCheckRequest.builder().ip("203.0.113.7");
            for (int i = 0; i < 150; i++) many.header("X-H" + i, "v");
            api.client.botCheck(many.build());
            // The first 100 in order, and Touchque is told: a sign in itself.
            assertEquals(100, api.body().get("headers").size());
            assertEquals("X-H99", api.body().get("headers").get(99).get(0).asText());
            assertTrue(api.body().get("truncated").asBoolean());

            // Exactly 100, and a pseudo-header, which never counts: nothing cut.
            BotCheckRequest.Builder hundred = BotCheckRequest.builder().ip("203.0.113.7").header(":path", "/?q=1");
            for (int i = 0; i < 100; i++) hundred.header("X-H" + i, "v");
            BotCheckRequest exact = hundred.build();
            assertEquals(List.of(100, false), List.of(exact.headers().size(), exact.truncated()));
            api.client.botCheck(exact);
            assertNull(api.body().get("truncated"));

            String emoji = "😀"; // two UTF-16 units: a cut through it would leave half a character
            BotCheckRequest cut = BotCheckRequest.builder().ip("203.0.113.7")
                    .header("X-Long", "a".repeat(5000))
                    .header("X-Pair", "b".repeat(4095) + emoji)
                    .header("X-Exact", "c".repeat(4096))
                    .header("X-" + "n".repeat(200), "v")
                    .build();
            assertEquals("a".repeat(4096), cut.headers().get(0).getValue());
            assertEquals("b".repeat(4095), cut.headers().get(1).getValue());
            assertEquals("c".repeat(4096), cut.headers().get(2).getValue());
            assertEquals(("X-" + "n".repeat(200)).substring(0, 128), cut.headers().get(3).getKey());
            assertTrue(cut.truncated());
            // A blanked secret is not a cut.
            assertFalse(BotCheckRequest.builder().ip("203.0.113.7").header("Cookie", "c".repeat(5000)).build().truncated());

            // Over 32 KB: the long values are cut to one length, the longest that fits; a short one stays whole.
            BotCheckRequest.Builder big = BotCheckRequest.builder().ip("203.0.113.7").header("User-Agent", "curl/8.7.1");
            for (int i = 0; i < 20; i++) big.header("X-Big" + i, "d".repeat(4096));
            api.client.botCheck(big.build());
            Support.Seen s = api.seen.get(api.seen.size() - 1);
            JsonNode sent = api.body().get("headers");
            assertTrue(s.body().getBytes(java.nio.charset.StandardCharsets.UTF_8).length <= 32_000);
            assertEquals(List.of(21, "curl/8.7.1", true), List.of(sent.size(), sent.get(0).get(1).asText(), api.body().get("truncated").asBoolean()));
            int length = sent.get(1).get(1).asText().length();
            assertTrue(length > 0 && length < 4096);
            for (int i = 1; i < 21; i++) assertEquals(length, sent.get(i).get(1).asText().length());

            // A long url and cipher list leave less room: every name stays, the values shrink, tls goes before any header.
            BotCheckRequest.Builder crowded = BotCheckRequest.builder().ip("203.0.113.7")
                    .url("https://shop.example/" + "€".repeat(4000)).tls("€".repeat(5000), null);
            for (int i = 0; i < 100; i++) crowded.header(String.format("%03d", i) + "n".repeat(125), "v".repeat(100));
            BotCheckRequest c = crowded.build();
            assertTrue(Json.write(c.body()).getBytes(java.nio.charset.StandardCharsets.UTF_8).length <= 32_000);
            assertEquals(List.of(100, true), List.of(c.headers().size(), c.truncated()));
            assertNull(c.tlsCiphers());
            assertEquals("https://shop.example/" + "€".repeat(4000), c.url());
            assertTrue(c.headers().get(0).getValue().length() > 0 && c.headers().get(0).getValue().length() < 100);

            // A header HTTP does not allow is left out (the API would refuse the whole check), and so is a null value.
            BotCheckRequest odd = BotCheckRequest.builder().ip("203.0.113.7").header("X Bad", "1").header("Café", "2")
                    .header("X-Nul", "a\u0000b").header("X-Break", "a\r\nX-Evil: 1").header("X-None", null).header("Accept", "*/*").build();
            assertEquals(List.of(Map.entry("Accept", "*/*")), odd.headers());
            assertTrue(odd.truncated());
            // None at all (HTTP/1.0 allows it) go as [], never an error: a header(...) loop over no headers adds none.
            api.client.botCheck(BotCheckRequest.builder().ip("203.0.113.7").build());
            assertEquals(Json.parse("{\"ip\":\"203.0.113.7\",\"headers\":[]}"), api.body());

            List<Executable> refused = List.of(
                    () -> BotCheckRequest.builder().header("Host", "shop.example").build(),
                    () -> BotCheckRequest.builder().ip("   ").header("Host", "shop.example").build(),
                    () -> BotCheckRequest.builder().ip("not-an-address").header("Host", "shop.example").build(),
                    () -> BotCheckRequest.builder().ip("203.0.113.7:443").headers(List.of()).build(),
                    () -> BotCheckRequest.builder().ip("1.2.3.4::").headers(List.of()).build(),
                    () -> BotCheckRequest.builder().ip("203.0.113.7").header(null, "v").build(),
                    () -> BotCheckRequest.builder().ip("203.0.113.7").header("", "v").build(),
                    () -> api.client.botCheck(null));
            for (Executable e : refused) assertThrows(TouchqueConfigException.class, e);
            assertEquals(4, api.seen.size());
        }
    }

    @Test
    void theAddressMethodUrlVersionAndTlsGoAsTheApiReadsThem() {
        for (String[] ip : new String[][] {{"2001:db8::1", "2001:db8::1"}, {"::FFFF:203.0.113.7", "203.0.113.7"}, {"fe80::1%en0", "fe80::1"},
                {"::", "::"}, {"1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"}, {"::1.2.3.4", "::1.2.3.4"}}) {
            assertEquals(ip[1], BotCheckRequest.builder().ip(ip[0]).headers(List.of()).build().ip(), ip[0]);
        }
        String[][] urls = {
            {"https://Shop.Example:8443/a/b?c=d#e", "https://Shop.Example:8443/a/b"}, {"https://203.0.113.7/login", "https://203.0.113.7/login"},
            {"HTTPS://shop.example?q=1", "https://shop.example"}, {"/sign-in?x=1", "/sign-in"},
            {"wss://shop.example/socket", "https://shop.example/socket"}, {"ws://shop.example/socket", "http://shop.example/socket"},
            // The Host header is the visitor's: one the API could not read goes as the path alone.
            {"https://exa mple.com/login", "/login"}, {"https://shop.example.123/login", "/login"}, {"https://1.2.3.256/login", "/login"},
            {"https://shop.example:99999/login", "/login"}, {"https://[2001:db8::1]/login", "/login"}, {"https://xn--zz.example/login", "/login"},
            {"https://a:b:c/login", "/login"}, {"https://shop%2eexample/login", "/login"},
            // Anything that is not a path or an http(s) URL is left out, and so is one over 4096 characters (never cut).
            {"*", null}, {"ftp://shop.example/x", null}, {"shop.example/x", null}, {"?q=1", null},
            {"https://shop.example/" + "p".repeat(4096), null}, {"/" + "p".repeat(4095), "/" + "p".repeat(4095)},
        };
        for (String[] u : urls) assertEquals(u[1], BotCheckRequest.builder().ip("203.0.113.7").headers(List.of()).url(u[0]).build().url(), u[0]);
        for (String[] m : new String[][] {{"GET", "GET"}, {" post ", "post"}, {"PROPFIND", "PROPFIND"}, {"M-SEARCH", null}, {"M".repeat(17), null}}) {
            assertEquals(m[1], BotCheckRequest.builder().ip("203.0.113.7").headers(List.of()).method(m[0]).build().method(), m[0]);
        }
        for (String[] v : new String[][] {{"HTTP/2.0", "2"}, {"h3", "3"}, {"HTTP_1_0", "1.0"}, {"1.1", "1.1"}, {"HTTP/1.2", null}, {"spdy/3", null}}) {
            assertEquals(v[1], BotCheckRequest.builder().ip("203.0.113.7").headers(List.of()).httpVersion(v[0]).build().httpVersion(), v[0]);
        }
        BotCheckRequest tls = BotCheckRequest.builder().ip("203.0.113.7").headers(List.of()).tls("c".repeat(5000), "j".repeat(129)).build();
        assertEquals("c".repeat(4096), tls.tlsCiphers());
        assertNull(tls.ja4()); // a longer one is not a JA4
    }

    @Test
    void theAnswerKeepsWhatThisSdkDoesNotKnowYet() {
        BotCheckResult r = DeviceRiskClient.parseBotCheck(Json.parse("{\"bot\":{\"result\":\"detected\",\"category\":\"ai_browser\","
                + "\"provider\":\"Example\",\"name\":\"ExampleAgent\",\"identity\":\"claimed\",\"verifiedBy\":null,\"confidence\":\"medium\","
                + "\"rule\":\"directory.example_agent\",\"reasons\":[{\"code\":\"ua_token\",\"text\":\"The user agent names ExampleAgent.\"},"
                + "{\"text\":\"no code\"},7,null,{\"code\":\"burst\"}],\"weight\":3},"
                + "\"network\":{\"asn\":4200000001,\"asnOrg\":\"Example Cloud\",\"countryCode\":\"DE\",\"hosting\":\"yes\"},"
                + "\"suggestion\":\"observe\",\"rulesVersion\":\"2027.01.01-1\",\"newField\":{\"x\":1}}"));
        assertEquals("ai_browser", r.bot().category());
        assertFalse(BotCheckResult.CATEGORIES.contains(r.bot().category()));
        assertEquals("observe", r.suggestion());
        assertEquals(List.of("detected", "claimed", "medium"), List.of(r.bot().result(), r.bot().identity(), r.bot().confidence()));
        assertNull(r.bot().verifiedBy());
        assertEquals(List.of(new BotCheckResult.Reason("ua_token", "The user agent names ExampleAgent."), new BotCheckResult.Reason("burst", "")),
                r.bot().reasons());
        assertEquals(new BotCheckResult.Network(4200000001L, "Example Cloud", "DE", null), r.network());
        assertEquals(1, r.raw().path("newField").path("x").asInt());
        assertEquals(3, r.raw().path("bot").path("weight").asInt());

        // What cannot be read is "cannot tell": not_detected and allow, never a block.
        BotCheckResult empty = DeviceRiskClient.parseBotCheck(null);
        assertNotNull(empty.bot());
        assertEquals("not_detected", empty.bot().result());
        assertTrue(empty.bot().reasons().isEmpty());
        assertNull(empty.network());
        assertEquals("allow", empty.suggestion());
        assertNull(DeviceRiskClient.parseBotCheck(Json.parse("{\"bot\":{\"result\":\"not_detected\"},\"network\":null}")).network());
        assertEquals("not_detected", DeviceRiskClient.parseBotCheck(Json.parse("{\"bot\":\"detected\",\"suggestion\":\"\"}")).bot().result());
        assertEquals("allow", DeviceRiskClient.parseBotCheck(Json.parse("{\"suggestion\":\"\"}")).suggestion());
        assertEquals(8075L, DeviceRiskClient.parseBotCheck(Json.parse("{\"network\":{\"asn\":\"AS8075\"}}")).network().asn());
        assertNull(DeviceRiskClient.parseBotCheck(Json.parse("{\"network\":{\"asn\":-1}}")).network().asn());
    }

    @Test
    void anApiErrorComesThroughWithItsCode() throws IOException {
        BotCheckRequest req = BotCheckRequest.builder().ip("203.0.113.7").header("Host", "shop.example").build();
        try (Api api = new Api(Support.Answer.json(400, Map.of("code", "invalid_ip", "error", "ip must be an IPv4 or IPv6 address")))) {
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> api.client.botCheck(req));
            assertEquals(List.of(400, "invalid_ip"), List.of(e.status(), e.code()));
        }
        try (Api api = new Api(new Support.Answer(429, Map.of("error", "integration_quota_exceeded",
                "message", "Too many device_risk_bot_check requests for this integration; retry in 30s."), Map.of("Retry-After", "30")))) {
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> api.client.botCheck(req));
            assertEquals(List.of(429, "integration_quota_exceeded", 30), List.of(e.status(), e.error(), e.retryAfter()));
        }
        try (Api api = new Api(Support.Answer.json(409, Map.of("code", "device_risk_off", "error", "Turn Device risk on in the dashboard.")))) {
            assertEquals("device_risk_off", assertThrows(TouchqueApiException.class, () -> api.client.botCheck(req)).code());
        }
    }
}
