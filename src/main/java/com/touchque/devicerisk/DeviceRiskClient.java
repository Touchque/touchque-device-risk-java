package com.touchque.devicerisk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.devicerisk.internal.Json;
import com.touchque.devicerisk.internal.TouchqueHttp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Touchque Device Risk, server side (a paid add-on, off until your workspace turns it on): a visitor ID for every
 * browser on your sign-up, password-reset, sign-in or approval page. The page identifies with the Device Risk
 * browser SDK ({@code @touchque/device-risk}, or its script tag) and sends you the requestId. Never trust the
 * page's copy: read the identification here ({@link #getEvent}) or check it for an account ({@link #check}).
 * Touchque keeps keyed hashes only, with a key of your workspace alone, and its risk engine decides.
 *
 * <p>Every signal only ever asks for more: {@code stepUp} means an extra check on this page (an emailed code, a
 * passkey, a number-matched approval), never a refusal. Collect it only on these pages and name it in your
 * privacy notice.
 *
 * <pre>{@code
 * // TQ_API_KEY=tq_...  TQ_API_SECRET=...
 * var dr = new DeviceRiskClient();
 * var r = dr.check(DeviceRiskClient.CheckOptions.ofRequest(request.getParameter("touchque_request_id")).externalUsername(email));
 * if (r.stepUp()) { ... ask for more on this page ... }
 * }</pre>
 *
 * With the script tag (device.js), the form arrives with {@code touchque_request_id}. Pass it as it came.
 * Missing, empty, made up or expired, it is still a verdict ({@code report} missing, unknown, expired; the
 * signal device_identification_missing), never an exception: a page without the tag, or with it blocked, only
 * gets the visitor a step-up. Every call is signed with your API secret, so it belongs on your server.
 * Thread-safe; create one and reuse it.
 *
 * <p>A bot that never runs your page (ChatGPT-User, GPTBot, curl, a script) never reaches the tag: send its request's
 * address and headers to {@link #botCheck} instead.
 */
public final class DeviceRiskClient {
    public static final String DEFAULT_BASE_URL = DeviceRiskOptions.DEFAULT_BASE_URL;

    /** The pages a device report may come from. */
    public static final List<String> EVENTS = List.of("sign_in", "sign_up", "password_reset", "approval");

    /** What the page had sent: ok, replayed, or no usable identification. */
    public static final List<String> REPORTS = List.of("ok", "replayed", "missing", "unknown", "expired", "invalid");

    /** How a visitor was recognised ({@code matchedBy} in {@code visitor}, an event and a search row). */
    public static final List<String> MATCHED_BY = List.of("key", "fpc", "sid", "traits", "new");

    /**
     * The kind of network an address is on ({@code network.kind} in a check, an event and a search row; what
     * {@link SearchOptions#networkKind} takes): residential (a home or office line), mobile_carrier, education (a school
     * or university), business (a company or an institution), public_wifi, hosting, proxy (a proxy company's own
     * network), vpn (a VPN company's), tor, relay (Apple's iCloud Private Relay) or unknown. A VPN, hosting, a proxy
     * company, Tor and a relay always win over a place. An open list: new values may be added in minor versions and
     * come through as they came, so keep a default branch. Absent from older servers.
     */
    public static final List<String> NETWORK_KINDS = List.of("residential", "mobile_carrier", "education", "business", "public_wifi", "hosting",
            "proxy", "vpn", "tor", "relay", "unknown");

    /** What {@link #activity} reports. */
    public static final List<String> ACTIVITY_TYPES = List.of("payment_attempt", "login_failed", "not_found", "forbidden", "otp_sent", "code_failed");

    /** A payment attempt's outcome: what the payment provider answered. */
    public static final List<String> ACTIVITY_OUTCOMES = List.of("approved", "declined", "error");

    /** The class of a {@code not_found} or {@code forbidden} path (only the class is counted). */
    public static final List<String> PATH_CLASSES = List.of("admin", "wordpress", "secrets", "source", "db_admin", "debug", "shell", "other");

    /** The abuse codes an activity may raise (new codes are added in minor versions). */
    public static final List<String> ABUSE_SIGNALS = List.of("abuse_card_testing", "abuse_card_shared", "abuse_login_failures", "abuse_probing",
            "abuse_otp_pumping", "abuse_code_guessing");

    private static final Pattern REQUEST_ID = Pattern.compile("^dre_[A-Za-z0-9_-]{22}$");
    private static final Pattern BIN = Pattern.compile("^[0-9]{6,8}$");
    private static final Pattern LAST4 = Pattern.compile("^[0-9]{4}$");
    private static final Pattern CARD_NUMBER = Pattern.compile("^[0-9]{12,19}$");
    private static final Pattern PHONE = Pattern.compile("^\\+?[0-9]{6,15}$");
    private static final Pattern ASN = Pattern.compile("^[0-9]{1,10}$");

    private final TouchqueHttp http;
    private final DeviceRiskWebhook webhook;

    /** A client from the environment ({@code TQ_API_KEY}, {@code TQ_API_SECRET}, {@code TQ_API_URL}). */
    public DeviceRiskClient() {
        this(new DeviceRiskOptions());
    }

    /** @param options anything left null falls back to the environment */
    public DeviceRiskClient(DeviceRiskOptions options) {
        if (options == null) throw new TouchqueConfigException("options must not be null");
        DeviceRiskOptions.Resolved r = options.resolve();
        this.http = new TouchqueHttp(r.apiKey(), r.apiSecret(), r.baseUrl(), r.timeout(), r.httpClient(), r.requestId());
        this.webhook = new DeviceRiskWebhook(r.apiSecret());
    }

    /** Device risk webhooks ({@code DEVICE_RISK_SIGNAL}, {@code DEVICE_RISK_ALERT}): signature verification. */
    public DeviceRiskWebhook webhook() {
        return webhook;
    }

    /** One page's identification, for an account: {@link #ofRequest} (the tag or identify) or {@link #ofReport} (collect). */
    public static final class CheckOptions {
        private final String requestId;
        private final String deviceRisk;
        private String event = "sign_in";
        private String externalUsername;
        private String clientIp;

        private CheckOptions(String requestId, String deviceRisk) {
            this.requestId = requestId;
            this.deviceRisk = deviceRisk;
        }

        /** @param requestId the {@code touchque_request_id} form field (the script tag) or the browser SDK's identify() requestId, as it came: null or empty is answered {@code missing} */
        public static CheckOptions ofRequest(String requestId) {
            return new CheckOptions(requestId, null);
        }

        /** @param deviceRisk the page's report from the browser SDK's collect(), relayed untouched */
        public static CheckOptions ofReport(String deviceRisk) {
            return new CheckOptions(null, deviceRisk);
        }

        /** {@code sign_in} (default), {@code sign_up}, {@code password_reset} or {@code approval}. */
        public CheckOptions event(String v) {
            this.event = v;
            return this;
        }

        /** The account the page is for, when there is one. One account per identification. */
        public CheckOptions externalUsername(String v) {
            this.externalUsername = v;
            return this;
        }

        /** The end user's address; default: where the browser identified from. */
        public CheckOptions clientIp(String v) {
            this.clientIp = v;
            return this;
        }
    }

    /**
     * A signal. {@code code}: device_tampered, device_virtual, device_geo_mismatch,
     * device_many_accounts, device_signup_burst, device_id_resets, device_many_countries,
     * device_wrong_site, device_report_replayed, device_private_window (context only),
     * device_step_up_by_admin, device_identification_missing (no identification, or one that does not
     * verify), device_pointer_synthetic (the pointer or a finger moved like software),
     * device_new_storage_burst and device_network_signup_burst (many new browsers, or sign-ups, in a day
     * from devices like this one on this network: phones, or identical computers where look-alikes are not
     * joined), device_input_synthetic (typed or clicked like software) and device_ai_agent (an AI agent or
     * bot by its own signature or user agent, or an AI agent's marks on the page it drives); these two ask
     * for a number-matched step-up only, never a block. An activity you reported may add abuse_* codes for 24 hours
     * ({@link #ABUSE_SIGNALS}). New codes are added in minor versions.
     * {@code strength}: number_match, passkey or none.
     */
    public record Signal(String code, String text, String strength, boolean enforced, JsonNode evidence) {
    }

    /**
     * The suspect score, in shadow: 0-100 with every reason, its points and who proves it. It decides nothing yet;
     * {@code wouldDo} is what it would ask for: allow (0-29), number_match (30-59), passkey (60+). A sign-up or
     * password reset at 80+ would block only with a reason the server proved; an existing account's sign-in is
     * never blocked. {@code band}: low, medium, high or critical; {@code wouldDo}: allow, number_match, passkey or
     * block (each null when the server sent another value); {@code mode}: shadow.
     */
    public record Suspect(int score, String band, String wouldDo, String mode, List<SuspectReason> reasons) {
    }

    /**
     * One reason of a {@link Suspect} score. {@code points}: negative for a known browser or a trusted mark.
     * {@code by}: server (Touchque saw it), site (your server reported it with an activity), page (the browser
     * reported it) or brand (your admin's mark); null when unknown.
     */
    public record SuspectReason(String code, int points, String by, String text) {
    }

    /**
     * Once a check names the account: did this account use the device before? {@code status}: known (this
     * visitor served it), likely (another of its visitors has the same trait profile on the same network; never
     * trusted on it), new (the account has other devices here, not this one) or first (the account has none here
     * yet). {@code visitorId}: likely, the account's visitor it looks like. {@code since}: known, the account's
     * first identification on it (ISO time).
     */
    public record AccountDevice(String status, String visitorId, String since) {
    }

    /**
     * The answer. {@code report}: ok; replayed (another account, or sent twice); or no usable identification,
     * which raises device_identification_missing: missing (none or empty), unknown (made up, or another
     * workspace's), expired (over 15 minutes old), invalid. {@code visitorId} ({@code tqv_…}) is this
     * browser in your workspace only. {@code visitor}: firstSeenAt, lastSeenAt, seenCount, matchedBy (key, fpc,
     * sid, traits, new), sealed, status (your admin's mark), labels and {@code mark}: the mark actually applied to
     * this identification, step_up always, trusted only when the browser matched by its stored key or id (never by
     * traits), else null (any other value reads as null; older servers send no mark). {@code stepUp}: ask for more on this page, never a reason to
     * refuse. {@code mode}: enforce when at least one raised signal is enforced, else shadow. {@code caseCode}
     * opens the decision record ("Why?"). {@code network}: the address as the risk engine saw it (below).
     * {@code velocity}: the visitor's counts. {@code bot}: one answer to "a bot?" (below). {@code accountDevice}:
     * whether this account used this device before (null before an account is named, or on older servers).
     * {@code suspect}: the suspect score, in shadow (null on older servers). {@code engine}: "unavailable" when the
     * risk engine could not be reached and the verdict is a safe default (null when the answer carries none).
     *
     * <p>{@code network}, as the API answers it (null without an address; never coordinates): countryCode, region, city,
     * accuracyKm, timeZone, asn, asnOrg (the operator), type (isp; hosting, a cloud or hosting network; tor; relay,
     * Apple's iCloud Private Relay, shared by many Apple users and never treated as a VPN or hosting; unknown), tor,
     * hosting, hostingProvider, proxy (on a public proxy list in the last 30 days: context, it counts little; absent from
     * older servers; the proxy list includes IP2Proxy LITE data available from https://lite.ip2location.com),
     * timezoneMismatch and, absent from older servers and null for an identification made before them: kind
     * ({@link #NETWORK_KINDS}, an open list: new values may be added in minor versions), kindSource (where the kind came
     * from: address, an address list such as Tor, the relay or a cloud's published ranges; network, Touchque's list of
     * networks; mixed, a provider of homes, offices and mobile on one network; network_open, an open community network
     * anyone can join; name, the operator's name only: shown, never used for a decision), vpn (a VPN company's own
     * address), shared (many browsers used this address on your pages in the last 24 hours: 10 or more, or 5 or more
     * accounts from 3 or more browsers; context only), sharedVisitors24h and sharedAccounts24h (at least this many: 1, 2,
     * 5, 10, 100 or 1000) and lookAlikeMatching (false: this computer was recognised only by its own key, cookie or
     * stored id, never because it looks like another one; true: look-alike matching was allowed; null: not decided). The
     * shared fields describe the identification's own address: null when the answer is about another address, or it was
     * not counted.
     *
     * <p>{@code bot}, as the API answers it: result (detected, suspected or not_detected); reasons, the detected ones
     * first (webdriver, headless, {@code tool_<name>} for each tool, agent_verified), then the suspected ones
     * (pointer_synthetic, input_synthetic, agent_pace, zero_window, headless_window, emulator, cdp, cdp_input: a press
     * with no pressure, input_no_focus: a click or key into a page that was not in front, insert_text_bulk: text that
     * arrived whole with no key pressed, scripted_click: a form sent with no click or key, agent_unverified,
     * agent_claimed), soft_gpu only next to another; type (ai_agent: an AI agent or bot by its identity or its marks
     * on the page, or a pause before every step; automation: a driven browser; script: moved or typed like software
     * in a browser that shows no driver; or null); tools, the automation tools (selenium, playwright, puppeteer,
     * phantomjs, nightmare, headless_chrome) and AI agents (claude_agent: the Claude app's browser or Claude in
     * Chrome; comet_agent: Perplexity Comet; genspark_agent, browser_use, stagehand, skyvern) whose marks were on the
     * page; agent (provider, name, category, identity verified, unverified or claimed; or null); and input. The AI
     * agents and cdp_input, input_no_focus, insert_text_bulk and scripted_click come from servers since 2026-11-25
     * (absent from older ones), for pages on the browser SDK 3.2.0 or later. New tools and reasons may be added in
     * minor versions.
     */
    public record CheckResult(String report, String requestId, String visitorId, Double confidence, JsonNode visitor, JsonNode counts,
            JsonNode network, JsonNode velocity, JsonNode bot, AccountDevice accountDevice, Suspect suspect,
            List<Signal> signals, boolean stepUp, boolean wouldStepUp, String requires, String mode, String caseCode, String engine) {
    }

    /** The page's {@code touchque_request_id} form field as it came, for a sign-in: see {@link #check(CheckOptions)}. */
    public CheckResult check(String requestId) {
        return check(CheckOptions.ofRequest(requestId));
    }

    /**
     * Checks the page's identification for an account ({@code POST /device-risk/check}): binds it (one account,
     * 15 minutes) and asks the risk engine. Pass the form field as it came: null, empty or made up is still a
     * verdict ({@code report} missing, unknown), never an exception. 409 {@code device_risk_off} while off.
     */
    public CheckResult check(CheckOptions o) {
        if (o == null) o = CheckOptions.ofRequest(null);
        if (!oneOf(EVENTS, o.event)) throw new TouchqueConfigException("deviceRisk.check(): event must be one of " + String.join(", ", EVENTS));
        ObjectNode body = Json.object();
        if (o.requestId != null && !o.requestId.isEmpty()) body.put("requestId", o.requestId.length() > 64 ? o.requestId.substring(0, 64) : o.requestId);
        else if (o.deviceRisk != null && !o.deviceRisk.isEmpty()) body.put("deviceRisk", o.deviceRisk);
        body.put("event", o.event);
        Json.put(body, "externalUsername", o.externalUsername);
        Json.put(body, "clientIp", o.clientIp);
        return parseCheck(http.post("/device-risk/check", body));
    }

    /**
     * {@link #searchEvents}' filters, each one only when set. {@code from}/{@code to}: YYYY-MM-DD or ISO times
     * (7 days by default, at most 90, within your retention); {@code ip}: an address or a CIDR range, never
     * returned; {@code cursor}: the previous page's {@code nextCursor}, as it came; {@code limit}: 1 to 100;
     * {@code kind}: the page (sign_in, sign_up, password_reset, approval); {@link #networkKind} and {@link #shared}:
     * the network. Older servers ignore networkKind and shared, and answer as without them.
     */
    public static final class SearchOptions {
        private final Map<String, String> params = new LinkedHashMap<>();

        private SearchOptions put(String key, String value) {
            if (value != null && !value.isEmpty()) params.put(key, value);
            return this;
        }

        public SearchOptions from(String v) { return put("from", v); }
        public SearchOptions to(String v) { return put("to", v); }
        public SearchOptions signal(String v) { return put("signal", v); }
        public SearchOptions stepUp(boolean v) { return put("stepUp", v ? "true" : "false"); }
        public SearchOptions kind(String v) { return put("kind", v); }
        public SearchOptions origin(String v) { return put("origin", v); }
        public SearchOptions ip(String v) { return put("ip", v); }
        public SearchOptions account(String v) { return put("account", v); }
        public SearchOptions visitorId(String v) { return put("visitorId", v); }
        public SearchOptions requestId(String v) { return put("requestId", v); }
        public SearchOptions cursor(String v) { return put("cursor", v); }

        /**
         * Only one kind of network ({@code network.kind}, {@link DeviceRiskClient#NETWORK_KINDS}; sent as
         * {@code networkKind}, since {@code kind} is the page). It matches only identifications classified since
         * network kind exists: older ones have none. Sent as it is: a value the server does not know is a 400
         * {@code invalid_network_kind}.
         */
        public SearchOptions networkKind(String v) { return put("networkKind", v); }

        /**
         * {@code true}: only the identifications whose own address was shared (many browsers on your pages in 24
         * hours); {@code false}: only the ones counted and not shared. An identification that was not counted matches
         * neither. {@code null} (the default): no filter. Sent as {@code shared=true} or {@code shared=false}.
         */
        public SearchOptions shared(Boolean v) {
            if (v == null) {
                params.remove("shared");
                return this;
            }
            return put("shared", v ? "true" : "false");
        }

        public SearchOptions limit(int v) {
            if (v < 1 || v > 100) throw new TouchqueConfigException("deviceRisk.searchEvents() limit must be 1 to 100");
            return put("limit", Integer.toString(v));
        }
    }

    /**
     * One page: pass {@code nextCursor} back as {@code cursor} until it is null. No event carries an address. A
     * row's {@code matchedBy} is key, fpc, sid, traits or new; its {@code suspect} reads with {@link #parseSuspect};
     * its {@code network} is as in {@link CheckResult} (the operator, the type and, on newer servers, the kind of
     * network and the shared fields).
     */
    public record SearchResult(List<JsonNode> events, String nextCursor, String from, String to) {}

    /**
     * Your workspace's identifications, newest first, one page at a time ({@code GET /device-risk/events}).
     * Do not page by moving the dates. A search that would read too much is a 422 {@code search_too_broad}:
     * narrow the range or add a filter.
     */
    public SearchResult searchEvents(SearchOptions options) {
        JsonNode res = http.get("/device-risk/events", options == null ? Map.of() : options.params);
        List<JsonNode> events = new ArrayList<>();
        if (res != null && res.path("events").isArray()) res.path("events").forEach(events::add);
        String next = res != null && res.path("nextCursor").isTextual() && !res.path("nextCursor").asText().isEmpty() ? res.path("nextCursor").asText() : null;
        return new SearchResult(events, next, res == null ? "" : res.path("from").asText(""), res == null ? "" : res.path("to").asText(""));
    }

    /**
     * The trusted identification behind a requestId ({@code GET /device-risk/events/{requestId}}): the visitor, how
     * sure, what the page showed, the engine's verdict, {@code network} and {@code bot} (as in {@link CheckResult}),
     * and on newer servers {@code accountDevice} and {@code suspect} (read them with {@link #parseAccountDevice} and
     * {@link #parseSuspect}). Read-only. {@code visitor.mark} is the mark actually applied (see {@link CheckResult}).
     */
    public JsonNode getEvent(String requestId) {
        if (requestId == null || !REQUEST_ID.matcher(requestId).matches()) throw new TouchqueConfigException("deviceRisk.getEvent() needs a requestId (dre_…)");
        return http.get("/device-risk/events/" + requestId, Map.of());
    }

    /** A payment card as Touchque may see it: its BIN (first 6 to 8 digits) and last 4 digits, never its number. */
    public record Card(String bin, String last4) {
    }

    /**
     * What a visitor did that your server saw ({@link #activity}). {@code type}: payment_attempt, login_failed,
     * not_found, forbidden, otp_sent or code_failed (a wrong coupon or gift-card code). Name the visitor by
     * {@link #requestId}, {@link #visitorId} or {@link #clientIp}.
     */
    public static final class ActivityOptions {
        private final String type;
        private String requestId;
        private String visitorId;
        private String clientIp;
        private String externalUsername;
        private String outcome;
        private Card card;
        private String phone;
        private String path;

        public ActivityOptions(String type) {
            this.type = type;
        }

        /** The page's identification (the {@code touchque_request_id} field as it came). */
        public ActivityOptions requestId(String v) {
            this.requestId = v;
            return this;
        }

        /** Or the visitor ({@code tqv_…}). */
        public ActivityOptions visitorId(String v) {
            this.visitorId = v;
            return this;
        }

        /** The visitor's address (its network is counted); required when neither id is known. */
        public ActivityOptions clientIp(String v) {
            this.clientIp = v;
            return this;
        }

        /** The account it was for (failed sign-ins on several accounts; a card on several accounts). At most 255 characters. */
        public ActivityOptions externalUsername(String v) {
            this.externalUsername = v;
            return this;
        }

        /** payment_attempt: approved, declined or error. */
        public ActivityOptions outcome(String v) {
            this.outcome = v;
            return this;
        }

        /** payment_attempt: the card's BIN and last 4 digits, never its number. */
        public ActivityOptions card(String bin, String last4) {
            this.card = new Card(bin, last4);
            return this;
        }

        /** otp_sent: the number the code went to (6 to 15 digits, an optional leading +). */
        public ActivityOptions phone(String v) {
            this.phone = v;
            return this;
        }

        /** not_found / forbidden: the path asked for (only its class is counted). At most 2048 characters. */
        public ActivityOptions path(String v) {
            this.path = v;
            return this;
        }
    }

    /**
     * The answer of {@link #activity}. {@code recorded}: false when Touchque's counters were not reachable (nothing
     * failed). {@code visitorId}: the visitor it was counted for, when the request named one. {@code pathClass}:
     * not_found / forbidden, the path's class ({@link #PATH_CLASSES}). {@code signals}: the abuse codes raised
     * ({@link #ABUSE_SIGNALS}); shadow, they decide nothing on their own.
     */
    public record ActivityResult(boolean recorded, String visitorId, String pathClass, List<String> signals) {
    }

    /**
     * Reports what a visitor did that your server saw ({@code POST /device-risk/activity}): a payment attempt, a
     * failed sign-in, a path that was not found or forbidden, an SMS code sent, a wrong coupon or gift-card code.
     * Touchque counts it per visitor and per network and answers the abuse codes it raised (shadow: they decide
     * nothing on their own; act on {@code signals} yourself if you want, e.g. stop taking cards). Never send a card
     * number: a card is its BIN (6 to 8 digits) and last 4 digits; anything that looks like a card number is
     * refused here, before any request.
     */
    public ActivityResult activity(ActivityOptions o) {
        if (o == null || !oneOf(ACTIVITY_TYPES, o.type)) {
            throw new TouchqueConfigException("deviceRisk.activity(): type must be one of " + String.join(", ", ACTIVITY_TYPES));
        }
        if (!isEmpty(o.outcome) && !oneOf(ACTIVITY_OUTCOMES, o.outcome)) {
            throw new TouchqueConfigException("deviceRisk.activity(): outcome must be one of " + String.join(", ", ACTIVITY_OUTCOMES));
        }
        if (isEmpty(o.requestId) && isEmpty(o.visitorId) && isEmpty(o.clientIp)) {
            throw new TouchqueConfigException("deviceRisk.activity(): name the visitor: requestId, visitorId or clientIp");
        }
        if (o.externalUsername != null && o.externalUsername.length() > 255) {
            throw new TouchqueConfigException("deviceRisk.activity(): externalUsername is at most 255 characters");
        }
        if (o.path != null && o.path.length() > 2048) throw new TouchqueConfigException("deviceRisk.activity(): path is at most 2048 characters");
        if (!isEmpty(o.phone) && !PHONE.matcher(o.phone).matches()) {
            throw new TouchqueConfigException("deviceRisk.activity(): phone must be 6 to 15 digits, with an optional leading +");
        }
        if (o.card != null) checkCard(o.card);

        ObjectNode body = Json.object().put("type", o.type);
        if (!isEmpty(o.requestId)) body.put("requestId", o.requestId.length() > 64 ? o.requestId.substring(0, 64) : o.requestId);
        Json.put(body, "visitorId", o.visitorId);
        Json.put(body, "clientIp", o.clientIp);
        Json.put(body, "externalUsername", o.externalUsername);
        Json.put(body, "outcome", o.outcome);
        if (o.card != null) body.set("card", Json.object().put("bin", o.card.bin()).put("last4", o.card.last4()));
        Json.put(body, "phone", o.phone);
        Json.put(body, "path", o.path);
        return parseActivity(http.post("/device-risk/activity", body));
    }

    /**
     * Which bot sent one of your visitor's requests ({@code POST /device-risk/bot-check}), for bots that never run your
     * page's JavaScript, so the tag never sees them: ChatGPT-User, GPTBot, Meta's crawlers, curl, scripts. Your server
     * sends the request's address and headers ({@link BotCheckRequest}: the secret headers go empty, the query string
     * stays with you); Touchque answers from its own data alone (the bot operators' published addresses and signing
     * keys, its own reverse DNS, its own network data), never from another service. What it cannot check right now is
     * {@code claimed}, never a guess. {@code identity} {@code unverified} means a spoofed name. {@code suggestion} is
     * advice in shadow: Touchque never enforces it.
     *
     * <p>What the visitor sent never makes it throw: {@link BotCheckRequest.Builder#build()} keeps the request to the
     * API's limits and says so ({@link BotCheckRequest#truncated()}). It runs on your request path: keep
     * {@link DeviceRiskOptions#timeout} to what your page can wait. 409 {@code device_risk_off} while off; 429 over your
     * workspace's bot checks per minute.
     */
    public BotCheckResult botCheck(BotCheckRequest request) {
        if (request == null) throw new TouchqueConfigException("deviceRisk.botCheck() needs a request: BotCheckRequest.builder()…build()");
        return parseBotCheck(http.post("/device-risk/bot-check", request.body()));
    }

    /** {@code list.contains(value)} for a value that may be null (List.of refuses null). */
    private static boolean oneOf(List<String> list, String value) {
        return value != null && list.contains(value);
    }

    private static boolean isEmpty(String s) {
        return s == null || s.isEmpty();
    }

    private static String digits(String s) {
        return s == null ? "" : s.replace(" ", "").replace("-", "");
    }

    /** A card is its BIN and last 4 digits only: a full card number never leaves your server. */
    private static void checkCard(Card card) {
        if (CARD_NUMBER.matcher(digits(card.bin())).matches() || CARD_NUMBER.matcher(digits(card.last4())).matches()) {
            throw new TouchqueConfigException("deviceRisk.activity(): never send the card number. A card is its BIN (first 6 to 8 digits) and its last 4 digits only.");
        }
        if (card.bin() == null || !BIN.matcher(card.bin()).matches() || card.last4() == null || !LAST4.matcher(card.last4()).matches()) {
            throw new TouchqueConfigException("deviceRisk.activity(): card must be { bin: 6 to 8 digits, last4: 4 digits }");
        }
    }

    /** The visitor as it came; a {@code mark} other than trusted or step_up reads as null (no mark applied). */
    private static JsonNode visitorOf(JsonNode v) {
        if (v == null || !v.isObject()) return null;
        JsonNode mark = v.get("mark");
        if (mark == null || mark.isNull() || (mark.isTextual() && ("trusted".equals(mark.asText()) || "step_up".equals(mark.asText())))) return v;
        ObjectNode out = ((ObjectNode) v).deepCopy();
        out.putNull("mark");
        return out;
    }

    /** Reads a check answer, failing toward asking: {@code stepUp} is true unless it says exactly false; junk signals are dropped. */
    public static CheckResult parseCheck(JsonNode raw) {
        JsonNode body = raw instanceof ObjectNode ? raw : Json.object();
        List<Signal> signals = new ArrayList<>();
        JsonNode arr = body.get("signals");
        if (arr != null && arr.isArray()) {
            for (JsonNode s : arr) {
                String code = Json.str(s, "code");
                if (code == null) continue;
                String strength = Json.str(s, "strength");
                JsonNode evidence = s.get("evidence");
                JsonNode enforced = s.get("enforced");
                signals.add(new Signal(code, Json.str(s, "text") != null ? Json.str(s, "text") : "",
                        "passkey".equals(strength) || "none".equals(strength) ? strength : "number_match",
                        enforced != null && enforced.isBoolean() && enforced.booleanValue(),
                        evidence != null && evidence.isObject() ? evidence : null));
            }
        }
        String report = Json.str(body, "report");
        String requires = Json.str(body, "requires");
        JsonNode stepUp = body.get("stepUp");
        JsonNode would = body.get("wouldStepUp");
        JsonNode visitor = body.get("visitor");
        JsonNode counts = body.get("counts");
        JsonNode confidence = body.get("confidence");
        return new CheckResult(
                oneOf(REPORTS, report) ? report : "invalid",
                Json.str(body, "requestId"), Json.str(body, "visitorId"),
                confidence != null && confidence.isNumber() ? confidence.doubleValue() : null,
                visitorOf(visitor),
                counts != null && counts.isObject() ? counts : null,
                object(body.get("network")), object(body.get("velocity")), object(body.get("bot")),
                parseAccountDevice(body.get("accountDevice")), parseSuspect(body.get("suspect")),
                signals,
                !(stepUp != null && stepUp.isBoolean() && !stepUp.booleanValue()),
                would != null && would.isBoolean() && would.booleanValue(),
                "number_match".equals(requires) || "passkey".equals(requires) ? requires : "none",
                "enforce".equals(Json.str(body, "mode")) ? "enforce" : "shadow",
                Json.str(body, "caseCode"),
                Json.str(body, "engine"));
    }

    /**
     * Reads a {@code suspect} object (a check, an event or a search row): null when it is missing or not an object.
     * The score is clamped to 0-100; an unknown band or wouldDo is null; reasons without a code are dropped.
     */
    public static Suspect parseSuspect(JsonNode raw) {
        if (raw == null || !raw.isObject()) return null;
        Long score = Json.lng(raw, "score");
        String band = Json.str(raw, "band");
        String wouldDo = Json.str(raw, "wouldDo");
        List<SuspectReason> reasons = new ArrayList<>();
        JsonNode arr = raw.get("reasons");
        if (arr != null && arr.isArray()) {
            for (JsonNode r : arr) {
                String code = Json.str(r, "code");
                if (code == null) continue;
                String by = Json.str(r, "by");
                Long points = Json.lng(r, "points");
                reasons.add(new SuspectReason(code, (int) clamp(points == null ? 0 : points, -1000, 1000),
                        oneOf(List.of("server", "site", "page", "brand"), by) ? by : null,
                        Json.str(r, "text") != null ? Json.str(r, "text") : ""));
            }
        }
        return new Suspect((int) clamp(score == null ? 0 : score, 0, 100),
                oneOf(List.of("low", "medium", "high", "critical"), band) ? band : null,
                oneOf(List.of("allow", "number_match", "passkey", "block"), wouldDo) ? wouldDo : null,
                "shadow", List.copyOf(reasons));
    }

    /** Reads an {@code accountDevice} object (a check or an event): null before an account is named, or when the status is not one this SDK knows. */
    public static AccountDevice parseAccountDevice(JsonNode raw) {
        if (raw == null || !raw.isObject()) return null;
        String status = Json.str(raw, "status");
        if (!oneOf(List.of("known", "likely", "new", "first"), status)) return null;
        return new AccountDevice(status, Json.str(raw, "visitorId"), Json.str(raw, "since"));
    }

    /** Reads an activity answer: {@code recorded} only when it says exactly true. */
    public static ActivityResult parseActivity(JsonNode raw) {
        JsonNode body = raw instanceof ObjectNode ? raw : Json.object();
        List<String> signals = new ArrayList<>();
        JsonNode arr = body.get("signals");
        if (arr != null && arr.isArray()) {
            for (JsonNode s : arr) {
                if (s.isTextual() && !s.textValue().isEmpty()) signals.add(s.textValue());
            }
        }
        JsonNode recorded = body.get("recorded");
        return new ActivityResult(recorded != null && recorded.isBoolean() && recorded.booleanValue(),
                Json.str(body, "visitorId"), Json.str(body, "pathClass"), List.copyOf(signals));
    }

    /**
     * Reads a bot-check answer. Every value comes through as Touchque sent it, one this SDK does not know yet included
     * (a new category); a missing or empty one is null. What it cannot read is "cannot tell": {@code result}
     * {@code not_detected} and {@code suggestion} {@code allow}, never a block. {@code bot} is never null; reasons
     * without a code are dropped; {@code network} is null when the answer has none. The whole answer stays in
     * {@link BotCheckResult#raw()}.
     */
    public static BotCheckResult parseBotCheck(JsonNode raw) {
        JsonNode body = raw instanceof ObjectNode ? raw : Json.object();
        JsonNode b = object(body.get("bot"));
        List<BotCheckResult.Reason> reasons = new ArrayList<>();
        JsonNode arr = b == null ? null : b.get("reasons");
        if (arr != null && arr.isArray()) {
            for (JsonNode r : arr) {
                String code = text(r, "code");
                if (code == null) continue;
                reasons.add(new BotCheckResult.Reason(code, Json.str(r, "text") != null ? Json.str(r, "text") : ""));
            }
        }
        String result = text(b, "result");
        BotCheckResult.Bot bot = new BotCheckResult.Bot(result != null ? result : "not_detected", text(b, "category"), text(b, "provider"),
                text(b, "name"), text(b, "identity"), text(b, "verifiedBy"), text(b, "confidence"), text(b, "rule"), List.copyOf(reasons));
        JsonNode n = object(body.get("network"));
        BotCheckResult.Network network = n == null ? null : new BotCheckResult.Network(asn(n.get("asn")), text(n, "asnOrg"),
                text(n, "countryCode"), n.path("hosting").isBoolean() ? Boolean.valueOf(n.path("hosting").booleanValue()) : null);
        String suggestion = text(body, "suggestion");
        return new BotCheckResult(bot, network, suggestion != null ? suggestion : "allow", text(body, "rulesVersion"), body);
    }

    /** A non-empty string field, or null. */
    private static String text(JsonNode node, String key) {
        String s = Json.str(node, key);
        return s == null || s.isEmpty() ? null : s;
    }

    /** An AS number from a number or a string ({@code 8075}, {@code AS8075}); null otherwise. */
    private static Long asn(JsonNode v) {
        if (v == null) return null;
        if (v.isIntegralNumber() && v.canConvertToLong()) return v.longValue() >= 0 ? v.longValue() : null;
        if (!v.isTextual()) return null;
        String s = v.textValue().trim();
        if (s.regionMatches(true, 0, "AS", 0, 2)) s = s.substring(2);
        return ASN.matcher(s).matches() ? Long.valueOf(s) : null;
    }

    private static long clamp(long v, long min, long max) {
        return Math.max(min, Math.min(max, v));
    }

    private static JsonNode object(JsonNode n) {
        return n != null && n.isObject() ? n : null;
    }
}
