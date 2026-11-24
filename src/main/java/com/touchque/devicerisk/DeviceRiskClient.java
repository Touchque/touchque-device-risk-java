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
 */
public final class DeviceRiskClient {
    public static final String DEFAULT_BASE_URL = DeviceRiskOptions.DEFAULT_BASE_URL;

    /** The pages a device report may come from. */
    public static final List<String> EVENTS = List.of("sign_in", "sign_up", "password_reset", "approval");

    /** What the page had sent: ok, replayed, or no usable identification. */
    public static final List<String> REPORTS = List.of("ok", "replayed", "missing", "unknown", "expired", "invalid");

    /** How a visitor was recognised ({@code matchedBy} in {@code visitor}, an event and a search row). */
    public static final List<String> MATCHED_BY = List.of("key", "fpc", "sid", "traits", "new");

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
        this.http = new TouchqueHttp(r.apiKey(), r.apiSecret(), r.baseUrl(), r.timeout(), r.httpClient());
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
     * from phones like this one on this network), device_input_synthetic (typed or clicked like software)
     * and device_ai_agent (an AI agent or bot by its own signature or user agent); these two ask for a
     * number-matched step-up only, never a block. An activity you reported may add abuse_* codes for 24 hours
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
     * sid, traits, new), sealed, status, labels. {@code stepUp}: ask for more on this page, never a reason to
     * refuse. {@code mode}: enforce when at least one raised signal is enforced, else shadow. {@code caseCode}
     * opens the decision record ("Why?"). {@code network}: the address as the risk engine saw it (never
     * coordinates; type isp, hosting, tor or unknown). {@code velocity}: the visitor's counts. {@code bot}: one
     * answer to "a bot?" (result detected, suspected or not_detected; reasons; type ai_agent, automation, script
     * or null; tools; agent; input). {@code accountDevice}: whether this account used this device before (null
     * before an account is named, or on older servers). {@code suspect}: the suspect score, in shadow (null on
     * older servers). {@code engine}: "unavailable" when the risk engine could not be reached and the verdict is a
     * safe default (null when the answer carries none).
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
     * returned; {@code cursor}: the previous page's {@code nextCursor}, as it came; {@code limit}: 1 to 100.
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

        public SearchOptions limit(int v) {
            if (v < 1 || v > 100) throw new TouchqueConfigException("deviceRisk.searchEvents() limit must be 1 to 100");
            return put("limit", Integer.toString(v));
        }
    }

    /**
     * One page: pass {@code nextCursor} back as {@code cursor} until it is null. No event carries an address. A
     * row's {@code matchedBy} is key, fpc, sid, traits or new; its {@code suspect} reads with {@link #parseSuspect}.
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
     * sure, what the page showed, the engine's verdict, and on newer servers {@code accountDevice} and
     * {@code suspect} (read them with {@link #parseAccountDevice} and {@link #parseSuspect}). Read-only.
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
                visitor != null && visitor.isObject() ? visitor : null,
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

    private static long clamp(long v, long min, long max) {
        return Math.max(min, Math.min(max, v));
    }

    private static JsonNode object(JsonNode n) {
        return n != null && n.isObject() ? n : null;
    }
}
