package com.touchque.devicerisk;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;

/**
 * The answer of {@link DeviceRiskClient#botCheck}: which bot sent the request, whether its name is proven, the network
 * it came from, and what Touchque would do. A value Touchque adds later (a new category, a new suggestion) comes
 * through as it is, and the whole answer stays in {@link #raw()}. Read one with {@link DeviceRiskClient#parseBotCheck}.
 *
 * @param bot          the verdict; never null
 * @param network      the network the address belongs to, from Touchque's own data; null when Touchque cannot tell
 * @param suggestion   advice only, in shadow: Touchque never enforces it, act on it yourself if you want.
 *                     {@code allow}: a verified bot, a declared crawler, assistant or other bot Touchque cannot
 *                     check, or no bot.
 *                     {@code block}: a spoofed name (identity unverified, or a signature that failed).
 *                     {@code challenge}: an AI agent that only names itself (it acts for a person: ask that
 *                     person), automation that does not say what it is (an HTTP client, a headless browser, a
 *                     browser whose claims contradict each other) or a suspected bot. {@code allow} when the answer
 *                     has none: "cannot tell" never blocks
 * @param rulesVersion the version of Touchque's rules that answered, e.g. {@code 2026.11.25-1}, to tell answers apart
 *                     in your logs
 * @param raw          the whole answer as it came, with any field this SDK does not know yet
 */
public record BotCheckResult(Bot bot, Network network, String suggestion, String rulesVersion, JsonNode raw) {
    /** {@link Bot#result()} values. */
    public static final List<String> RESULTS = List.of("detected", "suspected", "not_detected");

    /** {@link Bot#category()} values today; a new one comes through as it is. */
    public static final List<String> CATEGORIES = List.of("ai_agent", "ai_assistant", "ai_crawler", "ai_search", "search_crawler", "link_preview",
            "seo", "monitoring", "archiver", "feed_reader", "security_scanner", "http_client", "headless_browser", "automation");

    /** {@link Bot#identity()} values. */
    public static final List<String> IDENTITIES = List.of("verified", "unverified", "claimed");

    /** {@link Bot#verifiedBy()} values. */
    public static final List<String> VERIFIED_BY = List.of("signature", "ip_list", "reverse_dns", "asn");

    /** {@link Bot#confidence()} values. */
    public static final List<String> CONFIDENCES = List.of("high", "medium", "low");

    /** {@link #suggestion()} values. */
    public static final List<String> SUGGESTIONS = List.of("allow", "block", "challenge");

    /**
     * Which bot it is. Each value comes as Touchque sent it, a new one included; null when the answer has none (except
     * {@code result}).
     *
     * @param result     {@code detected} (a bot, by its name, its signature or how it behaves), {@code suspected} (signs
     *                   of automation, not certain) or {@code not_detected} (no sign of a bot, also when the answer has
     *                   none); never null
     * @param category   what kind of bot: {@code ai_agent} (acts for a person: books, buys, fills in forms),
     *                   {@code ai_assistant} (fetches a page a person asked an AI about, e.g. ChatGPT-User),
     *                   {@code ai_crawler} (collects pages to train AI, e.g. GPTBot), {@code ai_search} (indexes pages
     *                   for an AI's search, e.g. OAI-SearchBot), {@code search_crawler} (a search engine),
     *                   {@code link_preview} (fetches a link to show its preview), {@code seo}, {@code monitoring}
     *                   (uptime checks), {@code archiver}, {@code feed_reader}, {@code security_scanner},
     *                   {@code http_client} (curl, a script, a library), {@code headless_browser} (a browser run by
     *                   software, without a screen) or {@code automation} (a browser driven by software); null when no
     *                   bot
     * @param provider   who runs it, e.g. {@code OpenAI}; null when unknown
     * @param name       the bot's name, e.g. {@code ChatGPT-User}; null when unknown
     * @param identity   whether the name is proven. {@code verified}: its operator's signature, published addresses or
     *                   reverse DNS proved it. {@code unverified}: it claims a name whose operator publishes a way to
     *                   check, and that check failed, so the name is spoofed. {@code claimed}: a name its operator gives
     *                   no way to check, or one Touchque cannot check right now. Null when no name was claimed
     * @param verifiedBy what proved the name: {@code signature} (its Web Bot Auth signature), {@code ip_list} (its
     *                   operator's published addresses), {@code reverse_dns} (the address's own name, checked back to the
     *                   address) or {@code asn} (its operator's own network); null unless verified
     * @param confidence how sure Touchque is of {@code result}: {@code high}, {@code medium} or {@code low}
     * @param rule       the rule that decided, a stable id for your logs and your own rules, e.g.
     *                   {@code directory.chatgpt_user}, {@code http_client.curl} or
     *                   {@code browser.chromium_without_client_hints}; null when none
     * @param reasons    every sign Touchque saw, each with a sentence your fraud team can read; empty when none
     */
    public record Bot(String result, String category, String provider, String name, String identity, String verifiedBy, String confidence,
            String rule, List<Reason> reasons) {
    }

    /**
     * One sign behind the verdict.
     *
     * @param code a stable code, for your logs and rules
     * @param text the sign in an English sentence a fraud team reads ({@code ""} when the answer has none)
     */
    public record Reason(String code, String text) {
    }

    /**
     * The network the address belongs to, from Touchque's own data (never a location finer than the country).
     *
     * @param asn         its autonomous system number, e.g. 8075; null when unknown
     * @param asnOrg      who runs the network, e.g. {@code Microsoft Corporation}; null when unknown
     * @param countryCode its country, ISO 3166-1 alpha-2 (e.g. {@code US}); null when unknown
     * @param hosting     true for a cloud or hosting network, where people rarely browse from; null when unknown
     */
    public record Network(Long asn, String asnOrg, String countryCode, Boolean hosting) {
    }
}
