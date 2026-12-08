package com.touchque.devicerisk;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * Settings of a {@link DeviceRiskClient}. Anything left null falls back to the environment:
 * {@code TQ_API_KEY}, {@code TQ_API_SECRET} and {@code TQ_API_URL} (default
 * {@code https://api.touchque.com}), the same variables as the main Touchque SDK.
 *
 * <pre>{@code
 * var dr = new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_...").apiSecret("..."));
 * }</pre>
 */
public final class DeviceRiskOptions {
    public static final String DEFAULT_BASE_URL = "https://api.touchque.com";

    private String apiKey;
    private String apiSecret;
    private String baseUrl;
    private Duration timeout = Duration.ofSeconds(10);
    private HttpClient httpClient;
    private Supplier<String> requestId;

    /** Your API key from the dashboard ({@code tq_…}). */
    public DeviceRiskOptions apiKey(String value) {
        this.apiKey = value;
        return this;
    }

    /** Your API secret. Signs every request and verifies webhooks; never send it to a browser or an app. */
    public DeviceRiskOptions apiSecret(String value) {
        this.apiSecret = value;
        return this;
    }

    /** The API's address. Plain http is accepted only for localhost. */
    public DeviceRiskOptions baseUrl(String value) {
        this.baseUrl = value;
        return this;
    }

    /** Timeout of one HTTP request (default 10 seconds). */
    public DeviceRiskOptions timeout(Duration value) {
        this.timeout = value;
        return this;
    }

    /**
     * Your own HttpClient. Configure it NOT to follow redirects
     * ({@code HttpClient.Redirect.NEVER}): a redirect could replay the signed headers to another host.
     */
    public DeviceRiskOptions httpClient(HttpClient value) {
        this.httpClient = value;
        return this;
    }

    /**
     * Your own request id for the current call, sent as {@code X-Request-Id} so Touchque's error
     * reports and your logs share one id, e.g. {@code () -> MDC.get("requestId")}. Called once per
     * API request. When it is null, returns null or returns an id that is not 1-64 of
     * {@code A-Z a-z 0-9 . _ -}, the SDK sends {@code rq_} and 16 random characters.
     */
    public DeviceRiskOptions requestId(Supplier<String> value) {
        this.requestId = value;
        return this;
    }

    public Supplier<String> requestId() {
        return requestId;
    }

    public String apiKey() {
        return apiKey;
    }

    public String apiSecret() {
        return apiSecret;
    }

    public String baseUrl() {
        return baseUrl;
    }

    public Duration timeout() {
        return timeout;
    }

    public HttpClient httpClient() {
        return httpClient;
    }

    record Resolved(String apiKey, String apiSecret, String baseUrl, Duration timeout, HttpClient httpClient, Supplier<String> requestId) {
    }

    /** The options with the environment filled in, checked. */
    Resolved resolve() {
        String key = apiKey != null ? apiKey : System.getenv("TQ_API_KEY");
        String secret = apiSecret != null ? apiSecret : System.getenv("TQ_API_SECRET");
        String url = baseUrl != null ? baseUrl : System.getenv("TQ_API_URL");
        if (url == null || url.isEmpty()) url = DEFAULT_BASE_URL;
        if (key == null || key.isEmpty() || secret == null || secret.isEmpty()) {
            throw new TouchqueConfigException("Set TQ_API_KEY and TQ_API_SECRET (or apiKey and apiSecret in DeviceRiskOptions).");
        }
        if (!key.startsWith("tq_")) {
            throw new TouchqueConfigException("apiKey must start with \"tq_\". Did you accidentally swap apiKey and apiSecret?");
        }
        assertSafeBaseUrl(url, "baseUrl");
        return new Resolved(key, secret, url.replaceAll("/+$", ""), timeout, httpClient, requestId);
    }

    /** Allow plaintext http only for localhost / loopback (local development). */
    public static void assertSafeBaseUrl(String url, String name) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new TouchqueConfigException(name + " is not a valid URL: " + url);
        }
        String scheme = uri.getScheme();
        if (scheme == null || uri.getHost() == null) throw new TouchqueConfigException(name + " is not a valid URL: " + url);
        if (scheme.equalsIgnoreCase("https")) return;
        if (scheme.equalsIgnoreCase("http")) {
            if (isLoopback(uri.getHost())) return;
            throw new TouchqueConfigException("Refusing a plaintext http:// " + name + " for \"" + uri.getHost()
                    + "\". The API key and request signature would be sent in the clear: use https://.");
        }
        throw new TouchqueConfigException(name + " must be http(s): " + url);
    }

    public static boolean isLoopback(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        return h.equals("localhost") || h.equals("127.0.0.1") || h.equals("::1") || h.equals("[::1]");
    }
}
