package com.touchque.devicerisk;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.devicerisk.internal.Json;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One visitor request, for {@link DeviceRiskClient#botCheck}: the address and headers your server received, for bots
 * that never run your page's JavaScript (ChatGPT-User, GPTBot, Meta's crawlers, curl, scripts). Build it with
 * {@link #builder()}; {@link Builder#build()} checks it and keeps it to the API's limits.
 *
 * <p>What leaves your server: the address, every header name in the order received, and the header values, except
 * {@code Authorization}, {@code Cookie}, {@code Proxy-Authorization}, {@code X-Api-Key} and {@code Set-Cookie}, which
 * go with empty values (their names stay, for the order). Of {@code url} only the scheme, host, port and path go: its
 * user, password, query and fragment are dropped here. Touchque never logs or stores header values and keeps nothing
 * from a bot check beyond short-lived, keyed-hash burst counters.
 *
 * <p>What the visitor sent never makes it throw: the first 100 headers go, a name is cut to 128 characters and a value
 * to 4,096, the body is kept under 32 KB, and {@link #truncated()} tells Touchque so. A header HTTP does not allow, a
 * method other than 1 to 16 letters or a URL Touchque could not read is left out. Only what your code passes wrong (no
 * {@code ip} or not one address, a header without a name) is a {@link TouchqueConfigException}, before any request.
 *
 * <pre>{@code
 * BotCheckRequest req = BotCheckRequest.builder()
 *         .ip(request.getRemoteAddr())
 *         .header("Host", "shop.example")        // one call per header line, in the order received
 *         .header("User-Agent", userAgent)
 *         .method("GET")
 *         .url("https://shop.example/checkout")
 *         .build();
 * }</pre>
 *
 * Immutable and thread-safe; a {@link Builder} is not.
 */
public final class BotCheckRequest {
    /** At most this many headers go; the rest is left out and {@link #truncated()} says so. */
    public static final int MAX_HEADERS = 100;

    /** A longer header name is cut to this many characters. */
    public static final int MAX_NAME_LENGTH = 128;

    /** A longer header value is cut to this many characters. */
    public static final int MAX_VALUE_LENGTH = 4096;

    /** The body is kept to this many bytes of JSON: 32 KB, a little under 32 KiB so either reading of the API's limit holds. */
    public static final int MAX_BODY_BYTES = 32_000;

    /** Headers sent with an empty value, their name and place kept (compared ignoring case). */
    public static final List<String> BLANKED_HEADERS = List.of("authorization", "cookie", "proxy-authorization", "x-api-key", "set-cookie");

    /** What {@code httpVersion} is sent as. */
    public static final List<String> HTTP_VERSIONS = List.of("1.0", "1.1", "2", "3");

    // A longer URL is left out, never cut: a signature may cover its path.
    private static final int MAX_URL_LENGTH = 4096;
    private static final int MAX_JA4_LENGTH = 128;
    // The methods the API reads; anything else is left out.
    private static final Pattern METHOD = Pattern.compile("[A-Za-z]{1,16}");
    // A header name as HTTP allows it (RFC 9110 token).
    private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+\\-.^_`|~0-9A-Za-z]+");
    private static final Pattern AUTHORITY = Pattern.compile("([A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]+)*\\.?)(?::([0-9]{0,5}))?");
    private static final Pattern NUMERIC = Pattern.compile("[0-9]+|0[xX][0-9A-Fa-f]*");
    private static final Pattern OCTET = Pattern.compile("25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9]");
    private static final Pattern DOTTED_QUAD = Pattern.compile("(?:(?:" + OCTET + ")\\.){3}(?:" + OCTET + ")");
    private static final Pattern MAPPED = Pattern.compile("::[fF]{4}:(" + DOTTED_QUAD + ")");
    private static final Pattern HEX_GROUP = Pattern.compile("[0-9A-Fa-f]{1,4}");
    private static final Pattern HTTP_URL = Pattern.compile("(https?|wss?)://([^/]*)(/.*)?", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

    private final String ip;
    private final List<Map.Entry<String, String>> headers;
    private final boolean headersInOrder;
    private final String method;
    private final String url;
    private final String httpVersion;
    private final String tlsCiphers;
    private final String ja4;
    private final boolean truncated;
    private final ObjectNode body;
    private final int bytes;

    private BotCheckRequest(String ip, List<Map.Entry<String, String>> headers, boolean headersInOrder, String method, String url,
            String httpVersion, String tlsCiphers, String ja4, boolean truncated) {
        this.ip = ip;
        this.headers = List.copyOf(headers);
        this.headersInOrder = headersInOrder;
        this.method = method;
        this.url = url;
        this.httpVersion = httpVersion;
        this.tlsCiphers = tlsCiphers;
        this.ja4 = ja4;
        this.truncated = truncated;
        this.body = toBody();
        this.bytes = Json.write(body).getBytes(StandardCharsets.UTF_8).length;
    }

    /** A new, empty request. */
    public static Builder builder() {
        return new Builder();
    }

    /** The visitor's address, as sent. */
    public String ip() {
        return ip;
    }

    /**
     * The header lines as sent: names as given (one over 128 characters cut), the {@link #BLANKED_HEADERS} with empty
     * values, every value cut to 4,096 characters (shorter when the body would pass 32 KB). After
     * {@link Builder#unorderedHeaders}, one line per name.
     */
    public List<Map.Entry<String, String>> headers() {
        return headers;
    }

    /** False after {@link Builder#unorderedHeaders}: the headers then go as an object and Touchque reads nothing from their order. */
    public boolean headersInOrder() {
        return headersInOrder;
    }

    /** The request's method as sent, or null. */
    public String method() {
        return method;
    }

    /** The request's address as sent: scheme, host, port and path only (or the path alone), or null. */
    public String url() {
        return url;
    }

    /** {@code 1.0}, {@code 1.1}, {@code 2} or {@code 3}, or null. */
    public String httpVersion() {
        return httpVersion;
    }

    /** The TLS ciphers your edge saw, as sent, or null. */
    public String tlsCiphers() {
        return tlsCiphers;
    }

    /** The JA4 TLS fingerprint your edge saw, as sent, or null. */
    public String ja4() {
        return ja4;
    }

    /** True when headers were left out or cut to the API's limits; Touchque reads it as a sign in itself. */
    public boolean truncated() {
        return truncated;
    }

    /** The JSON body of {@code POST /device-risk/bot-check}. */
    ObjectNode body() {
        return body;
    }

    private ObjectNode toBody() {
        ObjectNode out = Json.object().put("ip", ip);
        if (headersInOrder) {
            // [name, value] pairs: the order is the request's own.
            ArrayNode pairs = out.putArray("headers");
            for (Map.Entry<String, String> h : headers) pairs.addArray().add(h.getKey()).add(h.getValue());
        } else {
            ObjectNode map = out.putObject("headers");
            for (Map.Entry<String, String> h : headers) map.put(h.getKey(), h.getValue());
        }
        Json.put(out, "method", method);
        Json.put(out, "url", url);
        Json.put(out, "httpVersion", httpVersion);
        if (tlsCiphers != null || ja4 != null) {
            ObjectNode tls = out.putObject("tls");
            Json.put(tls, "ciphers", tlsCiphers);
            Json.put(tls, "ja4", ja4);
        }
        if (truncated) out.put("truncated", true);
        return out;
    }

    /** Collects one request; {@link #build()} checks it. Not thread-safe. */
    public static final class Builder {
        private record Line(String name, String value) {
        }

        private String ip;
        private final List<Line> lines = new ArrayList<>();
        private boolean ordered = true;
        private String method;
        private String url;
        private String httpVersion;
        private String tlsCiphers;
        private String ja4;

        private Builder() {
        }

        /**
         * Required: the visitor's IPv4 or IPv6 address as your server saw it (behind your own proxy, the one it
         * forwarded). A zone is dropped and {@code ::ffff:a.b.c.d} goes as {@code a.b.c.d}.
         */
        public Builder ip(String v) {
            this.ip = v;
            return this;
        }

        /** One header line, in the order your server received them; a name received twice is two lines. A null value is no header. */
        public Builder header(String name, String value) {
            lines.add(new Line(name, value));
            return this;
        }

        /**
         * Header lines in the order received: Netty's or Vert.x's headers, or the {@code entrySet()} of a map that keeps
         * the order (Spring's {@code HttpHeaders}, a {@code LinkedHashMap}). An entry's value is a String, or a
         * collection of Strings (one line each, in order). An empty one is a request that had no headers at all.
         */
        public Builder headers(Iterable<? extends Map.Entry<String, ?>> inOrder) {
            if (inOrder != null) {
                for (Map.Entry<String, ?> e : inOrder) add(e.getKey(), e.getValue());
            }
            return this;
        }

        /**
         * Headers from a map that does not keep their order (a {@code HashMap}, the JDK HTTP server's headers): they go as
         * an object, so Touchque reads nothing from the order instead of reading a wrong one. A value is a String, or a
         * collection of Strings, joined with ", " like a repeated header. Once used, every header of this request goes
         * this way.
         */
        public Builder unorderedHeaders(Map<String, ?> headers) {
            if (headers != null) {
                headers.forEach(this::add);
                ordered = false;
            }
            return this;
        }

        /** The request's method ({@code GET}, {@code POST}…), as received; one that is not 1 to 16 letters is left out. */
        public Builder method(String v) {
            this.method = v;
            return this;
        }

        /**
         * The request's http(s) URL, e.g. a servlet's {@code getRequestURL()}, or its path. Only the scheme, host, port
         * and path are sent: the user, password, query and fragment never leave your server. A host Touchque could not
         * read goes as the path alone; anything else, or a URL over 4,096 characters, is left out.
         */
        public Builder url(String v) {
            this.url = v;
            return this;
        }

        /**
         * The HTTP version the visitor spoke to your edge, only when your edge tells you: {@code 1.0}, {@code 1.1},
         * {@code 2} or {@code 3}, or as it names them ({@code HTTP/1.1}, {@code HTTP/2.0}, {@code HTTP_2}, {@code h2});
         * anything else is left out. Never your server's own {@code getProtocol()}: behind a proxy that is the proxy's
         * connection, not the visitor's.
         */
        public Builder httpVersion(String v) {
            this.httpVersion = v;
            return this;
        }

        /**
         * What your TLS edge saw of the visitor, when it tells you: the cipher list it was offered (cut to 4,096
         * characters) and the JA4 fingerprint (one over 128 characters is not a JA4 and is left out). Either may be null.
         */
        public Builder tls(String ciphers, String ja4) {
            this.tlsCiphers = ciphers;
            this.ja4 = ja4;
            return this;
        }

        /**
         * The request, kept to the API's limits. Refused with {@link TouchqueConfigException} only without an ip (or with
         * one that is not an address) or with a header without a name. No header at all goes as {@code []}: HTTP/1.0
         * allows a request without any, so a visitor can never make this throw.
         */
        public BotCheckRequest build() {
            String address = address(ip);
            if (address == null) {
                throw new TouchqueConfigException("deviceRisk.botCheck(): ip is required: one IPv4 or IPv6 address (the visitor's, as your server saw it)");
            }
            boolean[] cut = {false};
            List<Map.Entry<String, String>> sent = ordered ? orderedLines(cut) : mergedLines(cut);
            if (sent.size() > MAX_HEADERS) {
                sent = sent.subList(0, MAX_HEADERS); // more is not a browser: the rest is left out, never an error
                cut[0] = true;
            }
            List<Map.Entry<String, String>> limited = new ArrayList<>(sent.size());
            for (Map.Entry<String, String> h : sent) {
                String name = h.getKey();
                boolean blank = blanked(name);
                String value = blank ? "" : cut(h.getValue(), MAX_VALUE_LENGTH);
                if (name.length() > MAX_NAME_LENGTH || (!blank && value.length() < h.getValue().length())) cut[0] = true;
                limited.add(Map.entry(cut(name, MAX_NAME_LENGTH), value));
            }
            String m = trimToNull(method);
            String ciphers = trimToNull(tlsCiphers);
            String j = trimToNull(ja4);
            return fit(address, limited, ordered, m != null && METHOD.matcher(m).matches() ? m : null, hostAndPath(url), version(httpVersion),
                    ciphers == null ? null : cut(ciphers, MAX_VALUE_LENGTH), j != null && j.length() <= MAX_JA4_LENGTH ? j : null, cut[0]);
        }

        private void add(String name, Object value) {
            if (value instanceof Iterable<?> values) {
                for (Object v : values) lines.add(new Line(name, text(v)));
            } else if (value instanceof Object[] values) {
                for (Object v : values) lines.add(new Line(name, text(v)));
            } else {
                lines.add(new Line(name, text(value)));
            }
        }

        /** The lines that go, as given: pseudo-headers and null values left out, and a header HTTP does not allow. */
        private List<Map.Entry<String, String>> orderedLines(boolean[] cut) {
            List<Map.Entry<String, String>> out = new ArrayList<>(lines.size());
            for (Line l : lines) {
                if (goes(l, cut)) out.add(Map.entry(l.name(), l.value()));
            }
            return out;
        }

        /** One line per name, ignoring case: the first spelling, its values joined the way HTTP joins a repeated header. */
        private List<Map.Entry<String, String>> mergedLines(boolean[] cut) {
            Map<String, String> spelling = new LinkedHashMap<>();
            Map<String, StringBuilder> joined = new HashMap<>();
            for (Line l : lines) {
                if (!goes(l, cut)) continue;
                String key = l.name().toLowerCase(Locale.ROOT);
                StringBuilder value = joined.get(key);
                if (value == null) {
                    spelling.put(key, l.name());
                    joined.put(key, new StringBuilder(l.value()));
                } else {
                    value.append(", ").append(l.value());
                }
            }
            List<Map.Entry<String, String>> out = new ArrayList<>(spelling.size());
            spelling.forEach((key, name) -> out.add(Map.entry(name, joined.get(key).toString())));
            return out;
        }
    }

    /**
     * Whether a line goes: an HTTP/2 pseudo-header (method and url carry it, and {@code :path} has the query) or a null
     * value does not; neither does a header HTTP does not allow (a name that is not a token, a line break or NUL in the
     * value), on which the API would refuse the whole check, and {@code cut} then says one was left out.
     */
    private static boolean goes(Builder.Line l, boolean[] cut) {
        if (l.name() == null || l.name().isEmpty()) throw new TouchqueConfigException("deviceRisk.botCheck(): a header name must not be empty");
        if (l.name().startsWith(":") || l.value() == null) return false;
        if (!TOKEN.matcher(l.name()).matches() || l.value().indexOf('\r') >= 0 || l.value().indexOf('\n') >= 0 || l.value().indexOf('\0') >= 0) {
            cut[0] = true;
            return false;
        }
        return true;
    }

    /**
     * The body within 32 KB: the longest values are cut to one length, the longest that fits. Names always fit (100 of
     * 128 characters); only a url or cipher list made long by escaping can crowd them out, so tls goes first, then the
     * url, and the last headers only after that.
     */
    private static BotCheckRequest fit(String ip, List<Map.Entry<String, String>> headers, boolean ordered, String method, String url,
            String httpVersion, String ciphers, String ja4, boolean truncated) {
        BotCheckRequest whole = new BotCheckRequest(ip, headers, ordered, method, url, httpVersion, ciphers, ja4, truncated);
        if (whole.bytes <= MAX_BODY_BYTES) return whole;
        int drop = 0; // 1: without tls, 2: without tls and the url
        while (drop < 2 && shrunk(whole, headers.size(), 0, drop).bytes > MAX_BODY_BYTES) drop++;
        int low = 0;
        int high = MAX_VALUE_LENGTH - 1;
        while (low < high) {
            int mid = (low + high + 1) / 2;
            if (shrunk(whole, headers.size(), mid, drop).bytes <= MAX_BODY_BYTES) low = mid;
            else high = mid - 1;
        }
        int count = headers.size();
        BotCheckRequest out = shrunk(whole, count, low, drop);
        while (out.bytes > MAX_BODY_BYTES && count > 0) out = shrunk(whole, --count, 0, drop);
        return out;
    }

    /** {@code whole} with its first {@code count} headers, values cut to {@code limit}, without tls ({@code drop} 1) and the url (2). */
    private static BotCheckRequest shrunk(BotCheckRequest whole, int count, int limit, int drop) {
        List<Map.Entry<String, String>> kept = new ArrayList<>(count);
        boolean cut = whole.truncated || count < whole.headers.size();
        for (Map.Entry<String, String> h : whole.headers.subList(0, count)) {
            String value = cut(h.getValue(), limit);
            cut = cut || value.length() < h.getValue().length();
            kept.add(Map.entry(h.getKey(), value));
        }
        return new BotCheckRequest(whole.ip, kept, whole.headersInOrder, whole.method, drop < 2 ? whole.url : null, whole.httpVersion,
                drop < 1 ? whole.tlsCiphers : null, drop < 1 ? whole.ja4 : null, cut);
    }

    private static boolean blanked(String name) {
        return BLANKED_HEADERS.contains(name.toLowerCase(Locale.ROOT));
    }

    /** {@code s} cut to {@code max} UTF-16 units (JavaScript's length), never through a surrogate pair. */
    private static String cut(String s, int max) {
        if (s.length() <= max) return s;
        if (max == 0) return "";
        return s.substring(0, Character.isHighSurrogate(s.charAt(max - 1)) ? max - 1 : max);
    }

    private static String text(Object v) {
        return v == null ? null : v.toString();
    }

    /** Whitespace stripped (not every control character, as {@code trim()} would), or null when nothing is left. */
    private static String trimToNull(String s) {
        if (s == null) return null;
        String t = s.strip();
        return t.isEmpty() ? null : t;
    }

    /** One IPv4 or IPv6 address, read here (never a DNS lookup): a zone dropped, {@code ::ffff:a.b.c.d} as {@code a.b.c.d}; else null. */
    static String address(String raw) {
        String s = trimToNull(raw);
        if (s == null) return null;
        int zone = s.indexOf('%');
        if (zone >= 0) s = s.substring(0, zone);
        Matcher mapped = MAPPED.matcher(s);
        if (mapped.matches()) s = mapped.group(1);
        return DOTTED_QUAD.matcher(s).matches() || ipv6(s) ? s : null;
    }

    /** An IPv6 address in its text forms (RFC 4291 2.2: groups, one "::", an IPv4 tail). */
    private static boolean ipv6(String s) {
        if (s.isEmpty() || s.length() > 45) return false;
        int gap = s.indexOf("::");
        if (gap >= 0 && s.indexOf("::", gap + 1) >= 0) return false;
        String head = gap >= 0 ? s.substring(0, gap) : s;
        String tail = gap >= 0 ? s.substring(gap + 2) : "";
        List<String> groups = new ArrayList<>();
        if (!head.isEmpty()) groups.addAll(List.of(head.split(":", -1)));
        int headGroups = groups.size();
        if (!tail.isEmpty()) groups.addAll(List.of(tail.split(":", -1)));
        int units = 0;
        for (int i = 0; i < groups.size(); i++) {
            String g = groups.get(i);
            boolean last = i == groups.size() - 1 && (gap < 0 || i >= headGroups);
            if (last && DOTTED_QUAD.matcher(g).matches()) units += 2;
            else if (HEX_GROUP.matcher(g).matches()) units += 1;
            else return false;
        }
        return gap >= 0 ? units <= 7 : units == 8;
    }

    /**
     * Scheme, host, port and path of an http(s) URL (ws and wss read as http and https), or a path: a user, a password, a
     * query or a fragment never leaves your server. A host Touchque could not read goes as the path alone; anything
     * else, or one over 4,096 characters, is null.
     */
    static String hostAndPath(String raw) {
        String u = trimToNull(raw);
        if (u == null) return null;
        String head = u.substring(0, firstOf(u, "?#", 0));
        String out;
        if (head.startsWith("/")) {
            out = head;
        } else {
            Matcher m = HTTP_URL.matcher(head);
            if (!m.matches()) return null;
            String scheme = m.group(1).toLowerCase(Locale.ROOT);
            scheme = scheme.equals("ws") ? "http" : scheme.equals("wss") ? "https" : scheme;
            String authority = m.group(2).substring(m.group(2).lastIndexOf('@') + 1);
            String path = m.group(3) == null ? "" : m.group(3);
            out = plainHost(authority) ? scheme + "://" + authority + path : path.isEmpty() ? "/" : path;
        }
        return out.length() <= MAX_URL_LENGTH ? out : null;
    }

    /**
     * A host Touchque reads as it is: letters, digits, dots, hyphens and underscores, an IPv4 address, a port up to
     * 65535. Anything else (the Host header is the visitor's) goes as the path alone, so an odd Host never makes the API
     * refuse the check.
     */
    private static boolean plainHost(String authority) {
        Matcher m = AUTHORITY.matcher(authority);
        if (!m.matches()) return false;
        String port = m.group(2);
        if (port != null && !port.isEmpty() && Integer.parseInt(port) > 65535) return false;
        String host = m.group(1).endsWith(".") ? m.group(1).substring(0, m.group(1).length() - 1) : m.group(1);
        String[] labels = host.split("\\.", -1);
        for (String label : labels) {
            if (label.regionMatches(true, 0, "xn--", 0, 4)) return false;
        }
        // A name that ends in a number is read as an IPv4 address: it must be one.
        return !NUMERIC.matcher(labels[labels.length - 1]).matches() || DOTTED_QUAD.matcher(host).matches();
    }

    private static int firstOf(String s, String chars, int from) {
        for (int i = from; i < s.length(); i++) {
            if (chars.indexOf(s.charAt(i)) >= 0) return i;
        }
        return s.length();
    }

    /** {@code 1.0}, {@code 1.1}, {@code 2} or {@code 3} from the forms servers write; null (left out) for anything else. */
    private static String version(String v) {
        String s = trimToNull(v);
        if (s == null) return null;
        s = s.toUpperCase(Locale.ROOT);
        if (s.startsWith("HTTP/") || s.startsWith("HTTP_")) s = s.substring(5).replace('_', '.');
        return switch (s) {
            case "1.0", "1.1" -> s;
            case "2", "2.0", "H2", "H2C" -> "2";
            case "3", "3.0", "H3" -> "3";
            default -> null;
        };
    }
}
