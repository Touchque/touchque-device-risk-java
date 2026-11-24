package com.touchque.devicerisk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.devicerisk.internal.Crypto;
import com.touchque.devicerisk.internal.Json;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Device risk webhooks ({@code DEVICE_RISK_SIGNAL}, {@code DEVICE_RISK_ALERT}): signature verification with your
 * API secret, the same scheme as every Touchque webhook. Use {@code client.webhook()}.
 */
public final class DeviceRiskWebhook {
    /** Default replay window: a callback whose signed timestamp is further than this from now is rejected. */
    public static final int DEFAULT_TOLERANCE_SECONDS = 300;

    /** An identification or a {@link DeviceRiskClient#check} raised a signal that asks for more. Never a trait. */
    public static final String EVENT_DEVICE_RISK_SIGNAL = "DEVICE_RISK_SIGNAL";
    /** An alert rule of the workspace went off ({@code alert.rule}: signup_burst, many_accounts, tamper_spike). */
    public static final String EVENT_DEVICE_RISK_ALERT = "DEVICE_RISK_ALERT";
    /** The Device risk event names. Ignore event types you do not know. */
    public static final List<String> EVENTS = List.of(EVENT_DEVICE_RISK_SIGNAL, EVENT_DEVICE_RISK_ALERT);

    /**
     * Storage for webhook {@code jti}s already accepted. {@link #checkAndSet} must atomically record the
     * jti for the TTL and return true when it was NOT seen before. Use {@link MemoryReplayCache} for one
     * process, or implement it over Redis ({@code SET key 1 NX EX ttl}) or your database when you run
     * several instances.
     */
    public interface ReplayCache {
        boolean checkAndSet(String jti, Duration ttl);

        /**
         * Forgets a jti {@link #checkAndSet} recorded, so the same delivery is handled again when Touchque
         * retries it (your handler failed on it). Over Redis, {@code DEL key}. The default keeps the jti:
         * a retry of a delivery your handler failed on is then answered as a duplicate.
         */
        default void release(String jti) {
        }
    }

    /** An in-process {@link ReplayCache}: entries expire after their TTL; the map is capped. */
    public static final class MemoryReplayCache implements ReplayCache {
        private final ConcurrentHashMap<String, Instant> seen = new ConcurrentHashMap<>();
        private final int maxEntries;

        public MemoryReplayCache() {
            this(100_000);
        }

        public MemoryReplayCache(int maxEntries) {
            this.maxEntries = Math.max(2, maxEntries);
        }

        @Override
        public synchronized boolean checkAndSet(String jti, Duration ttl) {
            Instant now = Instant.now();
            Instant exp = seen.get(jti);
            if (exp != null && exp.isAfter(now)) return false;
            if (seen.size() >= maxEntries) {
                seen.entrySet().removeIf(e -> !e.getValue().isAfter(now));
                int drop = Math.max(0, seen.size() - maxEntries * 9 / 10);
                Iterator<String> keys = seen.keySet().iterator();
                List<String> victims = new ArrayList<>();
                while (keys.hasNext() && victims.size() < drop) victims.add(keys.next());
                victims.forEach(seen::remove);
            }
            seen.put(jti, now.plus(ttl));
            return true;
        }

        @Override
        public synchronized void release(String jti) {
            if (jti != null) seen.remove(jti);
        }
    }

    private final String secret;

    /** Internal: use {@code client.webhook()}. */
    public DeviceRiskWebhook(String apiSecret) {
        this.secret = apiSecret;
    }

    /**
     * Verifies an incoming webhook (signature, signed timestamp within {@code toleranceSeconds}, and
     * with a replay cache its {@code jti}) and returns its payload.
     *
     * @param rawBody          the raw request body, exactly as received
     * @param signature        the {@code x-signature} header; null uses the {@code signature} field inside the body
     * @param toleranceSeconds reject a callback whose signed timestamp is missing, invalid or further than this from now; 0 disables the check
     * @param replayCache      when set, a second delivery of the same jti throws {@link TouchqueWebhookReplayException}
     * @throws TouchqueWebhookSignatureException not from Touchque, changed, or too old
     */
    public ObjectNode verify(String rawBody, String signature, int toleranceSeconds, ReplayCache replayCache) {
        ObjectNode payload = verify(rawBody, signature, toleranceSeconds);
        if (replayCache != null) {
            String jti = Json.str(payload, "jti");
            if (jti == null || jti.isEmpty()) throw new TouchqueWebhookSignatureException("jti is missing");
            // Remember it for twice the window so it outlives any timestamp that could still pass the freshness check.
            Duration ttl = Duration.ofSeconds(Math.max(toleranceSeconds * 2L, 600));
            if (!replayCache.checkAndSet(jti, ttl)) throw new TouchqueWebhookReplayException(jti);
        }
        return payload;
    }

    /** Verifies the signature and the freshness (5 minutes) of a webhook, without a replay cache. */
    public ObjectNode verify(String rawBody, String signature) {
        return verify(rawBody, signature, DEFAULT_TOLERANCE_SECONDS);
    }

    /** Verifies the signature and the freshness of a webhook (no replay cache) and returns its payload. */
    public ObjectNode verify(String rawBody, String signature, int toleranceSeconds) {
        JsonNode parsed = Json.parse(rawBody);
        if (!(parsed instanceof ObjectNode payload)) throw new TouchqueWebhookSignatureException("invalid JSON payload");
        String provided = signature == null || signature.isEmpty() ? Json.str(payload, "signature") : signature;
        if (provided == null || provided.isEmpty()) throw new TouchqueWebhookSignatureException("no signature provided");
        String canonical;
        try {
            canonical = canonicalize(rawBody);
        } catch (IllegalArgumentException e) {
            throw new TouchqueWebhookSignatureException("could not canonicalize the payload");
        }
        String expected = Crypto.hmacHex(secret, canonical);
        // Never put the expected signature in the exception: it would be a signing oracle.
        if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII), provided.getBytes(StandardCharsets.UTF_8))) {
            throw new TouchqueWebhookSignatureException("invalid signature");
        }
        // Touchque always signs a timestamp: a missing or unparseable one fails closed.
        if (toleranceSeconds > 0) {
            Instant at = parseTime(Json.str(payload, "timestamp"));
            if (at == null) throw new TouchqueWebhookSignatureException("timestamp is missing or invalid");
            if (Math.abs(Duration.between(at, Instant.now()).toMillis()) > toleranceSeconds * 1000L) {
                throw new TouchqueWebhookSignatureException("timestamp is outside the allowed window");
            }
        }
        return payload;
    }

    /** An ISO 8601 time (with or without an offset; without one, UTC), or null. */
    public static Instant parseTime(String s) {
        if (s == null) return null;
        try {
            return OffsetDateTime.parse(s).toInstant();
        } catch (DateTimeParseException e) {
            try {
                return LocalDateTime.parse(s).toInstant(ZoneOffset.UTC);
            } catch (DateTimeParseException e2) {
                return null;
            }
        }
    }

    /**
     * The server's stableStringify: drop {@code signature}, sort the TOP-LEVEL keys only (by UTF-16
     * code units, like JavaScript), and keep each value's bytes (nested key order, number spelling);
     * insignificant whitespace is removed.
     */
    public static String canonicalize(String rawBody) {
        TreeMap<String, String> members = new TreeMap<>();
        for (Map.Entry<String, String> e : Json.topLevelMembers(rawBody).entrySet()) {
            if (!e.getKey().equals("signature")) members.put(e.getKey(), Json.compact(e.getValue()));
        }
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, String> e : members.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            sb.append(Json.jsString(e.getKey())).append(':').append(e.getValue());
        }
        return sb.append('}').toString();
    }
}
