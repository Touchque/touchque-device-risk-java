# Changelog

All notable changes to this project will be documented in this file. The
format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] — 2026-11-24

### Added
- **Touchque Device Risk for Java, its own package** (Maven `com.touchque:touchque-device-risk`, package `com.touchque.devicerisk`). Device risk used to live in the main `touchque-java` package (`tq.deviceRisk()`); it moves here with the same behaviour. `DeviceRiskClient` signs requests, times out and maps errors exactly like the main SDK (`DeviceRiskOptions`: `apiKey`, `apiSecret`, `baseUrl`, `timeout`, `httpClient`, or `TQ_API_KEY` / `TQ_API_SECRET` / `TQ_API_URL`). Java 17+, java.net.http and Jackson.
- `check(requestId)` / `check(CheckOptions.ofRequest(…)|ofReport(…))` (`POST /device-risk/check`), `getEvent(requestId)` (`GET /device-risk/events/{requestId}`) and `searchEvents(SearchOptions)` (`GET /device-risk/events`), as in the main SDK 5.x.
- **`activity(new ActivityOptions(type)…)`** (`POST /device-risk/activity`): report what a visitor did that your server saw (`payment_attempt`, `login_failed`, `not_found`, `forbidden`, `otp_sent`, `code_failed`), named by `requestId`, `visitorId` or `clientIp`. The answer (`ActivityResult`) carries `recorded`, `visitorId`, `pathClass` and the abuse codes raised (`abuse_card_testing`, `abuse_card_shared`, `abuse_login_failures`, `abuse_probing`, `abuse_otp_pumping`, `abuse_code_guessing`). A card is `card(bin, last4)`; a full card number is refused with `TouchqueConfigException` before any request.
- `CheckResult.suspect()` (`Suspect`: `score` 0-100, `band`, `wouldDo`, `mode` shadow, `reasons` with `code`, `points`, `by`, `text`) and `CheckResult.accountDevice()` (`AccountDevice`: `status` known, likely, new or first, `visitorId`, `since`). `DeviceRiskClient.parseSuspect` and `parseAccountDevice` read them from an event or a search row. `matchedBy` may be `fpc` (`DeviceRiskClient.MATCHED_BY`).
- `client.webhook()` (`DeviceRiskWebhook`): `verify` with a replay cache, and the event names `EVENT_DEVICE_RISK_SIGNAL` (`DEVICE_RISK_SIGNAL`) and `EVENT_DEVICE_RISK_ALERT` (`DEVICE_RISK_ALERT`).
