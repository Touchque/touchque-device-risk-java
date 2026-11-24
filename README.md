# Touchque Device Risk for Java

The official Java server SDK for **Touchque Device Risk**: a visitor ID for every browser on your sign-up,
password-reset, sign-in or approval page, the risk engine's verdict for an account, and the abuse your own
server sees (card testing, failed sign-ins, probing, SMS pumping, code guessing).

- Maven: `com.touchque:touchque-device-risk`, package `com.touchque.devicerisk`
- Java 17+, `java.net.http` and Jackson
- Device risk is a paid add-on, off until your workspace turns it on (409 `device_risk_off` until then).

The browser half is the Device Risk browser SDK (npm `@touchque/device-risk`, or its script tag `device.js`):
it identifies the browser and gives your form a `touchque_request_id` field. This package is the server half.
It does not need the main `touchque-java` package. If you also use Touchque sign-in approvals, pass the same
requestId to the main SDK's `LoginRequestOptions.deviceRiskRequestId(…)` / `Risk.CheckOptions.deviceRiskRequestId(…)`.

## Install

```xml
<dependency>
  <groupId>com.touchque</groupId>
  <artifactId>touchque-device-risk</artifactId>
  <version>1.0.0</version>
</dependency>
```

## Set up

```java
import com.touchque.devicerisk.DeviceRiskClient;
import com.touchque.devicerisk.DeviceRiskOptions;

// TQ_API_KEY=tq_...  TQ_API_SECRET=...  (TQ_API_URL defaults to https://api.touchque.com)
var dr = new DeviceRiskClient();
// or: new DeviceRiskClient(new DeviceRiskOptions().apiKey("tq_...").apiSecret("...").timeout(Duration.ofSeconds(5)));
```

Every call is signed with your API secret (HMAC-SHA256, the same scheme as every Touchque SDK), so the client
belongs on your server. It is thread-safe: create one and reuse it. Redirects are never followed; plain
`http://` is accepted only for localhost.

## Check a page's identification for an account

```java
DeviceRiskClient.CheckResult r = dr.check(DeviceRiskClient.CheckOptions
        .ofRequest(request.getParameter("touchque_request_id"))
        .event("sign_up")
        .externalUsername(email));
if (r.stepUp()) {
    // Ask for more on this page: an emailed code, a passkey, a number-matched approval. Never refuse on it.
}
```

Pass the field as it came. Missing, empty, made up or expired, it is still a verdict (`report` missing,
unknown, expired; the signal `device_identification_missing`), never an exception: a page without the tag, or
with it blocked, only gets the visitor a step-up.

`CheckResult`: `report`, `requestId`, `visitorId` (`tqv_…`), `confidence`, `visitor` (with `matchedBy`: `key`,
`fpc`, `sid`, `traits`, `new`), `counts`, `network`, `velocity`, `bot`, `signals`, `stepUp`, `wouldStepUp`,
`requires`, `mode`, `caseCode`, `engine`, and:

- `accountDevice()`: did this account use this device before? `status` `known`, `likely`, `new` or `first`
  (null before an account is named).
- `suspect()`: the suspect score, in shadow: `score` 0-100, `band` (`low`, `medium`, `high`, `critical`),
  `wouldDo` (`allow`, `number_match`, `passkey`, `block`) and every reason with its points and who proves it
  (`server`, `site`, `page`, `brand`). It decides nothing yet.

## Read and search identifications

```java
JsonNode ev = dr.getEvent(requestId);                                   // the trusted identification
DeviceRiskClient.Suspect suspect = DeviceRiskClient.parseSuspect(ev.get("suspect"));

String cursor = null;
do {
    DeviceRiskClient.SearchResult page = dr.searchEvents(new DeviceRiskClient.SearchOptions()
            .account("ada@example.com").stepUp(true).limit(50).cursor(cursor));
    page.events().forEach(row -> System.out.println(row.get("requestId").asText()));
    cursor = page.nextCursor();
} while (cursor != null);
```

`from`/`to` take YYYY-MM-DD or ISO times (7 days by default, at most 90). `ip` is an address or a CIDR range
and is never returned. A search that would read too much is a 422 `search_too_broad`.

## Report what a visitor did

```java
DeviceRiskClient.ActivityResult a = dr.activity(new DeviceRiskClient.ActivityOptions("payment_attempt") // login_failed, not_found, forbidden, otp_sent, code_failed
        .requestId(request.getParameter("touchque_request_id"))
        .outcome("declined")                  // approved, declined, error
        .card("411111", "1111"));             // BIN and last 4 digits only
if (a.signals().contains("abuse_card_testing")) {
    // e.g. stop taking cards from this visitor
}
```

Name the visitor by `requestId`, `visitorId` or `clientIp` (a bot that never runs your page still counts on its
network). For 24 hours the visitor's next checks carry the abuse codes and the suspect score weighs them.
**Never send a card number**: a card is its BIN (6 to 8 digits) and last 4 digits only. Anything that looks like
a card number is refused with `TouchqueConfigException` before a request is made. `phone` (for `otp_sent`) and
`path` (for `not_found` / `forbidden`; only its class is counted) are optional.

## Webhooks

```java
ObjectNode payload = dr.webhook().verify(rawBody, request.getHeader("x-signature"), 300, replayCache);
switch (payload.path("event").asText()) {
    case DeviceRiskWebhook.EVENT_DEVICE_RISK_SIGNAL -> { /* a signal that asks for more */ }
    case DeviceRiskWebhook.EVENT_DEVICE_RISK_ALERT -> { /* an alert rule went off */ }
    default -> { }
}
```

Use `DeviceRiskWebhook.MemoryReplayCache` for one process, or implement `DeviceRiskWebhook.ReplayCache` over
Redis or your database.

## Errors (unchecked)

| Exception | When |
|---|---|
| `TouchqueConfigException` | Missing keys, a swapped key and secret, plain http to a remote host, a bad argument, a card number |
| `TouchqueApiException` | Touchque answered with an error: `status()`, `code()` (`device_risk_off`, `invalid_request`…), `caseCode()`, `retryAfter()`, `body()` |
| `TouchqueFeatureException` | 403: Device risk is not in the organization's plan, is being turned off, or is off on this deployment (`feature()` is `device_risk`) |
| `TouchqueNetworkException` | The request never reached Touchque (generally safe to retry) |
| `TouchqueWebhookSignatureException` / `TouchqueWebhookReplayException` | A webhook that is not from Touchque, was changed, is too old, or was already accepted |

These are this package's own classes in `com.touchque.devicerisk`, named like the main SDK's (`com.touchque`).
If a file uses both, import one of them by its full name.

## Privacy

Collect device data only on sign-up, password-reset, sign-in and approval pages, and name it in your privacy
notice. Touchque keeps keyed hashes only, with a key of your workspace alone (no device is linked across
Touchque customers), for the retention your workspace sets (30 to 90 days).

## License

MIT
