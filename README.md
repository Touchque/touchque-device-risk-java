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
  <version>1.2.1</version>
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

`network()` and `bot()` come as the API answers them (`JsonNode`), in `getEvent()` and search rows too.

`network` is the address as the risk engine saw it, never coordinates: the operator (`asn`, `asnOrg`), `type`
(`isp`, `hosting`, `tor`, `relay` for Apple's iCloud Private Relay, `unknown`) and `proxy` (on a public proxy list in
the last 30 days: context; absent from older servers). Newer servers add `kind`, the kind of network: `residential`, `mobile_carrier`,
`education`, `business`, `public_wifi`, `hosting`, `proxy`, `vpn`, `tor`, `relay` or `unknown`
(`DeviceRiskClient.NETWORK_KINDS`). It is an open list: new values may be added in minor versions, so keep a default
branch. `kindSource` says where the kind came from, and `vpn` is a VPN company's own address. `shared` means many
browsers used this address on your pages in the last 24 hours (a school, an office, a café, a mobile operator), with
`sharedVisitors24h` and `sharedAccounts24h` as "at least" counts (1, 2, 5, 10, 100 or 1000). `lookAlikeMatching`
`false` means the browser was recognised only by its own key, cookie or stored id, never because it looks like
another one. The suspect score counts one network reason at most: Tor (30 points), hosting (20), a VPN
(`network_vpn`, 10) or a proxy (`network_proxy`, 6); the other kinds, `shared` and `lookAlikeMatching` add nothing.
The new fields are absent from older servers and null for identifications made before them.

Touchque uses the IP2Proxy LITE database for [proxy and VPN detection](https://www.ip2location.com).
This site or product includes IP2Proxy LITE data available from https://lite.ip2location.com.

```java
JsonNode net = r.network();                                         // null without an address
String kind = net == null ? null : net.path("kind").asText(null);  // null: not classified
boolean shared = net != null && net.path("shared").asBoolean(false);
```

`bot` sums up what the page saw: `result` (`detected`, `suspected`, `not_detected`), `type` (`ai_agent`,
`automation`, `script`), `reasons` and `tools`. `tools` names the automation tools (`selenium`, `playwright`,
`puppeteer`, `phantomjs`, `nightmare`, `headless_chrome`) and, from servers since 2026-11-25 and pages on the browser
SDK 3.2.0 or later, the AI agents driving the page: `claude_agent` (the Claude app's browser or Claude in Chrome),
`comet_agent` (Perplexity Comet), `genspark_agent`, `browser_use`, `stagehand` and `skyvern`. Each tool is also a
`tool_<name>` reason. Other reasons include `headless_window` (headless Chrome's default window), `emulator` (an
Android emulator), `cdp_input` (a press with no pressure), `input_no_focus` (a click or key into a page that was not in
front), `insert_text_bulk` (text that arrived whole, no key pressed) and `scripted_click` (a form sent with no click
or key); older servers send no AI agents and none of the last four. New tools and reasons may be added in minor
versions.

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

`networkKind("education")` keeps one kind of network (`kind` is the page): it matches only identifications classified
since network kind exists, never older ones. `shared(true)` keeps the identifications whose own address was shared,
`shared(false)` the ones counted and not shared; an identification that was not counted matches neither. Older
servers ignore both filters.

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

## Bot check: a request that never runs your page

Many bots never run JavaScript, so the page tag never sees them: ChatGPT-User, GPTBot, Meta's crawlers, curl,
scripts. Send Touchque one visitor request's address and headers from your server; it answers which bot it is,
whether that name is proven, and what it would do. Touchque decides on its own servers with its own data (the bot
operators' published addresses and signing keys, its own reverse DNS), never another service. What it cannot check
right now is `claimed`, never a guess.

```java
// Spring MVC, or any servlet: one header(...) per header line, in the order your server received them.
BotCheckRequest.Builder b = BotCheckRequest.builder()
        .ip(request.getRemoteAddr())                 // behind your own proxy: the address it forwarded
        .method(request.getMethod())
        .url(request.getRequestURL().toString());    // only the scheme, host, port and path are sent
// httpVersion(...) and tls(...) only from what your edge saw: getProtocol() is the connection to this server.
for (String name : Collections.list(request.getHeaderNames())) {
    for (String value : Collections.list(request.getHeaders(name))) b.header(name, value);
}
BotCheckResult r = dr.botCheck(b.build());
if ("block".equals(r.suggestion())) {
    // A spoofed name: it says ChatGPT-User and OpenAI's own list says otherwise. Your call: Touchque only advises.
}
```

`bot`: `result` (`detected`, `suspected`, `not_detected`), `category` (`ai_assistant`, `ai_crawler`, `http_client`,
`headless_browser`…), `provider` and `name` (`OpenAI`, `ChatGPT-User`), `identity` (`verified`; `unverified`, a
spoofed name; `claimed`, a name it cannot check), `verifiedBy` (`signature`, `ip_list`, `reverse_dns`, `asn`),
`confidence`, `rule` and every reason as a sentence. Then `network` (`asn`, `asnOrg`, `countryCode`, `hosting`),
`suggestion` (`allow`, `block`, `challenge`: advice in shadow, Touchque never enforces it) and `rulesVersion`. New
values come through as they are, and the whole answer stays in `raw()`.

`Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key` and `Set-Cookie` go with empty values and the query
string stays on your server; Touchque never logs or stores header values. What the visitor sent never makes it throw:
the first 100 headers go, a name is cut to 128 characters and a value to 4,096, the body is kept under 32 KB, and
`truncated()` tells Touchque so; a header HTTP does not allow, a method other than 1 to 16 letters or a URL Touchque
could not read is left out. Only no `ip` (or one that is not an address) or a header without a name is refused with
`TouchqueConfigException` before any request. A request with no headers goes as `[]`. Pass `httpVersion(...)` and
`tls(...)` only when your edge tells you what the visitor's were: behind a proxy, `getProtocol()` is the proxy's. If
your platform gives headers as a map without their order, use `unorderedHeaders(map)`. The call runs on your request
path, so keep the client's `timeout` short.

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
| `TouchqueConfigException` | Missing keys, a swapped key and secret, plain http to a remote host, a bad argument, a card number, a bot check without the visitor's address |
| `TouchqueApiException` | Touchque answered with an error: `status()`, `code()` (`device_risk_off`, `invalid_request`…), `caseCode()`, `retryAfter()`, `body()` |
| `TouchqueFeatureException` | 403: Device risk is not in the organization's plan, is being turned off, or is off on this deployment (`feature()` is `device_risk`) |
| `TouchqueNetworkException` | The request never reached Touchque (generally safe to retry) |
| `TouchqueWebhookSignatureException` / `TouchqueWebhookReplayException` | A webhook that is not from Touchque, was changed, is too old, or was already accepted |

These are this package's own classes in `com.touchque.devicerisk`, named like the main SDK's (`com.touchque`).
If a file uses both, import one of them by its full name.

### Case codes and request ids

Every `TouchqueApiException` carries two ids, 5xx errors included:

- `e.caseCode()`: the code to show your end user, e.g. "Something went wrong. Tell support: 7K2-P9Q-XMB". A 5xx answer
  carries an error code (9 characters, XXX-XXX-XXX); a refusal carries its "Why?" code (`K7P-2QX`). It may be null.
- `e.requestId()`: the call's `X-Request-Id` (not an identification's `requestId`). Log it with your own error.

Your team can open the code in the Touchque dashboard (Reports → Errors); an error opened there shows its request id, to match your logs. Every API request sends `X-Request-Id`: pass `new DeviceRiskOptions().requestId(() -> MDC.get("requestId"))`
to reuse your own id (1-64 of `A-Z a-z 0-9 . _ -`), otherwise the SDK sends `rq_` and 16 random characters.
A `TouchqueNetworkException` carries the `requestId()` it sent.

```java
try {
    var result = dr.check(requestId);
} catch (TouchqueApiException e) {
    log.error("Touchque call failed: requestId={} caseCode={}", e.requestId(), e.caseCode());
    throw e;
}
```

## Privacy

Collect device data only on sign-up, password-reset, sign-in and approval pages, and name it in your privacy
notice. Touchque keeps keyed hashes only, with a key of your workspace alone (no device is linked across
Touchque customers), for the retention your workspace sets (30 to 90 days).

## License

MIT
