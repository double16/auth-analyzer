# Auth Analyzer
### Table of Contents
- [What is it?](#what-is-it)
- [Why should I use Auth Analyzer?](#why-should-i-use-auth-analyzer)
- [GUI Overview](#gui-overview)
- [Session Management](#session-management)
  * [Keep session for tools](#keep-session-for-tools)
  * [Shared refresh discovery](#shared-refresh-discovery)
  * [Manually setting refresh requests (JWT)](#manually-setting-refresh-requests-jwt)
  * [Related requests/responses](#related-requestsresponses)
  * [What is extracted](#what-is-extracted)
  * [Sessions tab](#sessions-tab)
  * [Analyzer tab: auto tabs](#analyzer-tab-auto-tabs)
  * [Cookie handling](#cookie-handling)
  * [Persistence](#persistence)
- [Semi Automated Authorization Testing](#semi-automated-authorization-testing)
- [Parameter Extraction](#parameter-extraction)
  * [Auto Extract](#auto-extract)
  * [From To String](#from-to-string)
  * [Static Value](#static-value)
  * [Prompt for Input](#prompt-for-input)
- [Parameter Replacement](#parameter-replacement)
  * [Replacement Location](#replacement-location)
- [Parameter Removal](#parameter-removal)
- [Sample Usage](#sample-usage)
  * [Auto extract session Cookie](#auto-extract-session-cookie)
  * [Session Header and CSRF Token Parameter](#session-header-and-csrf-token-parameter)
  * [Auto extract from JavaScript variable](#auto-extract-from-javascript-variable)
  * [Auto extract and insert a Bearer Token](#auto-extract-and-insert-a-bearer-token)
  * [Test several roles at a time](#test-several-roles-at-a-time)
  * [Refresh Auto-Extracted Parameter Value](#refresh-auto-extracted-parameter-value)
  * [Test idempotent Operations](#test-idempotent-operations)
  * [Test anonymous sessions](#test-anonymous-sessions)
  * [Test CORS configuration](#test-cors-configuration)
  * [Test CSRF Check mechanism](#test-csrf-check-mechanism)
  * [Verify the Bypass Status](#verify-the-bypass-status)
- [Processing Filter](#processing-filter)
- [PwnFox Container Sessions](#pwnfox-container-sessions)
- [Automated Response Analysis](#automated-response-analysis)
  * [Table Columns](#table-columns)
- [Features](#features)


## What is it?
The Burp extension helps you to find authorization bugs. Just navigate through the web application with a high privileged user and let the Auth Analyzer repeat your requests for any defined non-privileged user. With the possibility to define Parameters the Auth Analyzer is able to extract and replace parameter values automatically. With this for instance, CSRF tokens or even whole session characteristics can be auto extracted from responses and replaced in further requests. Each response will be analyzed and tagged on its bypass status. 

## Why should I use Auth Analyzer?
There are other existing Burp Extensions doing basically similar stuff. However, the force of the parameter feature and automatic value extraction is the main reason for choosing Auth Analyzer. With this you don’t have to know the content of the data which must be exchanged. You can easily define your parameters and cookies and Auth Analyzer will catch on the fly the values needed. The Auth Analyzer does not perform any preflight requests to learn token values. It basically repeats requests the way your web app would, with your defined user roles / sessions — except that, when enabled, it can refresh an expired token and retry a request once instead of requiring a new login.

## GUI Overview

The main window is split into three tabs:

* **Sessions** — shows the auth sessions extracted from live proxy traffic and lets you configure the auth flow (see [Session Management](#session-management)).
* **Analyzer** — the original Auth Analyzer view: session tabs, parameters, filters and bypass analysis (see the sections below).
* **Settings** — global analyzer settings (auto-set parameter patterns, thread count, request delay, status-comparison options and the `SIMILAR` length deviation, whether filters apply to manual repeats, PwnFox options, and proactive JWT refresh). Edits are staged until you press **Save**; **Revert** restores the last saved values. Settings edited inline on the Sessions tab (auth flow, username claim, Jython file, keep-session tools) are not repeated here.

In the Analyzer tab:

(1) Create or Clone a Session for every user you want to test.

(2) Save and load session setup

(3) Specify the session characteristics (Header(s) and / or Parameter(s) to replace)

(4) Set Filters if needed

(5) Start / Stop and Pause Auth Analyzer

(6) Specify table filter

(7) Navigate through Web App with another user and track results of the repeated requests

(8) Export table data to XML or HTML

(9) Manually analyze original and repeated requests / responses 


![Auth Analyzer](pics/complete_gui.png)

## Session Management
The Sessions tab keeps an up-to-date registry of the auth sessions discovered from live proxy traffic and derives the Analyzer tabs from that registry.

### Keep session for tools

The Sessions tab has **Keep session for tools:** checkboxes for Proxy, Repeater, Scanner, Intruder and Sequencer (default: Repeater only on; the choice is persisted). For checked tools, requests about to be sent are rewritten with the current auth/CSRF/refresh material for the session resolved from the request itself (refresh endpoints and disabled sessions are never rewritten), and a response the auth flow considers unauthorized (for Jython flows, the script's `is_unauthorized(request_json, response_json)`; by default 401/403) triggers the existing auth-then-CSRF refresh and a single retry. For the JWT flow, refresh replays the refresh request previously discovered from proxy traffic (see [Shared refresh discovery](#shared-refresh-discovery)) with the session's current refresh token, so an expired JWT is refreshed without a browser refresh or login. Unchecked tools are left untouched: neither their requests nor their unauthorized responses are rewritten, refreshed or retried. A Montoya session-handling action, **Auth Analyzer: keep session valid**, is also registered for use in session-handling rules; it injects the same material into the base request when the rule runs. When the Settings option **Refresh JWT auth token before it expires (within 60 seconds)** is enabled (unchecked by default), checked tools and non-baseline analyzer replays with registry-backed sessions instead refresh an expired or nearly-expired JWT via the session's captured refresh request before sending.

### Shared refresh discovery

When a response re-issues a token, the Sessions table records the request that refreshed it (its path and an in-memory copy). A discovery made for one session is shared with other sessions that carry auth material in the same places (same header/cookie names and Bearer expectation, and the same presence of refresh and CSRF tokens) and that were seen on the same host, port and TLS setting. Sharing only fills in a missing refresh or CSRF entry — a session's own discovered entry is never overwritten — and a newly seen session inherits entries already discovered for an equivalent session on the same host.

### Manually setting refresh requests (JWT)

When the JWT auth flow is selected and at least one existing session matches the selected request's host, port and TLS setting, the context menu offers **Refresh Sessions for <host>:<port>** with **Refresh Token**, **Refresh CSRF Token** and **Refresh Token and CSRF Token**. The first selected request becomes the refresh template (path and request) for every matching session — including disabled ones — replacing any auto-discovered template for the chosen kind(s), and the sessions are refreshed immediately with it. Use this when refresh discovery missed the endpoint or picked the wrong request; future automatic refreshes then replay the request you chose.

### Related requests/responses

Below the sessions table, a **Related requests/responses** list shows (newest first, for all sessions) the exchanges that supplied auth material from proxy traffic and the requests the extension itself made to refresh auth/CSRF material, including the single retry after a refresh. Analyzer replays for a non-baseline session that return an unauthorized response (by default 401/403) trigger the same auth-then-CSRF refresh and single retry as keep-session tools, resolving the session's registry material first and listing the refresh request(s) and retry here. The table uses Proxy-style columns (time, username, kind, method, host, path, status, length). Selecting a row shows, underneath the table, a short explanation of why the exchange is listed, and underneath that a split view with the Request and Response visible side by side (read-only). The history is kept in memory only, bounded to the newest 100 exchanges, and can be cleared with its **Clear** button; **Clear all** on the sessions table clears it too.

### What is extracted
Every request/response that is watched by the proxy is inspected with the currently configured auth flow. A usable session is:

* **Supported JWT formats** — compact signed JWTs (three parts), unsecured JWTs (`alg: none`, two parts or an empty signature), JWS JSON serializations (flattened and general), and encrypted JWE tokens (five-part compact or JSON serialization; recognized by shape and location but their claims cannot be read). Payloads may use either Base64 alphabet, padded or unpadded. Tokens are replayed verbatim; signatures are never verified and JWE tokens are never decrypted.
* **Auth token** — a JWT taken from the request headers and cookies listed in the auth flow's configuration (by default the `Authorization: Bearer <jwt>` header; a header entry can flag whether a `Bearer` scheme is expected), or from a top-level JSON string field in a 2xx response (which is treated as the re-issued auth token and located on the first configured header). When several JWTs are present, the first non-refresh candidate carrying the username claim is chosen as the auth token; stray JWTs are ignored.
* **Username** — a configured JWT claim of the decoded auth-token payload (default `username`).
* **CSRF token** (optional) — any request or 2xx-response header or cookie whose name contains `CSRF` or `XSRF` (case-insensitive), or a top-level JSON key with such a name (used only when no header/cookie form is present). Both the header and the cookie form are kept when present; response values take precedence over request values.
* **Additional tokens** (optional) — when a response re-issues a primary token, any other parseable JWTs in the request headers/cookies or the response headers/`Set-Cookie` that are not the auth, refresh, or CSRF token are captured as additional tokens for that session (response values win over request values). They are shown masked in the Sessions table's `Additional tokens` column, updated on refresh, persisted with the session, and applied by the keep-session rewriter; they are not written into Analyzer auto tabs.
* **Refresh token** (optional) — a JWT from a configured header or cookie (by default the `refreshToken` cookie) that looks like a refresh token: a type claim (`typ`, `token_type`, `type`) containing `refresh`, or a source name containing `refresh`. A configured refresh cookie re-issued via `Set-Cookie` in a 2xx response also updates the refresh token. When a response re-issues only refresh/CSRF material and carries no username, the update is held (in memory only) keyed by the refresh-token value in the request and applied to the next session seen carrying that refresh token.

The tokens are never shown in full in the UI or logged: the Sessions table shows only the first 4 and last 4 characters of each token (tokens of 8 characters or fewer are shown only as a masked length, e.g. `**** (6 chars)`), so a token can be identified elsewhere without leaking the useful part.

### Sessions tab
The Sessions tab lists one row per discovered session with a **Baseline** radio column, an **Enabled** checkbox, the username, the masked auth token, the masked CSRF header and CSRF cookie tokens, the masked refresh token (shown as `—` when absent), the masked `Additional tokens` (masked values joined with `; `, `—` when there are none), the `Token refresh` and `CSRF refresh` URL paths and the last-seen time. A masked token that is a JWT with a numeric `exp` claim at or before the current time is followed by a 💀 tombstone marker; replacing the token (from proxy traffic or a refresh) removes the marker when the new token is not expired, and the marker appears without new traffic once a token expires.

The **Baseline** radio identifies the session that is treated as the reference for the Analyzer table. The first session seen is selected by default; once a baseline is selected it is not changed automatically — it is only changed by clicking a different radio button (or when the baseline session is removed/cleared, in which case the first remaining session becomes the baseline). The baseline choice is saved and restored with the setup. Requests are never replayed for the baseline session: the original request already ran as that user, so the Analyzer records an `N/A` placeholder for it instead of sending a duplicate request.

The **Enabled** checkbox (checked = enabled) toggles the session on or off. A disabled session makes no requests: its Analyzer column is hidden while its tab is kept, and disabled rows are greyed out in the table. The baseline session cannot be disabled — attempting to uncheck its checkbox shows a dialog asking you to select another session as the baseline first. New sessions are enabled by default, and the enabled state is saved and restored with the setup.

The **Token refresh** and **CSRF refresh** columns show only the URL paths of the proxy requests that last refreshed the auth token and the CSRF token, respectively (`—` when the token has never been refreshed). When a request re-issues the auth token or the CSRF token, a copy of that request is captured and kept in memory only (never persisted, never logged — the table shows just the path). A refresh is counted only when a response re-issues a token different from the one previously stored for the session — a JSON body value for the auth token, or a response header, `Set-Cookie`, or JSON body value for the CSRF token; a token merely sent in a request, and the first sighting of a session, do not set the **Token refresh** or **CSRF refresh** path. The exception is an initial auth-token exchange that presents a refresh token and gets the (first) auth token from the response, which sets the **Token refresh** path.

* **Auth flow** — selects the extractor. `JWT-style (default)` is the built-in implementation for common JWT auth. `Jython file` lets you point at a Jython file defining your own auth flow (auth material, username extraction, CSRF/refresh handling and refresh functions). Choose the file with **Choose Jython file...**; the file is loaded via the Jython runtime provided by Burp (no Jython dependency is bundled), and a load failure falls back to the JWT flow. A Jython flow must implement the contract documented in `.agents/skills/jython-auth-flow/references/contract.md`; a synthetic example lives in `examples/jython-auth-flow/auth_flow.py`. When the flow's `is_unauthorized(request_json, response_json)` returns `true` (the example refreshes on `401`, and on `403` only when the JWT has expired), a refresh-capable flow refreshes the auth token, then the CSRF token, and retries the original request once (proxy and analyzer replay); refresh endpoints are never retried, and a refresh failure leaves the original response untouched. A refresh result may return a rotated refresh token, which replaces the stored one; omitting it keeps the current one, and a request carrying an already-rotated refresh token is retried with the registry's current material instead of re-sending the stale token.
* **Username claim** — the JWT claim used to identify the user. Leave it blank to auto-discover from common claim names in priority order (`username`, `user`, `user_id`, `userId`, `userID`, `user_name`, `userName`, `preferred_username`, `login`, `email`, `sub`); the first non-blank value found in live traffic freezes the claim and is saved. Changing it affects only new extractions; already discovered sessions are kept until removed or cleared.
* **Remove selected** removes the selected session from the registry (the corresponding Analyzer tab disappears on the next refresh). **Clear all** removes every discovered session after a confirmation prompt.

### Analyzer tab: auto tabs
The Analyzer tab always contains the following auto-managed tabs (they are derived from the Sessions registry, never created by hand, and cannot be renamed or cloned):

* `unauth` — removes all auth information actually discovered in live traffic: the auth, refresh and CSRF headers and cookies seen in sessions.
* `invalid` — replaces the discovered auth, refresh and CSRF headers and cookies (re-applying `Bearer` where flagged) with an invalid value (`X`).

Both tabs are built only from discovered sessions: they start empty and gain a header or cookie only once a session has carried it (deduplicated, in first-seen order), so configured sources that no session has actually used are never listed. At replay time, any header or cookie whose name matches a CSRF name fragment (`CSRF`/`XSRF`) in the request being replayed is still stripped (`unauth`) or set to `X` (`invalid`) even if that name has not been seen yet.
* The `unauth` and `invalid` tabs can be edited by hand from the start (all panel controls): the first edit (headers, scope, CORS, parameters, Match and Replace, or toggling **Add if Missing** / **Remove Header(s)**) freezes that tab — it is no longer regenerated from the registry, and replay-time CSRF supplementing also stops. Manual edits are saved and restored with the setup. Click **Revert to auto** on a frozen tab to regenerate it from the current registry. Per-session auto tabs are read-only: all controls are disabled and the tab is regenerated from the registry.
* one tab per discovered session — named after the username, with the auth token written back to the header or cookie it was found in (plus the refresh, CSRF header, and CSRF cookie tokens, if any) set as `Header(s) to replace`. Additional tokens are not written into auto tabs; the keep-session rewriter applies them instead.

Auto tabs are rebuilt as sessions are discovered or removed: new tabs appear when a session is first seen, and disappear when the session is removed from the registry. Custom sessions created in the Analyzer tab are never touched by this sync and keep their own settings. A custom tab with the same name as a discovered session shadows the auto tab.

### Cookie handling
Cookies are handled differently from other headers. In `Header(s) to Replace`, a `Cookie:` line never clears the whole `Cookie` header — instead each line replaces only the listed cookies that are already present, while every other cookie (e.g. the session cookie or the CSRF cookie) is preserved:

```
Cookie: session=06q7c9fj33rhb72f6qb60f52s6
Cookie: csrf=somevalue
AnyHeader: key=value
```

* Each `Cookie:` line is parsed as a semicolon-separated list of `name=value` pairs (one or more per line).
* A configured cookie with the same name as an existing cookie replaces that cookie in place; unmatched cookies are kept as-is.
* A named cookie that does not exist in the request is left absent; headers and cookies are only ever replaced, never added — unless **Add if Missing** is checked (unchecked by default, including on auto tabs), in which case absent headers and cookies from `Header(s) to Replace` are added as configured.
* A `Cookie:` line with a bare name (e.g. `Cookie: csrf`, no `=`) removes that cookie from the request.
* The whole `Cookie` header can still be removed via `Header(s) to Remove`. The `unauth` tab removes only the discovered auth/CSRF cookies, preserving the rest.

### Persistence
Discovered auth sessions are saved alongside the usual session setup (when the extension unloads or the setup is saved), so they are restored on the next start — including each session's enabled state (sessions with `enabled: false` are restored as disabled; if the persisted baseline session was saved as disabled it is restored as enabled, since the baseline can never be disabled). `unauth` and `invalid` are re-created automatically and are not stored as regular sessions. On Burp Suite Professional the setup is stored in the project via `persistence().extensionData()`; on Burp Suite Community Edition, where that API is unavailable, it falls back to a synthetic Site Map entry. Manual JSON export/import is unaffected.

## Semi Automated Authorization Testing
If you have the resources you want to test in your sitemap, it is very easy and quick to perform your authorization tests. In the very first step define your sessions you want to test. Then just expand your sitemap, select the resources and repeat the requests through the context menu. Additionally you can define some options which requests should be repeated and which not. With this you can perform authorization tests of a complex website within seconds.

## Parameter Extraction
The Auth Analyzer has the possibility to define parameters which are replaced before the request for the given session will be repeated. The value for the given parameter can be set according to different requirements.
### Auto Extract
The parameter value will be extracted if it occurs in a response with one of the following constraints:

* A response with a `Set-Cookie Header` with a Cookie name set to the defined `Extract Field Name`

* An `HTML Document Response` contains an input field with the name attribute set to the defined `Extract Field Name`

* A `JSON Response` contains a key set to the `Extract Field Name`

Per default the Auth Analyzer tries to auto extract the parameter value from all locations. However, clicking on the parameter settings icon lets you restrict the auto extract location according to your needs.

![Auth Analyzer](pics/param_auto_extract_location.png)

### From To String
The parameter will be extracted if the response contains the specified `From String` and `To String` in a line. The From-To String can be set either manually or directly by the corresponding context menu. Just mark the word you want to extract in any response and set as `From-To Extract` for the parameter you like.

By default the Auth Analyzer tries to extract the value from the response header, body, HTML, JSON, XML, and plain-text locations. However, clicking on the parameter settings icon lets you restrict the From-To extract location according to your needs.

![Auth Analyzer](pics/param_fromto_extract_location.png)

### Static Value
A static parameter value can be defined. This can be used for instance for static CSRF tokens or login credentials.

### Prompt for Input
You will be prompted for input if the defined parameter is present in a request. This can be used for instance to set 2FA codes.

## Parameter Replacement
If a value is set (extracted or defined by the user) it will be replaced if the corresponding parameter is present in a request. The conditions for parameter replacements are:
### Replacement Location
The parameter will be replaced if it is present at one of the following locations:

![Auth Analyzer](pics/param_replace_locations.png)

* `In Path` (e.g. `/api/user/99/profile` --> if a parameter named `user` is present, the value `99` will be replaced)

* `URL Parameter` (e.g. `email=hans.wurst[a]gmail.com`)

* `Cookie Parameter` (e.g. `PHPSESSID=mb8rkrcdg8765dt91vpum4u21v`)

* `Body Parameter` either `URL-Encoded` or `Multipart Form Data`

* `JSON Parameter` (e.g. `{"email":"hans.wurst[a]gmail.com"}`)

Per default the parameter value will be replaced at each location. However, clicking on the parameter settings icon lets you restrict the location according to your needs.

![Auth Analyzer](pics/param_replace_location.png)


## Parameter Removal
The defined parameter can be removed completely for instance to test CSRF check mechanisms. 

## Sample Usage

### Auto extract session Cookie
Define the username and password as a `static value`. The session cookie name must be defined as `auto extract`. Verify that you start navigating through the application with no session cookie set. Login to the web app. The Auth Analyzer will repeat the login request with the static parameters and automatically gets the session by the `Set-Cookie` header. This Cookie will be used for further requests of the given session. The defined Cookie will be treated as a parameter and therefore no Cookie Header must be defined.

![Auth Analyzer](pics/auto_extract_session_id_1.png)

Hint: You can restrict the extract and replace conditions for a parameter to avoid malfunction at the extracting / replacing stage.

![Auth Analyzer](pics/parameter_settings_session_cookie.png)

### Session Header and CSRF Token Parameter
Define a Cookie header and a CSRF token (with `auto value extract`). The CSRF token value will be extracted if it is present in an `HTML Input Tag`, a `Set-Cookie Header` or a `JSON Response` of the given session.

![Auth Analyzer](pics/session_header_with_csrf_token.png)

### Auto extract from JavaScript variable
Since the `Auto Extract` method only works on `HTML Input Fields`, `JSON Objects` or `Set-Cookie Headers` we must use the generic extraction method called `From To String`. With this extraction method we can extract any value from a response if it is located between a unique starting and ending string. The Auth Analyzer provides a context menu method to set the `From String` and `To String` automatically. Just mark the String you want to extract and set as `From-To Extract` by the context menu.

![Auth Analyzer](pics/auto_extract_csrftoken_from_js_var.png)

### Auto extract and insert a Bearer Token
Since the Authorization Header is not treated as a parameter (as it is done with the Cookie Header), we can use a header insertion point to achieve what we want. Just mark and right click the value you want to replace in the specified header. The `defaultvalue` will be used if no parameter value is extracted yet.

![Auth Analyzer](pics/auto_extract_and_insert_bearer_token.png)

### Test several roles at a time
Just create as many sessions as you want to test several roles at a time. 

![Auth Analyzer](pics/several_sessions_1.png)

### Refresh Auto-Extracted Parameter Value
Just press `Renew` on the session status panel or repeat the affected request by the context menu (mouse right click in the table entry). Hint: The login request(s) can be marked and filtered afterwards.

![Auth Analyzer](pics/renew_session.png)

### Test idempotent Operations
Original Requests can be dropped for testing idempotent operations (e.g. a `DELETE` function). Dropping only applies while the Analyzer is running and only to requests that are not filtered and are not known refresh endpoints.

![Auth Analyzer](pics/idempotent_operations.png)

### Test anonymous sessions
If an anonymous user needs a valid characteristic (e.g., a valid cookie value) you have to define the header as usual. Otherwise, you can define a header to remove as follows:

![Auth Analyzer](pics/test_anonymous.png)

### Test CORS configuration
You can easily test a large number of endpoints on its individual CORS settings by setting an Origin header at `Header(s) to replace` (replaced only when the request already carries one, unless **Add if Missing** is checked) and select `Test CORS` on the Session Panel. By selecting `Test CORS` the Auth Analyzer will change the HTTP method to `OPTIONS` before the request is repeated

![Auth Analyzer](pics/test_cors.png)

### Test CSRF Check mechanism
A specified parameter can be removed by selecting the `Remove Checkbox`. This can be used for instance to test the CSRF check mechanism.

![Auth Analyzer](pics/remove_csrftoken.png)

### Verify the Bypass Status
The Auth Analyzer provides a build in comparison view to verify the differences between two responses. Just mark the message you want to analyze and change the message view `(1)`. You are now able to compare the two requests `(2) (3)`. The built in `Diff` Feature will calculate and show the differences between the two requests in real time `(4)`
![Auth Analyzer](pics/compare_view.png)

Expanded Diff view:

![Auth Analyzer](pics/diff_view.png)

## Processing Filter
The Auth Analyzer should process two types of requests / responses:

* The response contains a value which must be extracted

* The requested resource should not be accessible by the defined session(s)

For instance, we don’t want to process a static JavaScript file because it is accessible for everyone and (hopefully) does not contain any protected data. To achieve this, we can set following types of filters:
*	Only In Scope (only requests to the set Scope will be processed)
*	Only Proxy Traffic (only requests to the "Proxy History" will be processed)
*	Exclude Filetypes (specified Filetypes can be excluded)
*	Exclude HTTP Methods (specified HTTP Methods can be excluded)
*	Exclude Status Codes (specified Status Codes can be excluded)
*	Exclude Paths (specified Paths can be excluded)
*	Exclude Queries / Params (specified Queries / Params can be excluded)

By default, Only In Scope, Only Proxy Traffic, Exclude Filetypes, Exclude HTTP Methods, and Exclude Status Codes are enabled; Exclude Paths and Exclude Queries / Params are disabled.

Requests to the active auth flow's known token-refresh and CSRF-refresh endpoints are never repeated by the Analyzer: repeating them could consume or rotate refresh material and break authentication. Such requests are reported as filtered (`Refresh endpoint.`) instead of being replayed.

## PwnFox Container Sessions
If you browse an application with several roles at the same time by using [PwnFox](https://github.com/yeswehack/PwnFox) Firefox containers, the Auth Analyzer can keep the sessions up to date on its own. Enable `Auto Create / Update Sessions per PwnFox Container (X-PwnFox-Color)` in the settings.

Every proxy request tagged with the `X-PwnFox-Color` header then creates (if the Auth Analyzer is stopped) or updates a session named after the container color, e.g. `red`, `blue` and `yellow`. The headers listed in `Header(s) to take over for PwnFox Sessions` (default `Authorization,Cookie`, any custom header name can be used) are taken over as `Header(s) to Replace` of that session. Logging in again in one of the containers therefore refreshes the corresponding session automatically, no copy and paste needed.

New sessions are only created while the Auth Analyzer is stopped, since a running setup can not be extended. Sessions which already exist are updated at any time, running or not.

## Automated Response Analysis
* The response is declared **SAME** if both response bodies are identical and the response codes match — or if the `Respect Response Code to flag with Status SAME` Settings option is off.
* The response is declared **SIMILAR** if the response codes match — or if the `(Condition 1) Respect Response Code to flag with Status SIMILAR` Settings option is off — and the response body lengths differ by at most the configured deviation (`(Condition 2) Deviation of Content-Length in percent to flag with Status SIMILAR`, default 5%, range 1–100).
* The response is declared **DIFFERENT** in every other case.

### Table Columns
The Analyzer tab table shows the per-request columns `ID`, `Method`, `Host`, `Path`, `Code` and `Comment`, plus one column per tab named `<session> Signal`. For the baseline session (see [Session Management](#session-management)) the table column is hidden and no request is replayed for it — the auto tab for the baseline session is kept and the other columns are untouched. Each signal cell shows the bypass status and the highest-priority signal behind the comparison: the content signal (`content`, when both response bodies are byte-identical) is shown first, then the status code (e.g. `200`, when the status codes match) and then the length signal (`length`, when the body lengths are within the similar-status tolerance). When nothing matches the cell shows `none`; when a session has no response for the row it shows `N/A (—)`.

## Features
* Session Management (Sessions tab, auto `unauth`/`invalid`/per-session Analyzer tabs, JWT-style default auth flow, Jython auth flow)
* Baseline session selection (radio column in the Sessions tab; the Analyzer table hides the baseline session's column and no requests are replayed for it)
* Enable/disable sessions from the Sessions tab
* Keep session valid for Proxy, Repeater, Scanner, Intruder and Sequencer (rewrite requests with current auth/CSRF/refresh material and refresh-and-retry once on an unauthorized response), plus a session-handling action for rules
* Automatic JWT refresh from captured refresh requests, proactive JWT refresh before expiry (optional), and shared refresh discovery across equivalent sessions
* Additional per-session tokens captured on refresh exchanges, shown masked in the Sessions table and applied on retry
* Related requests/responses panel showing exchanges that supplied auth material and extension-made refresh requests and retries
* Session Creation for each user role
* Automatic Session Creation / Update per PwnFox Container Color
* Renaming and Removing a Session
* Clone a Session
* Set any amount of Headers to replace (only headers already present are replaced, unless **Add if Missing** is checked)
* Set Headers to remove
* Set any amount of parameters to replace
* Define how the parameter value will be discovered (automatic, static, prompt for input, from to string)
* Remove a specified parameter
* Match and Replace rules (plain text or regex with capture groups)
* Detailed Filter Rules
* Detailed Status Panel for each Session
* Pause each Session separately
* Renew Auto Extracted Parameter Value automatically
* Repeat Request by context menu
* Table Data Filter
* Table Data Export Functionality (XML or HTML)
* Start / Stop / Pause the "Auth Analyzer"
* Restrict session to defined scope
* Filter Requests with same header(s)
* Drop Original Request functionality
* Detailed view of all processed Requests and Responses
* Send Header(s) and / or Parameter(s) directly to Auth Analyzer by Context Menu
* Auto save current configuration
* Save to file and load from file current configuration
* Search function in repeated requests
* Semi Automated Authorization Testing
