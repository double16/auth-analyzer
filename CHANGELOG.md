## Features

- Refactored to use Montoya API
- Require Java 21 (matches current Burp Suite's recommended runtime).
- Add regex capabilities for Match and Replace (matching and replacement with `$1`/`$2` capture groups).
- Add PwnFox container session support: auto create/update sessions from `X-PwnFox-Color` headers (or Burp highlight fallback) with configurable headers to take over.

## Fixes

- Fix semicolon-syntax path parameters (e.g. `;token=value`) dropping the HTTP version suffix from the request line when no query string follows the value.
- Fix Add If Not Exists for cookie tokens adding a URL parameter instead of appending the cookie to the `Cookie` header.
- Fix JSON token extraction missing tokens from nested arrays of arrays (e.g. `[[{...}]]`).
- Fix `getValueAsInteger` throwing `NumberFormatException` on a non-numeric persisted value (now falls back to the item default).
- Fix extension unloading leaving HTTP/proxy handlers, the context menu provider, and the analyzer thread pool running (all are now deregistered/released in `extensionUnloaded`).
- Fix `From To String` tokens keeping the "Static Value" placeholder/tooltip after being applied.
- Fix the session view throwing a NullPointerException for rows with no analyzer response for a session (and for a missing row), rendering a placeholder instead.
- Fix `StatusPanel` leaking stale token labels/buttons across re-`init` calls (token/status maps now reset each `init`).
- Fix data export crashing on rows without a session response or empty column sets (and leaking file handles).
- Fix duplicate header keys (e.g. multiple cookie-style headers) silently dropping every line but the last when building modified requests.
- Fix table cells throwing a NullPointerException when a session has no response for a row (columns now render blank).
- Fix loading a malformed setup file wiping all session tabs (setup now parses and validates fully before any UI change).
- Make configuration state thread-safe (session/filter lists are CopyOnWriteArrayList; mutable fields are volatile).
- Fix parameters with values longer than ~420 characters failing to be replaced in cookies by handling custom cookie parameters manually.
- Fix cookie parameters being dropped on removal by handling cookie removal manually.
- Fix exported report file keeping a mismatched extension when export format and chosen filename disagree (e.g. HTML export with a `.xml` filename).
- Fix table data export running Swing dialogs and file choosers off the EDT.
- Fix `createTokensFromJson` infinite recursion when extracting tokens from nested/array JSON responses (was stack overflow).
- Fix HTML export emitting a malformed closing `<th>` tag for the last column header.
- Fix non-regex match-and-replace looping forever when the replacement is longer than the match.
- Fix JSON token extraction missing tokens after an unmatched nested object or array in a response.
- Fix nested JSON token patches adding a duplicate top-level key when add-if-not-exists is enabled.
- Fix empty auto-set-parameter patterns matching every parameter name.
- Fix loading the oldest saved setup instead of the latest saved configuration.
- Fix filter JSON export emitting unescaped string literals (broken JSON).
