## Features

- Refactored to use Montoya API
- Require Java 21 (matches current Burp Suite's recommended runtime).
- Add regex capabilities for Match and Replace (matching and replacement with `$1`/`$2` capture groups).
- Add PwnFox container session support: auto create/update sessions from `X-PwnFox-Color` headers (or Burp highlight fallback) with configurable headers to take over.

## Fixes

- Fix parameters with values longer than ~420 characters failing to be replaced in cookies by handling custom cookie parameters manually.
- Fix cookie parameters being dropped on removal by handling cookie removal manually.
- Fix exported report file keeping a mismatched extension when export format and chosen filename disagree (e.g. HTML export with a `.xml` filename).
- Fix table data export running Swing dialogs and file choosers off the EDT.
- Fix `createTokensFromJson` infinite recursion when extracting tokens from nested/array JSON responses (was stack overflow).
- Fix HTML export emitting a malformed closing `<th>` tag for the last column header.
