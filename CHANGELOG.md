## Features

- Refactored to use Montoya API
- Require Java 21 (matches current Burp Suite's recommended runtime).

## Fixes

- Fix exported report file keeping a mismatched extension when export format and chosen filename disagree (e.g. HTML export with a `.xml` filename).
- Fix table data export running Swing dialogs and file choosers off the EDT.
- Fix `createTokensFromJson` infinite recursion when extracting tokens from nested/array JSON responses (was stack overflow).
- Fix HTML export emitting a malformed closing `<th>` tag for the last column header.
