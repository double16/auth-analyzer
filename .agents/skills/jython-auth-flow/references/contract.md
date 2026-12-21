# Jython auth flow contract

Host: `JythonAuthFlowProvider` (Java, reflection-loaded Jython; Python 2.7 style).
All functions take JSON strings and return a JSON string, or `None` for no
result. The host exposes `auth_send_request(json_str) -> response_json` (or
`None`); scripts must guard for its absence.

## Messages

Request: `{"method", "url", "path", "http_version", "service": {"host", "port",
"secure"}, "headers": [[name, value], ...], "body"}` — headers are ordered
pairs so duplicate `Set-Cookie` values are preserved. Response: `{"status",
"reason", "http_version", "headers": [[...]], "body"}`.

## Tokens and material

Located token: `{"kind": "HEADER"|"COOKIE", "name", "value",
"bearer_expected": bool}` (cookies: `bearer_expected` must be false).
Material: `{"username", "auth_token", "refresh_token"|null, "csrf_header"|null,
"csrf_cookie"|null}`.

## Functions (required unless marked optional)

- `get_config()` → `{"name", "username_claim"|null, "header_sources":
  [{"name", "bearer_expected"}], "cookie_sources": [{"name"}],
  "csrf_name_fragments": [...], "refresh_auth_path"|null,
  "refresh_csrf_path"|null}`. At least one header or cookie source required.
- `extract_session(request_json, response_json)` → material or `None`.
  Response harvest only for 2xx; response `Set-Cookie`/headers win over the
  request; username must be resolvable.
- `extract_response_update(request_json, response_json)` → `{"refresh_token",
  "csrf_header", "csrf_cookie", "source_path"}` or `None` (no username needed).
- `refresh_auth_token(request_json, response_json, current_json,
  credentials_json)` → new material or `None`. Use the current refresh token /
  existing cookies first; fall back to login only from `credentials_json`
  (never hardcode credentials).
- `refresh_csrf_token(request_json, response_json, current_json,
  credentials_json)` → material with updated CSRF (keep auth/refresh from
  `current_json`) or `None`.
- `is_unauthorized(status)` → JSON boolean; default semantics 401/403.
- `refresh_paths()` → JSON array of refresh endpoint paths (auth first, CSRF
  second). These are never rewritten or retried.
- `login_credentials()` (optional) → `{"username", "password"}` or `None`.
  Host-supplied persisted credentials override these.

## Unauthorized handling (host-side)

On any 401/403 from a refresh-capable flow: refresh auth, then CSRF (both,
even if auth succeeds), merge into the registry, rebuild the original request
with the new headers/cookies, and retry exactly once. Refresh endpoints are
excluded; refresh/retry failure returns the original response. Never log token
values or passwords.
