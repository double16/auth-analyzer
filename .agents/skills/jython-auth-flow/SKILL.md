---
name: jython-auth-flow
description: Generate an Auth Analyzer Jython auth-flow file from Burp XML or plain-text HTTP request/response captures. Use when the user provides traffic and wants a Jython flow providing auth material (headers/cookies), CSRF material, refresh_auth_token and refresh_csrf_token functions.
---

# Jython Auth Flow Generator

## Inputs

- Burp XML export (`.xml`, possibly huge): `<items><item>` with `url`,
  `host`, `port`, `protocol`, `method`, `path`, `status`, and `request` /
  `response` elements whose `base64` attribute is `"true"` or `"false"`;
  values are in CDATA. The DOCTYPE/internal DTD is not meaningful.
- Plain-text files: raw HTTP request/response blocks.
- Never use a real capture as a fixture or example; derive only structure.

## Workflow

1. Summarize the capture without leaking secrets:
   `python3 .agents/skills/jython-auth-flow/scripts/parse_burp_xml.py <file>`.
   The parser prints only header/cookie names, JSON top-level key names, and
   candidate flags (401/403, `Set-Cookie`, token-ish keys). Do not paste raw
   token, cookie, or password values into the output file or the answer.
2. Identify: auth header/cookie + whether `Bearer` is expected; JWT vs opaque
   token (three base64url segments) and the username claim; CSRF header and/or
   cookie (name contains `CSRF`/`XSRF`, or a JSON key); refresh token source;
   auth-refresh endpoint (2xx response re-issues auth/refresh material);
   CSRF endpoint; and any additional per-session header/cookie tokens (JWTs
   that are neither auth, refresh, nor CSRF) to carry as `additional_tokens`.
   Keep a short checklist of anything not evidenced. There is
   no login fallback: fresh credentials come from the user re-authenticating
   in the Burp browser and the resulting traffic being harvested.
3. Write the Jython file in Python 2.7 style implementing the contract in
   `references/contract.md`: `get_config`, `extract_session`,
   `extract_response_update`, `refresh_auth_token`, `refresh_csrf_token`,
   `is_unauthorized`, and `refresh_paths`. Refresh functions must use
   `auth_send_request(...)` (guarded) and use the current refresh token /
   existing cookies only.
4. Validate: run the parser against the generated example's fixtures;
   check the file parses (Python 3 `ast.parse` after replacing
   `basestring` with `str` is a syntax smoke test only — the runtime is
   Jython 2.7); confirm no real secret appears in the file.
5. Present the file plus the unverified-assumptions checklist; do not claim
   a Burp/Jython live run unless one was actually performed.

## Reference

- `examples/jython-auth-flow/auth_flow.py` — synthetic, credential-free
  example for `Authorization: Bearer` + `refreshToken` cookie + `X-CSRF-Token`
  / `csrfToken` cookie.
- `fixtures/` — redacted Burp XML and plain-text captures with synthetic
  `SYNTHETIC-*` values only.
