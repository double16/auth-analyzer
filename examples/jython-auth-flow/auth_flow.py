# Auth Analyzer Jython flow - SYNTHETIC EXAMPLE. No real credentials or tokens.
#
# Contract: see .agents/skills/jython-auth-flow/references/contract.md
# All functions take/return JSON strings (None = no result). The host exposes
# auth_send_request(json_str) -> response_json (or None). Python 2.7 / Jython.
#
# Assumptions (verify against captures before use):
# - Auth: Authorization: Bearer <JWT>; username from JWT "username" claim.
# - Refresh token: "refreshToken" cookie. POST /api/auth/refresh with the
#   refresh cookie returns {"token": <new JWT>} and Set-Cookie: refreshToken=...
# - CSRF: X-CSRF-Token header + csrfToken cookie; GET /api/auth/csrf returns
#   {"csrfToken": ...} and Set-Cookie: csrfToken=... (response wins).
# - Additional tokens: X-Device-Token header and deviceToken cookie (secondary
#   per-session JWTs, neither auth nor refresh nor CSRF); response values win.
# - No login fallback: when the refresh token is absent or rejected, the user
#   re-authenticates in the Burp browser and fresh tokens are harvested from
#   the resulting traffic.

import base64
import json
import time


def _json(obj):
    return json.dumps(obj)


def _load(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def _header(headers, name):
    for pair in headers or []:
        if len(pair) >= 2 and str(pair[0]).lower() == name.lower():
            return pair[1]
    return None


def _headers(request):
    return request.get("headers") if isinstance(request, dict) else None


def _cookies(request):
    result = {}
    value = _header(_headers(request), "Cookie")
    if value:
        for part in value.split(";"):
            if "=" in part:
                name, val = part.split("=", 1)
                result[name.strip()] = val.strip()
    return result


def _set_cookies(response):
    result = {}
    for pair in response.get("headers") or []:
        if len(pair) >= 2 and str(pair[0]).lower() == "set-cookie":
            first = str(pair[1]).split(";", 1)[0]
            if "=" in first:
                name, val = first.split("=", 1)
                result[name.strip()] = val.strip()
    return result


def _send(request_dict):
    if "auth_send_request" not in globals() or not auth_send_request:
        return None
    try:
        return _load(auth_send_request(_json(request_dict)))
    except Exception:
        return None


def _jwt_username(token):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        segment = parts[1]
        segment += "=" * ((4 - len(segment) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(segment.encode("ascii")))
        value = payload.get("username")
        return value if isinstance(value, basestring) and value else None
    except Exception:
        return None


def _jwt_exp(token):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        segment = parts[1]
        segment += "=" * ((4 - len(segment) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(segment.encode("ascii")))
        value = payload.get("exp")
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None
    except Exception:
        return None


def _jwt_expired(token):
    exp = _jwt_exp(token)
    return exp is not None and exp <= time.time()


def _header_token(name, value, bearer=False):
    if not value:
        return None
    return {"kind": "HEADER", "name": name, "value": value, "bearer_expected": bearer}


def _cookie_token(name, value):
    if not value:
        return None
    return {"kind": "COOKIE", "name": name, "value": value, "bearer_expected": False}


def _auth_from_header(request):
    value = _header(_headers(request), "Authorization")
    if value and value.lower().startswith("bearer "):
        return value[7:].strip()
    return None


def _csrf_from(request, response):
    header = cookie = None
    if response and (response.get("status") or 0) in range(200, 300):
        set_cookies = _set_cookies(response)
        if "csrfToken" in set_cookies:
            cookie = _cookie_token("csrfToken", set_cookies["csrfToken"])
        header_value = _header(response.get("headers"), "X-CSRF-Token")
        if header_value:
            header = _header_token("X-CSRF-Token", header_value)
        if not header and not cookie:
            body = _load(response.get("body"))
            if isinstance(body, dict) and body.get("csrfToken"):
                header = _header_token("X-CSRF-Token", body["csrfToken"])
    if not header:
        value = _header(_headers(request), "X-CSRF-Token")
        if value:
            header = _header_token("X-CSRF-Token", value)
    if not cookie:
        cookies = _cookies(request)
        if cookies.get("csrfToken"):
            cookie = _cookie_token("csrfToken", cookies["csrfToken"])
    return header, cookie


def _is_jwt(value):
    try:
        parts = value.split(".")
        if len(parts) != 3:
            return False
        segment = parts[1]
        segment += "=" * ((4 - len(segment) % 4) % 4)
        return isinstance(json.loads(base64.urlsafe_b64decode(segment.encode("ascii"))), dict)
    except Exception:
        return False


def _additional_from(request, response):
    # Secondary JWTs only: the auth/refresh/CSRF locations are excluded by
    # name, and only three-segment values are treated as additional JWTs.
    tokens = []
    if response and (response.get("status") or 0) in range(200, 300):
        set_cookies = _set_cookies(response)
        if set_cookies.get("deviceToken") and _is_jwt(set_cookies["deviceToken"]):
            tokens.append(_cookie_token("deviceToken", set_cookies["deviceToken"]))
        value = _header(response.get("headers"), "X-Device-Token")
        if value and _is_jwt(value):
            tokens.append(_header_token("X-Device-Token", value))
    if not tokens:
        value = _header(_headers(request), "X-Device-Token")
        if value and _is_jwt(value):
            tokens.append(_header_token("X-Device-Token", value))
        if _cookies(request).get("deviceToken") and _is_jwt(_cookies(request)["deviceToken"]):
            tokens.append(_cookie_token("deviceToken", _cookies(request)["deviceToken"]))
    return tokens


def get_config():
    return _json({
        "name": "Synthetic JWT + CSRF",
        "username_claim": "username",
        "header_sources": [{"name": "Authorization", "bearer_expected": True}],
        "cookie_sources": [{"name": "refreshToken"}],
        "csrf_name_fragments": ["CSRF", "XSRF"],
        "refresh_auth_path": "/api/auth/refresh",
        "refresh_csrf_path": "/api/auth/csrf",
    })


def refresh_paths():
    return _json(["/api/auth/refresh", "/api/auth/csrf"])


def is_unauthorized(request_json, response_json):
    try:
        response = _load(response_json)
        status = int(response.get("status")) if isinstance(response, dict) else 0
        if status == 401:
            return _json(True)
        if status == 403:
            request = _load(request_json)
            token = _auth_from_header(_headers(request)) if isinstance(request, dict) else None
            return _json(bool(token) and _jwt_expired(token))
        return _json(False)
    except Exception:
        return _json(False)


def extract_session(request_json, response_json):
    request = _load(request_json)
    response = _load(response_json)
    if not request:
        return None
    auth_value = _auth_from_header(request)
    auth_token = None
    if response and (response.get("status") or 0) in range(200, 300):
        body = _load(response.get("body"))
        if isinstance(body, dict) and body.get("token"):
            auth_token = _header_token("Authorization", body["token"], True)
    if auth_token is None and auth_value:
        auth_token = _header_token("Authorization", auth_value, True)
    if auth_token is None:
        return None
    username = _jwt_username(auth_token["value"])
    if not username:
        return None
    refresh = None
    if response and (response.get("status") or 0) in range(200, 300):
        set_cookies = _set_cookies(response)
        if "refreshToken" in set_cookies:
            refresh = _cookie_token("refreshToken", set_cookies["refreshToken"])
    if refresh is None and _cookies(request).get("refreshToken"):
        refresh = _cookie_token("refreshToken", _cookies(request)["refreshToken"])
    csrf_header, csrf_cookie = _csrf_from(request, response)
    return _json({
        "username": username,
        "auth_token": auth_token,
        "refresh_token": refresh,
        "csrf_header": csrf_header,
        "csrf_cookie": csrf_cookie,
        "additional_tokens": _additional_from(request, response),
    })


def extract_response_update(request_json, response_json):
    request = _load(request_json)
    response = _load(response_json)
    if not request or not response or not (response.get("status") or 0) in range(200, 300):
        return None
    set_cookies = _set_cookies(response)
    refresh = _cookie_token("refreshToken", set_cookies["refreshToken"]) if "refreshToken" in set_cookies else None
    csrf_header, csrf_cookie = _csrf_from(request, response)
    auth_token = None
    body = _load(response.get("body"))
    if isinstance(body, dict) and body.get("token"):
        auth_token = _header_token("Authorization", body["token"], True)
    additional_tokens = _additional_from(request, response)
    if not refresh and not csrf_header and not csrf_cookie and not auth_token and not additional_tokens:
        return None
    return _json({
        "refresh_token": refresh,
        "csrf_header": csrf_header,
        "csrf_cookie": csrf_cookie,
        "auth_token": auth_token,
        "additional_tokens": additional_tokens,
        "source_path": request.get("path"),
    })


def _base_request(request, method, path):
    return {
        "method": method,
        "url": request.get("url"),
        "path": path,
        "http_version": "HTTP/1.1",
        "service": request.get("service"),
        "headers": [pair for pair in (request.get("headers") or [])
                    if str(pair[0]).lower() not in ("host", "content-length")],
        "body": "",
    }


def refresh_auth_token(request_json, response_json, current_json):
    request = _load(request_json)
    current = _load(current_json)
    if not request or not current:
        return None
    refresh_request = _base_request(request, "POST", "/api/auth/refresh")
    response = _send(refresh_request)
    if response and (response.get("status") or 0) in range(200, 300):
        body = _load(response.get("body"))
        if isinstance(body, dict) and body.get("token"):
            username = _jwt_username(body["token"]) or current.get("username")
            if username:
                set_cookies = _set_cookies(response)
                result = {
                    "username": username,
                    "auth_token": _header_token("Authorization", body["token"], True),
                    "csrf_header": None,
                    "csrf_cookie": None,
                }
                # Optional: only return a refresh token when the server
                # rotated one; omitting the key keeps the current token.
                if "refreshToken" in set_cookies:
                    result["refresh_token"] = _cookie_token("refreshToken", set_cookies["refreshToken"])
                # Echo current additional tokens unless the refresh response
                # re-issued one at the same location.
                refreshed = _additional_from(request, response)
                result["additional_tokens"] = refreshed if refreshed else current.get("additional_tokens") or []
                return _json(result)
    return None


def refresh_csrf_token(request_json, response_json, current_json):
    request = _load(request_json)
    current = _load(current_json)
    if not request or not current:
        return None
    csrf_request = _base_request(request, "GET", "/api/auth/csrf")
    response = _send(csrf_request)
    if response and (response.get("status") or 0) in range(200, 300):
        csrf_header, csrf_cookie = _csrf_from(request, response)
        if csrf_header or csrf_cookie:
            refreshed = _additional_from(request, response)
            return _json({
                "username": current.get("username"),
                "auth_token": current.get("auth_token"),
                "refresh_token": current.get("refresh_token"),
                "csrf_header": csrf_header,
                "csrf_cookie": csrf_cookie,
                "additional_tokens": refreshed if refreshed else current.get("additional_tokens") or [],
            })
    return None
