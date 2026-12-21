#!/usr/bin/env python3
"""Redacted summary of Burp XML / plain-text HTTP captures for Jython flow generation.

Stdlib only. Burp XML: <items><item>...<request base64="..."><![CDATA[...]]>
<response base64="...">...<status>...</status></item>...</items>.
Plain text: split on request lines (METHOD path HTTP/x.y) and response lines
(HTTP/x.y status ...). Token/cookie/password values are NEVER printed; only
header/cookie names, JSON top-level key names, and candidate flags.
"""
import base64
import json
import sys
import xml.etree.ElementTree as ET

SENSITIVE = ("authorization", "cookie", "set-cookie", "password", "passwd",
             "token", "csrf", "xsrf", "refresh", "session")


def _decode(text, is_base64):
    if text is None:
        return ""
    if is_base64:
        try:
            return base64.b64decode("".join(text.split())).decode("utf-8", "replace")
        except Exception:
            return ""
    return text


def _parse_raw(raw, label):
    head, sep, body = raw.partition("\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition("\n\n")
    lines = [ln for ln in head.replace("\r\n", "\n").split("\n") if ln.strip()]
    if not lines:
        print(f"[{label}] (empty)")
        return
    print(f"[{label}] {lines[0]}")
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            print(f"  {name}: {'<redacted>' if any(s in name.strip().lower() for s in SENSITIVE) else value.strip()}")
    body = body.strip()
    if body:
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                print(f"  body JSON keys: {', '.join(sorted(obj.keys()))}")
            else:
                print(f"  body JSON type: {type(obj).__name__}")
        except Exception:
            print(f"  body: <{len(body)} bytes, non-JSON>")
    else:
        print("  body: <empty>")


def parse_burp_xml(path):
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        print(f"Failed to parse XML {path}: {exc}", file=sys.stderr)
        return 1
    for item in tree.getroot().findall("item"):
        method = (item.findtext("method") or "").strip()
        url = (item.findtext("url") or "").strip()
        status = (item.findtext("status") or "").strip()
        print(f"=== {method} {url} -> {status} ===")
        req = item.find("request")
        if req is not None:
            _parse_raw(_decode(req.text, req.get("base64") == "true"), "request")
        resp = item.find("response")
        if resp is not None:
            _parse_raw(_decode(resp.text, resp.get("base64") == "true"), "response")
        if status in ("401", "403"):
            print("  CANDIDATE: unauthorized response (auth/CSRF refresh trigger)")
    return 0


def parse_plain_text(path):
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError as exc:
        print(f"Cannot read {path}: {exc}", file=sys.stderr)
        return 1
    chunks, current = [], []
    for line in text.splitlines():
        is_start = (line.startswith("HTTP/") and " " in line) or (
            line.split(" ")[0] in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
            and " HTTP/" in line)
        if is_start and current:
            chunks.append("\n".join(current))
            current = [line]
        else:
            current.append(line)
    if current:
        chunks.append("\n".join(current))
    for i, chunk in enumerate(chunks, 1):
        _parse_raw(chunk, f"message-{i}")
    return 0


def main(argv):
    if len(argv) != 2:
        print(f"Usage: {argv[0]} <burp.xml|plain-text-file>", file=sys.stderr)
        return 2
    return parse_burp_xml(argv[1]) if argv[1].lower().endswith(".xml") else parse_plain_text(argv[1])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
