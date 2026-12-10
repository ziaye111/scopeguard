"""Offline configuration lint and report comparison for maintainers.

No HTTP requests are made. Inputs are saved, redacted header fixtures from the
app and route the maintainer owns. Reports contain no header values or bodies.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

MAX_BYTES = 65536
SCHEMA = "scopeguard-policy-v1"
HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_\x60|~-]{1,80}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,99}")
POLICIES = {
    "transport": "Serve public traffic over HTTPS.",
    "hsts": "Set a positive max-age on HTTPS after reviewing the HTTPS rollout.",
    "content_security_policy": "Use an enforcing CSP for HTML. Review script policy and test it in a browser.",
    "framing": "Set CSP frame-ancestors to the origins that may embed the page, or deny framing.",
    "mime_sniffing": "Set X-Content-Type-Options to nosniff.",
    "referrer_policy": "Use a deliberate referrer policy such as strict-origin-when-cross-origin.",
}
ACCEPTED_REFERRER = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
WORSE = {"pass": 0, "review": 1, "missing": 2, "invalid": 3}


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key!r}.")
        result[key] = value
    return result


def read_object(path: Path) -> dict[str, Any]:
    with path.open("rb") as file:
        raw = file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"Input files must be no larger than {MAX_BYTES} bytes.")
    doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_json)
    if not isinstance(doc, dict):
        raise ValueError("Expected a JSON object.")
    return doc


def _context(doc):
    service, route = doc.get("service"), doc.get("route")
    transport, response = doc.get("transport"), doc.get("response")
    if not isinstance(service, str) or not LABEL.fullmatch(service):
        raise ValueError("A short, non-sensitive service label is required.")
    if not isinstance(route, str) or not LABEL.fullmatch(route) or "?" in route:
        raise ValueError("Use a named route, not a URL with query data.")
    if transport not in ("http", "https") or response not in ("html", "api"):
        raise ValueError("Transport must be http or https, and response must be html or api.")
    return {"service": service, "route": route, "transport": transport, "response": response}


def lint(doc: dict[str, Any]) -> dict[str, Any]:
    context = _context(doc)
    raw = doc.get("headers")
    if not isinstance(raw, dict) or len(raw) > 40:
        raise ValueError("Provide up to 40 headers as a JSON object.")
    headers = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not HEADER_NAME.fullmatch(name) or not isinstance(value, str) or len(value) > 3000:
            raise ValueError("Header names and values must be short text strings.")
        key = name.lower()
        if key in headers or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Duplicate or multi-line response headers are not supported.")
        if key in {"cookie", "authorization", "set-cookie", "proxy-authorization"}:
            raise ValueError("Remove credentials and cookies from the fixture.")
        headers[key] = value.strip()
    checks = {}

    def add(id, outcome, summary):
        checks[id] = {"outcome": outcome, "summary": summary, "next_step": POLICIES[id]}

    is_https = context["transport"] == "https"
    add("transport", "pass" if is_https else "review",
        "Fixture recorded over HTTPS." if is_https else "Fixture recorded over plaintext HTTP.")
    strict = headers.get("strict-transport-security")
    if not is_https:
        add("hsts", "not_applicable", "Browsers ignore HSTS delivered over plain HTTP.")
    elif strict is None:
        add("hsts", "missing", "No HSTS header in the fixture.")
    else:
        ages = re.findall(r"(?:^|;)\s*max-age\s*=\s*([0-9]{1,12})(?=\s*(?:;|$))", strict, re.I)
        good = len(ages) == 1 and int(ages[0]) > 0
        add("hsts", "pass" if good else "invalid",
            "A positive max-age is present." if good else "No single positive max-age could be read.")

    if context["response"] != "html":
        add("content_security_policy", "not_applicable", "This fixture is marked as an API response.")
        add("framing", "not_applicable", "This fixture is marked as an API response.")
    else:
        csp = headers.get("content-security-policy", "")
        directives = {}
        for entry in csp.split(";"):
            tokens = entry.lower().split()
            if tokens:
                directives.setdefault(tokens[0], tokens[1:])
        scripts=directives.get("script-src", directives.get("default-src", []))
        scripts_extra=directives.get("script-src-elem", []) + directives.get("script-src-attr", [])
        broad={"*", "'unsafe-inline'", "'unsafe-eval'", "http:", "https:", "data:", "blob:"}
        if not csp:
            add("content_security_policy", "missing", "No enforcing CSP header. Report-only does not enforce.")
        elif "default-src" not in directives and "script-src" not in directives:
            add("content_security_policy", "review", "No default-src or script-src directive was recognized.")
        elif not scripts or broad.intersection(scripts+scripts_extra) or "," in csp:
            add("content_security_policy", "review", "The script policy needs manual review.")
        else:
            add("content_security_policy", "pass", "An enforcing policy with a default or script directive is present.")
        framing = directives.get("frame-ancestors", [])
        xfo = headers.get("x-frame-options", "").casefold()
        if framing == ["'none'"] or framing == ["'self'"] or (not framing and xfo in {"deny", "sameorigin"}):
            add("framing", "pass", "A recognized deny or same-origin framing rule is present.")
        elif framing or xfo:
            add("framing", "review", "A framing rule is present but needs manual review.")
        else:
            add("framing", "missing", "No recognized framing rule was found.")
    mime = headers.get("x-content-type-options")
    add("mime_sniffing", "missing" if mime is None else "pass" if mime.casefold() == "nosniff" else "invalid",
        "Expected X-Content-Type-Options: nosniff.")
    referrer = headers.get("referrer-policy")
    chosen = referrer.split(",")[-1].strip().casefold() if referrer else ""
    add("referrer_policy", "missing" if referrer is None else "pass" if chosen in ACCEPTED_REFERRER else "review",
        "Review the last listed fallback and choose a policy that limits referrer disclosure.")
    return {"schema": SCHEMA, **context, "checks": checks}


def compare(base: dict[str, Any], updated: dict[str, Any]) -> dict[str, Any]:
    for doc in (base, updated):
        if doc.get("schema") != SCHEMA or not isinstance(doc.get("checks"), dict) or set(doc["checks"]) != set(POLICIES):
            raise ValueError("Both inputs must be complete policy-v1 reports from ScopeGuard.")
    context = _context(base)
    if context != _context(updated):
        raise ValueError("Compare the same service, named route, response type, and transport.")
    results = []
    for key in POLICIES:
        before = base["checks"][key]
        after = updated["checks"][key]
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError("A policy report entry is invalid.")
        a, b = before.get("outcome"), after.get("outcome")
        if not isinstance(a, str) or not isinstance(b, str) or any(x not in WORSE and x != "not_applicable" for x in (a,b)):
            raise ValueError("A policy outcome is invalid.")
        if a != b:
            change = "review" if "not_applicable" in (a,b) else "regression" if WORSE[b] > WORSE[a] else "improvement"
            results.append({"check":key,"before":a,"after":b,"change":change})
    return {"schema":"scopeguard-comparison-v1",**context,"changes":results}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="scopeguard")
    actions = parser.add_subparsers(dest="action", required=True)
    policy = actions.add_parser("policy", help="lint a saved header configuration; offline only")
    policy.add_argument("fixture", type=Path)
    policy.add_argument("--json", action="store_true")
    cmp = actions.add_parser("compare", help="compare two saved policy reports; offline only")
    cmp.add_argument("baseline", type=Path)
    cmp.add_argument("current", type=Path)
    cmp.add_argument("--json", action="store_true")
    cmp.add_argument("--fail-on-regression", action="store_true", help="exit 1 for a regression")
    args = parser.parse_args(argv)
    try:
        if args.action == "policy":
            report = lint(read_object(args.fixture))
            if args.json:
                print(json.dumps(report,indent=2))
            else:
                print(f"{report['service']} / {report['route']} (offline {report['response']} policy)")
                for key, entry in report["checks"].items():
                    print(f"[{entry['outcome']}] {key}: {entry['summary']}")
                    if entry["outcome"] not in ("pass","not_applicable"):
                        print(f"  Next step: {entry['next_step']}")
            return 0
        report = compare(read_object(args.baseline), read_object(args.current))
    except (OSError,ValueError,TypeError,RecursionError) as error:
        print(f"Cannot read policy input: {error}",file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report,indent=2))
    else:
        for entry in report["changes"]:
            print(f"[{entry['change']}] {entry['check']}: {entry['before']} -> {entry['after']}")
        if not report["changes"]:
            print("No changes to the recorded control outcomes.")
    return 1 if args.fail_on_regression and any(x["change"]=="regression" for x in report["changes"]) else 0
