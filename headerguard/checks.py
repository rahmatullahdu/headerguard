"""Security header checks.

Each check looks at the response headers (lower-cased names) and returns a
Finding with the points earned out of the points available.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict

PASS = "pass"
WARN = "warn"
FAIL = "fail"

SIX_MONTHS = 15_552_000  # seconds; the minimum HSTS max-age most guides recommend


@dataclass
class Finding:
    header: str
    status: str
    points: int
    max_points: int
    message: str
    advice: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _directives(value: str) -> dict[str, str]:
    """Split a CSP-style value into {directive: sources}."""
    out: dict[str, str] = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, rest = part.partition(" ")
        out.setdefault(name.lower(), rest.strip().lower())
    return out


def check_hsts(headers: dict[str, str], https: bool) -> Finding:
    name, max_points = "Strict-Transport-Security", 25
    if not https:
        return Finding(name, FAIL, 0, max_points,
                       "Site is served over plain HTTP, so HSTS cannot apply.",
                       "Serve the site over HTTPS and redirect HTTP to HTTPS.")
    value = headers.get("strict-transport-security")
    if value is None:
        return Finding(name, FAIL, 0, max_points, "Header is missing.",
                       f"Add: Strict-Transport-Security: max-age={SIX_MONTHS * 2}; includeSubDomains")
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    age = int(match.group(1)) if match else 0
    if age >= SIX_MONTHS:
        return Finding(name, PASS, max_points, max_points, f"max-age={age}.")
    return Finding(name, WARN, 10, max_points, f"max-age={age} is shorter than six months.",
                   f"Raise max-age to at least {SIX_MONTHS}.")


def check_csp(headers: dict[str, str], https: bool) -> Finding:
    name, max_points = "Content-Security-Policy", 25
    value = headers.get("content-security-policy")
    if value is None:
        if "content-security-policy-report-only" in headers:
            return Finding(name, WARN, 5, max_points, "Only a report-only policy is set.",
                           "Enforce the policy with Content-Security-Policy once reports are clean.")
        return Finding(name, FAIL, 0, max_points, "Header is missing.",
                       "Add a policy, starting from: default-src 'self'; object-src 'none'; base-uri 'self'")
    d = _directives(value)
    script = d.get("script-src", d.get("default-src"))
    problems = []
    if script is None:
        problems.append("no script-src or default-src")
    else:
        if "'unsafe-inline'" in script and "'nonce-" not in script and "'sha" not in script:
            problems.append("'unsafe-inline' scripts allowed")
        if "'unsafe-eval'" in script:
            problems.append("'unsafe-eval' allowed")
        if re.search(r"(^|\s)(\*|https?:|data:)(\s|$)", script):
            problems.append("scripts allowed from any source")
    if problems:
        return Finding(name, WARN, 10, max_points, "Policy is weak: " + ", ".join(problems) + ".",
                       "Restrict script sources; prefer nonces or hashes over 'unsafe-inline'.")
    return Finding(name, PASS, max_points, max_points, "Policy restricts script sources.")


def check_content_type_options(headers: dict[str, str], https: bool) -> Finding:
    name, max_points = "X-Content-Type-Options", 10
    value = headers.get("x-content-type-options", "")
    if value.strip().lower() == "nosniff":
        return Finding(name, PASS, max_points, max_points, "nosniff is set.")
    msg = "Header is missing." if not value else f"Unexpected value {value!r}."
    return Finding(name, FAIL, 0, max_points, msg, "Add: X-Content-Type-Options: nosniff")


def check_framing(headers: dict[str, str], https: bool) -> Finding:
    name, max_points = "Clickjacking protection", 15
    csp = _directives(headers.get("content-security-policy", ""))
    if "frame-ancestors" in csp:
        return Finding(name, PASS, max_points, max_points,
                       f"CSP frame-ancestors {csp['frame-ancestors'] or '(empty)'}.")
    xfo = headers.get("x-frame-options", "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        return Finding(name, PASS, max_points, max_points, f"X-Frame-Options {xfo}.")
    msg = "No X-Frame-Options or CSP frame-ancestors." if not xfo else f"Unsupported X-Frame-Options {xfo!r}."
    return Finding(name, FAIL, 0, max_points, msg,
                   "Add: Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY)")


SAFE_REFERRER = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}


def check_referrer(headers: dict[str, str], https: bool) -> Finding:
    name, max_points = "Referrer-Policy", 10
    value = headers.get("referrer-policy")
    if value is None:
        return Finding(name, WARN, 5, max_points,
                       "Header is missing (browsers default to strict-origin-when-cross-origin).",
                       "Add: Referrer-Policy: strict-origin-when-cross-origin")
    # The last recognised token wins, as in browsers.
    tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
    policy = tokens[-1] if tokens else ""
    if policy in SAFE_REFERRER:
        return Finding(name, PASS, max_points, max_points, f"{policy}.")
    if policy == "unsafe-url":
        return Finding(name, FAIL, 0, max_points, "unsafe-url leaks full URLs to every site.",
                       "Use strict-origin-when-cross-origin.")
    return Finding(name, WARN, 5, max_points, f"{policy or 'empty'} can leak URLs.",
                   "Use strict-origin-when-cross-origin.")


def check_permissions(headers: dict[str, str], https: bool) -> Finding:
    name, max_points = "Permissions-Policy", 10
    if "permissions-policy" in headers:
        return Finding(name, PASS, max_points, max_points, "Browser features are restricted.")
    return Finding(name, WARN, 0, max_points, "Header is missing.",
                   "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()")


def check_disclosure(headers: dict[str, str], https: bool) -> Finding:
    name, max_points = "Information disclosure", 5
    leaks = []
    server = headers.get("server", "")
    if re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for h in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if h in headers:
            leaks.append(f"{h}: {headers[h]}")
    if leaks:
        return Finding(name, WARN, 0, max_points, "Reveals software versions: " + "; ".join(leaks) + ".",
                       "Remove version details from Server and X-Powered-By headers.")
    return Finding(name, PASS, max_points, max_points, "No software versions exposed.")


CHECKS = (check_hsts, check_csp, check_framing, check_content_type_options,
          check_referrer, check_permissions, check_disclosure)


def grade(score: int) -> str:
    for minimum, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= minimum:
            return letter
    return "F"


def run_checks(headers: dict[str, str], https: bool) -> list[Finding]:
    lowered = {k.lower(): v for k, v in headers.items()}
    return [check(lowered, https) for check in CHECKS]
