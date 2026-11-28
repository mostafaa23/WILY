"""Insecure cookie flags scanner (OWASP A02:2025 - Security Misconfiguration).

One GET to each in-scope origin, then a pure inspection of every
``Set-Cookie`` header on the response. Per cookie it reports:

* **missing Secure** - the cookie is also sent over plain HTTP, where it
  can be read or injected by anyone on the network path.
* **missing HttpOnly** - the cookie is readable from JavaScript, so any XSS
  can steal it. CSRF-token cookies (``csrftoken``, ``XSRF-TOKEN``, ...) are
  exempt: frameworks need them to be script-readable by design.
* **SameSite missing** - the cookie relies on the browser default
  (``Lax`` in current Chromium/Firefox, nothing in older browsers), so
  cross-site request protection is implicit rather than declared.
* **SameSite=None without Secure** - rejected by modern browsers (the
  cookie is dropped) and fully cross-site in older ones.

Severity per issue: missing ``Secure`` / ``HttpOnly`` and
``SameSite=None`` without ``Secure`` are medium, a missing ``SameSite`` is
low. A **sensitive** cookie (session / auth / token style name, see
``is_sensitive_cookie``) is bumped one level (medium -> high,
low -> medium); a non-sensitive cookie (preferences, analytics, LB
stickiness) is capped at low. All cookies on one origin are grouped into
ONE finding (``security-misconfig-cookie-flags``) at the worst severity.

Coverage, stated honestly in the finding evidence:

* Only the origin root is fetched - cookies issued elsewhere (``/login``,
  API responses) are not seen.
* ``HttpEngine`` follows redirects and returns only the final response, so
  cookies set on an intermediate 30x hop are not seen.
* ``HttpResponse.headers`` is a plain dict that folds repeated
  ``Set-Cookie`` headers into one comma-joined value. The scanner reads
  ``HttpResponse.set_cookies`` (the raw, unfolded list from urllib3) and
  only falls back to splitting the folded value when that list is not
  available; the evidence records which source was used.

Version banners (``Server`` / ``X-Powered-By``) are reported by the
``security_headers`` scanner, not here.

Safety: a single read-only GET through the injected scope-enforcing
``HttpEngine``. No body is sent, nothing is written, cookie values are
never copied into the finding. No confirmation flag.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from wily.scanners.base import BaseScanner, Finding
from wily.scanners.http_engine import HttpEngine
from wily.scanners.session_fixation import (
    CookieFacts,
    is_sensitive_session_cookie,
    parse_set_cookie,
    split_set_cookie_header,
)

logger = logging.getLogger("wily.cookie_flags")

CATEGORY = "security-misconfig-cookie-flags"

ISSUE_MISSING_SECURE = "missing Secure"
ISSUE_MISSING_HTTPONLY = "missing HttpOnly"
ISSUE_SAMESITE_MISSING = "SameSite missing"
ISSUE_SAMESITE_NONE_INSECURE = "SameSite=None without Secure"

_BASE_SEVERITY = {
    ISSUE_MISSING_SECURE: "medium",
    ISSUE_MISSING_HTTPONLY: "medium",
    ISSUE_SAMESITE_NONE_INSECURE: "medium",
    ISSUE_SAMESITE_MISSING: "low",
}

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# Credential-bearing names that session_fixation's session-ID pattern does
# not cover (it targets session identifiers specifically).
_TOKEN_NAME_RE = re.compile(
    r"token|jwt|access|refresh|remember|bearer|credential|login",
    re.IGNORECASE,
)

# CSRF double-submit cookies must be readable by the page's own JS.
_CSRF_NAME_RE = re.compile(r"csrf|xsrf", re.IGNORECASE)

SOURCE_RAW = "raw_set_cookie_headers"
SOURCE_FOLDED = "split_folded_header"

_COVERAGE_NOTE = (
    "Only the origin root's final response (after redirects) is inspected; "
    "cookies set on other paths or on intermediate redirect hops are not seen."
)
_FOLDED_NOTE = (
    " Raw Set-Cookie headers were unavailable, so cookies were recovered by "
    "splitting the comma-folded header; a cookie whose value contains a "
    "comma may be mis-split, and a client that dropped duplicate headers "
    "would hide all but one cookie."
)

_REMEDIATION = {
    ISSUE_MISSING_SECURE: "add Secure (and serve the site over HTTPS only)",
    ISSUE_MISSING_HTTPONLY: "add HttpOnly so scripts cannot read it",
    ISSUE_SAMESITE_MISSING: "declare SameSite=Lax (or Strict for session cookies)",
    ISSUE_SAMESITE_NONE_INSECURE: "SameSite=None requires Secure - add Secure or use Lax",
}


@dataclass
class CookieFlagsTarget:
    origin: str  # scheme://host[:port]


@dataclass
class CookieAssessment:
    name: str
    sensitive: bool
    issues: list[str] = field(default_factory=list)
    same_site: str | None = None

    @property
    def severity(self) -> str:
        return cookie_severity(self.issues, self.sensitive)


def is_sensitive_cookie(cookie: CookieFacts) -> bool:
    """Session/auth/token-style cookie - reuses session_fixation's session
    classifier and adds generic credential names (token, jwt, remember...)."""
    return is_sensitive_session_cookie(cookie) or bool(_TOKEN_NAME_RE.search(cookie.name))


def cookie_issues(cookie: CookieFacts) -> list[str]:
    """Pure per-cookie flag check - see the module docstring for the rules."""
    issues: list[str] = []
    if not cookie.secure:
        issues.append(ISSUE_MISSING_SECURE)
    if not cookie.http_only and not _CSRF_NAME_RE.search(cookie.name):
        issues.append(ISSUE_MISSING_HTTPONLY)
    if cookie.same_site is None:
        issues.append(ISSUE_SAMESITE_MISSING)
    elif cookie.same_site == "None" and not cookie.secure:
        issues.append(ISSUE_SAMESITE_NONE_INSECURE)
    return issues


def _bump(severity: str) -> str:
    idx = _SEVERITY_ORDER.index(severity)
    return _SEVERITY_ORDER[min(idx + 1, _SEVERITY_ORDER.index("high"))]


def cookie_severity(issues: list[str], sensitive: bool) -> str:
    """Worst severity across ``issues`` for one cookie: base level per issue,
    one level up for a sensitive cookie, capped at low otherwise."""
    if not issues:
        return "info"
    worst = max((_BASE_SEVERITY[i] for i in issues), key=_SEVERITY_ORDER.index)
    return _bump(worst) if sensitive else "low"


def worst_severity(severities: list[str]) -> str:
    return max(severities, key=_SEVERITY_ORDER.index) if severities else "info"


def collect_set_cookies(resp) -> tuple[list[str], str]:
    """Return ``(set_cookie_values, source)`` for a response - the raw
    unfolded list when the HTTP layer exposes it, else the folded dict value
    split back into cookies."""
    raw = list(getattr(resp, "set_cookies", None) or [])
    if raw:
        return raw, SOURCE_RAW
    folded = ""
    for key, value in (getattr(resp, "headers", None) or {}).items():
        if str(key).lower() == "set-cookie":
            folded = str(value)
            break
    return split_set_cookie_header(folded), SOURCE_FOLDED


def assess_cookies(set_cookie_values: list[str]) -> list[CookieAssessment]:
    """Parse and assess every cookie; duplicates by name keep the last one
    (as a browser would). Cookies with no issue are dropped."""
    by_name: dict[str, CookieFacts] = {}
    for value in set_cookie_values:
        cookie = parse_set_cookie(value)
        if cookie is not None:
            by_name[cookie.name] = cookie

    results: list[CookieAssessment] = []
    for cookie in by_name.values():
        issues = cookie_issues(cookie)
        if issues:
            results.append(
                CookieAssessment(
                    name=cookie.name,
                    sensitive=is_sensitive_cookie(cookie),
                    issues=issues,
                    same_site=cookie.same_site,
                )
            )
    return results


def build_remediation(assessments: list[CookieAssessment]) -> str:
    issues = {i for a in assessments for i in a.issues}
    parts = [f"{issue}: {_REMEDIATION[issue]}" for issue in _BASE_SEVERITY if issue in issues]
    return (
        "Set protective attributes on every cookie, e.g. "
        "`Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Path=/`. "
        + " | ".join(parts)
    )


class CookieFlagsScanner(BaseScanner):
    name = "cookie_flags"
    requires_tenant_pair = False
    # A single GET of the origin; no owned-infra gate needed.
    requires_owned_infra = False

    def __init__(self, scope_manager=None, http_engine: HttpEngine | None = None) -> None:
        self.scope = scope_manager
        if http_engine is None and scope_manager is not None:
            http_engine = HttpEngine(scope_manager=scope_manager)
        self.http = http_engine

    def run(self, target: CookieFlagsTarget) -> list[Finding]:
        if self.http is None:
            return []
        try:
            resp = self.http.request(method="GET", url=target.origin, headers={})
        except Exception as exc:  # scope refusal, timeout, connection error
            logger.info("cookie_flags: GET %s failed (%s)", target.origin, exc)
            return []

        set_cookie_values, source = collect_set_cookies(resp)
        if not set_cookie_values:
            return []

        assessments = assess_cookies(set_cookie_values)
        if not assessments:
            return []

        final_url = getattr(resp, "url", None) or target.origin
        coverage = _COVERAGE_NOTE + (_FOLDED_NOTE if source == SOURCE_FOLDED else "")
        return [
            Finding(
                asset=target.origin,
                category=CATEGORY,
                severity=worst_severity([a.severity for a in assessments]),
                # Cookie attributes are directly observed, not inferred.
                confidence=0.9,
                discovery_source="scanner",
                evidence={
                    "cookies": [
                        {
                            "name": a.name,
                            "sensitive": a.sensitive,
                            "issues": a.issues,
                            "same_site": a.same_site,
                            "severity": a.severity,
                        }
                        for a in assessments
                    ],
                    "cookies_seen": len(set_cookie_values),
                    "cookie_source": source,
                    "coverage_note": coverage,
                    "status_code": getattr(resp, "status_code", None),
                    "final_url": final_url,
                    "final_url_is_https": urlparse(final_url).scheme.lower() == "https",
                },
                remediation=build_remediation(assessments),
            )
        ]
