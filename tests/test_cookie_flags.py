"""Insecure cookie flags scanner (OWASP A02)."""

import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from wily.cli.commands import scan_all
from wily.core.scope_manager import ScopeManager
from wily.scanners.cookie_flags import (
    CATEGORY,
    ISSUE_MISSING_HTTPONLY,
    ISSUE_MISSING_SECURE,
    ISSUE_SAMESITE_MISSING,
    ISSUE_SAMESITE_NONE_INSECURE,
    SOURCE_FOLDED,
    SOURCE_RAW,
    CookieFlagsScanner,
    CookieFlagsTarget,
    assess_cookies,
    cookie_issues,
    cookie_severity,
    is_sensitive_cookie,
)
from wily.scanners.http_engine import HttpEngine
from wily.scanners.session_fixation import parse_set_cookie, split_set_cookie_header

HARDENED = "sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"


# --- SameSite parsing extension (shared with session_fixation) ---------------


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("a=1; SameSite=Strict", "Strict"),
        ("a=1; samesite=lax", "Lax"),
        ("a=1; SameSite = None; Secure", "None"),
        ("a=1; Path=/; HttpOnly", None),
        ("a=1; SameSite=Bogus", "Bogus"),
    ],
)
def test_parse_set_cookie_same_site(header, expected):
    assert parse_set_cookie(header).same_site == expected


def test_parse_set_cookie_keeps_existing_fields():
    cookie = parse_set_cookie("session_id=abc123; Path=/; HttpOnly; Secure; SameSite=Lax")
    assert (cookie.name, cookie.value, cookie.http_only, cookie.secure) == (
        "session_id", "abc123", True, True,
    )
    assert cookie.same_site == "Lax"


def test_split_folded_header_keeps_expires_comma():
    folded = "a=1; Path=/; Expires=Wed, 21 Oct 2030 07:28:00 GMT, sessionid=2; HttpOnly"
    assert split_set_cookie_header(folded) == [
        "a=1; Path=/; Expires=Wed, 21 Oct 2030 07:28:00 GMT",
        "sessionid=2; HttpOnly",
    ]


def test_split_single_and_empty_header():
    assert split_set_cookie_header("a=1; Secure") == ["a=1; Secure"]
    assert split_set_cookie_header("") == []


# --- per-cookie flag logic ---------------------------------------------------


def test_hardened_cookie_has_no_issues():
    assert cookie_issues(parse_set_cookie(HARDENED)) == []


def test_bare_cookie_reports_all_three_missing():
    assert cookie_issues(parse_set_cookie("theme=dark; Path=/")) == [
        ISSUE_MISSING_SECURE, ISSUE_MISSING_HTTPONLY, ISSUE_SAMESITE_MISSING,
    ]


def test_samesite_none_without_secure():
    issues = cookie_issues(parse_set_cookie("x=1; HttpOnly; SameSite=None"))
    assert issues == [ISSUE_MISSING_SECURE, ISSUE_SAMESITE_NONE_INSECURE]


def test_samesite_none_with_secure_is_fine():
    assert cookie_issues(parse_set_cookie("x=1; HttpOnly; Secure; SameSite=None")) == []


def test_csrf_cookie_exempt_from_httponly():
    issues = cookie_issues(parse_set_cookie("XSRF-TOKEN=t; Secure; SameSite=Strict"))
    assert issues == []


# --- sensitivity + severity --------------------------------------------------


@pytest.mark.parametrize("name", ["JSESSIONID", "sessionid", "auth_token", "access_token", "jwt"])
def test_sensitive_names(name):
    assert is_sensitive_cookie(parse_set_cookie(f"{name}=v; Path=/"))


@pytest.mark.parametrize("name", ["theme", "_ga", "language"])
def test_non_sensitive_names(name):
    assert not is_sensitive_cookie(parse_set_cookie(f"{name}=v; Path=/"))


def test_sensitive_cookie_bumps_severity():
    issues = [ISSUE_MISSING_SECURE]
    assert cookie_severity(issues, sensitive=False) == "low"
    assert cookie_severity(issues, sensitive=True) == "high"
    assert cookie_severity([ISSUE_SAMESITE_MISSING], sensitive=True) == "medium"


def test_assess_dedups_by_name_last_wins():
    results = assess_cookies(["a=1; Path=/", "a=2; Secure; HttpOnly; SameSite=Lax"])
    assert results == []


# --- scanner-level behaviour with a fake HTTP engine -------------------------


@dataclass
class _Resp:
    headers: dict
    text: str = ""
    status_code: int = 200
    url: str = ""
    set_cookies: list = field(default_factory=list)


class _FakeHttp:
    def __init__(self, resp=None, exc=None):
        self._resp = resp
        self._exc = exc
        self.calls: list[tuple[str, str, object]] = []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url, body))
        if self._exc:
            raise self._exc
        return self._resp


def _scan(resp):
    http = _FakeHttp(resp)
    findings = CookieFlagsScanner(http_engine=http).run(CookieFlagsTarget("https://app.example"))
    return findings, http


def test_scanner_emits_one_grouped_finding_for_many_cookies():
    raw = ["sessionid=s3cr3tvalue; Path=/", "theme=dark", HARDENED.replace("sessionid", "ok")]
    findings, http = _scan(_Resp(headers={"Set-Cookie": raw[-1]}, set_cookies=raw))

    assert http.calls == [("GET", "https://app.example", None)]
    assert len(findings) == 1
    f = findings[0]
    assert f.category == CATEGORY
    assert f.severity == "high"  # worst case: the sensitive session cookie
    assert f.evidence["cookie_source"] == SOURCE_RAW
    assert f.evidence["cookies_seen"] == 3
    names = {c["name"]: c for c in f.evidence["cookies"]}
    assert set(names) == {"sessionid", "theme"}
    assert names["sessionid"]["sensitive"] and names["sessionid"]["severity"] == "high"
    assert names["theme"]["severity"] == "low"
    assert "Secure" in f.remediation
    # Cookie values are never copied into the finding.
    assert "s3cr3tvalue" not in repr(f.evidence)


def test_scanner_only_non_sensitive_cookies_is_low():
    findings, _ = _scan(_Resp(headers={}, set_cookies=["theme=dark", "_ga=GA1.2"]))
    assert findings[0].severity == "low"


def test_scanner_falls_back_to_folded_header_and_says_so():
    folded = "theme=dark; Expires=Wed, 21 Oct 2030 07:28:00 GMT, sessionid=x; Path=/"
    findings, _ = _scan(_Resp(headers={"set-cookie": folded}))
    f = findings[0]
    assert f.evidence["cookie_source"] == SOURCE_FOLDED
    assert {c["name"] for c in f.evidence["cookies"]} == {"theme", "sessionid"}
    assert "comma-folded" in f.evidence["coverage_note"]


def test_scanner_raw_source_has_no_folded_caveat():
    findings, _ = _scan(_Resp(headers={}, set_cookies=["theme=dark"]))
    assert "comma-folded" not in findings[0].evidence["coverage_note"]
    assert "redirect" in findings[0].evidence["coverage_note"]


def test_scanner_no_cookies_no_finding():
    assert _scan(_Resp(headers={"Content-Type": "text/html"}))[0] == []


def test_scanner_all_hardened_no_finding():
    assert _scan(_Resp(headers={}, set_cookies=[HARDENED]))[0] == []


def test_scanner_request_error_returns_nothing():
    http = _FakeHttp(exc=RuntimeError("boom"))
    assert CookieFlagsScanner(http_engine=http).run(CookieFlagsTarget("https://x")) == []


# --- HttpEngine exposes every Set-Cookie header unfolded ---------------------


class _TwoCookies(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Set-Cookie", "theme=dark; Expires=Wed, 21 Oct 2030 07:28:00 GMT")
        self.send_header("Set-Cookie", "sessionid=abc; HttpOnly")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def test_http_engine_exposes_raw_set_cookie_list():
    server = HTTPServer(("127.0.0.1", 0), _TwoCookies)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        scope = ScopeManager("127.0.0.1", allow_local_targets=True)
        resp = HttpEngine(scope_manager=scope).request(
            "GET", f"http://127.0.0.1:{server.server_port}/"
        )
    finally:
        server.shutdown()
        server.server_close()
    assert resp.set_cookies == [
        "theme=dark; Expires=Wed, 21 Oct 2030 07:28:00 GMT",
        "sessionid=abc; HttpOnly",
    ]
    findings = CookieFlagsScanner(http_engine=_FakeHttp(resp)).run(CookieFlagsTarget("http://x"))
    assert {c["name"] for c in findings[0].evidence["cookies"]} == {"theme", "sessionid"}


# --- wiring: runs automatically per host, honouring the discovered port ------


async def _run_wiring(monkeypatch, endpoints, root, allow_local=False):
    captured: list[tuple[str, object]] = []

    async def fake_run_scanner(scanner, target):
        captured.append((getattr(scanner, "name", ""), target))
        return []

    monkeypatch.setattr(scan_all, "run_scanner", fake_run_scanner)
    scope = ScopeManager(root, allow_local_targets=allow_local)
    await scan_all._run_cloud_scanners(
        all_findings=[],
        scanned=set(),
        s3_scan_targets={},
        endpoints=endpoints,
        imported=None,
        buckets=(),
        root_domain=root,
        scope=scope,
        http_engine=HttpEngine(scope_manager=scope),
        rate_limiter=None,
        allow_local=allow_local,
        confirm_s3_writes=False,
    )
    return [t for n, t in captured if n == "cookie_flags"]


@pytest.mark.asyncio
async def test_cookie_flags_runs_per_host_by_default(monkeypatch):
    targets = await _run_wiring(monkeypatch, [], "example.com")
    assert [t.origin for t in targets] == ["https://example.com"]


@pytest.mark.asyncio
async def test_cookie_flags_respects_discovered_port(monkeypatch):
    targets = await _run_wiring(monkeypatch, ["https://example.com:8443/api/v1"], "example.com")
    assert [t.origin for t in targets] == ["https://example.com:8443"]
