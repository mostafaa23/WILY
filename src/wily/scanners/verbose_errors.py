"""Verbose error message / debug exposure scanner (OWASP A02).

Detects applications that leak stack traces, framework debug pages, or raw
database errors in HTTP responses - the kind of information disclosure that
hands an attacker absolute file paths, framework/package versions, SQL query
shapes, and sometimes secrets straight out of an unhandled exception.

DESIGN - passive-first, read-only by default:

  * The AUTOMATIC, always-on path is SAFE and NON-DESTRUCTIVE, exactly like a
    Nuclei ``stack-trace`` / ``debug-errors`` template. It does ONE read-only
    GET of the endpoint and scans the response body and headers for concrete
    application-layer error signatures (Python/Werkzeug/Django traceback, Java
    stack frames, PHP fatal errors, ASP.NET yellow-screen-of-death, Rails error
    pages, Node/Express stack frames, SQL/DB driver errors). It never sends a
    payload, never mutates state, and never triggers the error itself - it only
    reports a leak the server was already emitting.

  * A generic proxy / gateway 500 page (nginx ``502 Bad Gateway``, a CloudFront
    / ALB / Varnish default error page) is NOT a finding: those carry no
    application-layer signature. A concrete signature match - a framework name,
    a file-path stack frame, a DB driver error - is required, never a bare 5xx
    status. This is what keeps the false-positive rate near zero.

  * The ACTIVE probe (``attempt_active_probe``) is OPT-IN and gated, mirroring
    ``php_shell.confirm_exploit`` / ``authz_bypass.confirm_destructive``. It
    requires BOTH ``VerboseErrorsTarget.attempt_active_probe=True`` AND
    ``VerboseErrorsScanner(confirm_probe=True)`` - two independent signals, so
    it can never run on an automatic scan. Even then it sends ONE benign,
    unexpected value (a type-mismatch such as ``[]`` / a stray quote) to a
    single discovered parameter, purely to see whether the app responds with a
    provoked stack trace. It raises ``ScannerConfirmationError`` if the active
    path is requested without confirmation.

Evidence is redaction-safe: only the matched signature type plus a short,
secret-masked snippet is stored. Full leaked bodies are never kept.

Every request goes through the shared, scope-enforcing ``HttpEngine``.

NOTE: exposed config files / phpinfo / server-status / dir-listings are the
``exposure_scan`` scanner's job (OWASP A02 item #3). This scanner is strictly
about ERROR / STACK-TRACE leakage in a response body, and does not re-flag
those.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from wily.core.scope_manager import ScopeManager
from wily.evidence.sanitize import detect_secrets, sanitize_text
from wily.scanners.base import BaseScanner, Finding, ScannerConfirmationError
from wily.scanners.http_engine import HttpEngine

CATEGORY = "security-misconfig-verbose-error"


@dataclass(frozen=True)
class SignatureMatch:
    """One matched error signature: its stable ``sig_type`` id, the broad
    ``lang``/stack family, and where in the body it matched (for snippet
    extraction). ``text`` is the raw matched substring - never stored in a
    Finding without going through redaction first."""

    sig_type: str
    lang: str
    start: int
    end: int
    text: str


# ---------------------------------------------------------------------------
# Application-layer error signatures.
#
# Each entry is (sig_type, lang, pattern). Ordered most-specific first so the
# reported sig_type is the strongest available. Every pattern is an
# APPLICATION-layer marker (a framework debug page, a file-path stack frame, a
# DB driver error) - deliberately NOT a bare "500" / "Internal Server Error",
# so a generic proxy/gateway error page never matches.
# ---------------------------------------------------------------------------
SIGNATURES: list[tuple[str, str, re.Pattern]] = [
    # --- Python -----------------------------------------------------------
    (
        "python-traceback",
        "python",
        re.compile(r"Traceback \(most recent call last\):"),
    ),
    (
        "werkzeug-debugger",
        "python",
        re.compile(r"Werkzeug Debugger|werkzeug\.debug|__traceback_hide__|The debugger caught an exception"),
    ),
    (
        "django-debug",
        "python",
        re.compile(
            r"You're seeing this error because you have[\s\S]{0,60}?DEBUG\s*=\s*True"
            r"|django\.core\.exceptions"
            r"|Django Version:"
            r"|Request Method:[\s\S]{0,400}?Traceback",
        ),
    ),
    # --- Java -------------------------------------------------------------
    (
        "java-stack-frame",
        "java",
        re.compile(r"\bat [\w.$/]+\([\w$ .]+\.java:\d+\)"),
    ),
    (
        "java-exception",
        "java",
        re.compile(
            r"\b(?:java|javax|jakarta|org\.springframework|com\.sun)\.[\w.]*"
            r"(?:Exception|Error)\b",
        ),
    ),
    # --- PHP --------------------------------------------------------------
    (
        "php-stack-trace",
        "php",
        re.compile(r"Stack trace:|#\d+\s+/[^\s]+\(\d+\):|Call Stack"),
    ),
    (
        "php-fatal",
        "php",
        re.compile(
            r"(?:Fatal error|Parse error|Uncaught\b[\s\S]{0,80}?Error|Warning|Notice|Deprecated)"
            r"\s*:[\s\S]{0,300}?\bon line\b\s*\d+",
            re.IGNORECASE,
        ),
    ),
    # --- .NET / ASP.NET ---------------------------------------------------
    (
        "aspnet-ysod",
        "dotnet",
        re.compile(
            r"Server Error in '[^']*' Application"
            r"|Exception Details:"
            r"|Microsoft \.NET Framework"
            r"|<b>\s*Source Error:\s*</b>",
        ),
    ),
    (
        "dotnet-exception",
        "dotnet",
        re.compile(r"\[\w+(?:Exception|Error):|System\.\w+(?:Exception|Error)\b"),
    ),
    # --- Ruby / Rails -----------------------------------------------------
    (
        "rails-error",
        "ruby",
        re.compile(r"Action Controller: Exception caught|ActionView::Template::Error|RAILS_ENV"),
    ),
    (
        "ruby-stack-frame",
        "ruby",
        re.compile(r"[\w./-]+\.rb:\d+:in [`']"),
    ),
    # --- Node / Express ---------------------------------------------------
    (
        "node-stack-frame",
        "node",
        re.compile(r"\bat (?:[\w.$<>\[\] ]+ )?\(?/[^\s():]+:\d+:\d+\)?"),
    ),
    # --- SQL / database driver errors ------------------------------------
    (
        "sql-error",
        "sql",
        re.compile(
            r"SQLSTATE\["
            r"|ORA-\d{4,5}"
            r"|You have an error in your SQL syntax"
            r"|PSQLException"
            r"|Npgsql"
            r"|org\.postgresql\.util\.PSQLException"
            r"|java\.sql\.SQLException"
            r"|Microsoft OLE DB Provider"
            r"|Unclosed quotation mark after the character string"
            r"|SQLiteException"
            r"|psycopg2\.",
        ),
    ),
]

# A frame kind carries a file path + line number, which is a stronger signal
# (and the source of the file-path leak) than a bare framework name match.
_STRONG_SIG_TYPES = frozenset(
    {
        "python-traceback",
        "werkzeug-debugger",
        "java-stack-frame",
        "php-stack-trace",
        "aspnet-ysod",
        "ruby-stack-frame",
        "node-stack-frame",
    }
)

# Generic proxy / CDN / load-balancer markers. Used ONLY to annotate evidence
# (and for the gateway-page check); their presence never creates a finding and
# their presence alongside a real app signature never suppresses one.
_GATEWAY_MARKERS = re.compile(
    r"\bnginx\b"
    r"|cloudfront"
    r"|<center>\s*\d{3} [A-Za-z ]+</center>"
    r"|Bad Gateway"
    r"|Gateway Time-?out"
    r"|<address>Apache"
    r"|Varnish cache server"
    r"|awselb/|AWSALB"
    r"|ERROR: The request could not be satisfied",
    re.IGNORECASE,
)

# --- severity-escalation detectors (what turns medium into high) -----------

# An absolute filesystem path: a Windows drive path, or a unix path rooted at a
# conventional top-level directory (requiring that root keeps a bare "/" or a
# URL path from matching).
_ABS_PATH_RE = re.compile(
    r"[A-Za-z]:\\[\w\\.\- ]+"
    r"|/(?:var|home|usr|opt|app|srv|etc|www|Users|data|workspace)/[\w./\-]+",
)

# A framework / language / package name immediately followed by a version
# number ("Django 4.2", "Werkzeug/2.3.7", "PHP/8.3.1", "Python 3.12",
# "ASP.NET Version:4.0"). Leaking the exact version narrows known-CVE attacks.
_VERSION_RE = re.compile(
    r"(?:Django|Werkzeug|Flask|Jinja2|Rails|Ruby|PHP|Python|Laravel|Symfony"
    r"|Express|Spring(?:\sBoot)?|Tomcat|Jetty|ASP\.NET|\.NET|Node(?:\.js)?"
    r"|OpenSSL|nginx|Apache)"
    # Tolerate a little markup/whitespace/"Version:" between the framework name
    # and the number (a framework debug page often puts the version in an HTML
    # table cell), but keep the window short so an unrelated number nearby does
    # not trip it.
    r"[\s\S]{0,40}?\bv?\d+\.\d+(?:\.\d+)?",
    re.IGNORECASE,
)

_URL_CREDS_RE = re.compile(
    r"(?P<scheme>[a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@", re.IGNORECASE
)
# The secret-looking-key keywords, as a group: a key CONTAINING one of these is
# treated as holding a credential. Specific spellings (not a bare "key", which
# would match "monkey") so over-masking stays rare.
_SECRET_KEYWORDS = (
    r"(?:password|passwd|pwd|secret|token|credential|auth[_-]?token"
    r"|api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key)"
)
# An assignment whose KEY is secret-looking, anchored on the key itself so a
# leading label ("settings dump: DB_PASSWORD=...") does not swallow the real
# key as a value. Horizontal-space only around the separator (never spans a
# line break); the value excludes "=" so adjacent assignments split cleanly.
_SECRET_ASSIGN_RE = re.compile(
    r"(?P<key>[A-Za-z0-9_.\-]*" + _SECRET_KEYWORDS + r"[A-Za-z0-9_.\-]*)"
    r"[ \t]*(?P<sep>[=:])[ \t]*(?P<val>[^\s,;)\"'=]{4,})",
    re.IGNORECASE,
)

_REDACTED = "<redacted>"

# How much context around the first match is kept, and the hard cap on the
# stored snippet length after redaction.
_SNIPPET_WINDOW = 160
_SNIPPET_MAX = 320

# One benign, unexpected value for the gated active probe: a type-mismatch /
# array-bracket / stray-quote shape that commonly provokes an unhandled
# exception without being destructive. Only the FIRST is ever sent (one extra
# request per endpoint).
_ACTIVE_PROBE_VALUES: tuple[str, ...] = ("[]", "'", '"')


def match_signatures(text: str) -> list[SignatureMatch]:
    """Return every application-layer error signature found in ``text``.

    Pure and side-effect-free: this is the testable core. Each SIGNATURE is
    tried once; the first match per signature is recorded (its position drives
    snippet extraction). Signatures are independent - a response can trip
    several (e.g. a PHP fatal with an embedded SQL error)."""
    if not text:
        return []
    out: list[SignatureMatch] = []
    for sig_type, lang, pattern in SIGNATURES:
        m = pattern.search(text)
        if m:
            out.append(
                SignatureMatch(
                    sig_type=sig_type,
                    lang=lang,
                    start=m.start(),
                    end=m.end(),
                    text=m.group(0),
                )
            )
    return out


def is_generic_gateway_page(text: str, matches: list[SignatureMatch]) -> bool:
    """True when the body looks like a generic proxy/gateway/CDN error page
    (nginx/CloudFront/ALB/Varnish/Apache default) and carries NO concrete
    application-layer signature. Such a page is never a finding - it is the
    proxy's own page, not an application leak."""
    if matches:
        return False
    return bool(_GATEWAY_MARKERS.search(text or ""))


def _leak_flags(text: str) -> list[str]:
    """Which high-severity leak classes are present in ``text``: absolute file
    paths, framework/package versions, and secret-looking values. Returns the
    class names only (never the leaked values)."""
    flags: list[str] = []
    if _ABS_PATH_RE.search(text):
        flags.append("absolute_file_path")
    if _VERSION_RE.search(text):
        flags.append("framework_version")
    if detect_secrets(text):
        flags.append("secret_value")
    elif _SECRET_ASSIGN_RE.search(text):
        # A password/secret-looking assignment that detect_secrets' shaped
        # patterns did not catch (e.g. DB_PASSWORD=hunter2 in a Django debug
        # settings dump) still warrants the bump.
        flags.append("secret_value")
    return flags


def severity_for(matches: list[SignatureMatch], leak_flags: list[str]) -> str:
    """medium for a bare verbose-error leak, bumped to high when it also leaks
    absolute file paths, framework/package versions, or secret-looking
    values."""
    return "high" if leak_flags else "medium"


def _mask(text: str) -> str:
    """Redact secrets in a snippet: known secret shapes (via ``sanitize_text``),
    ``user:pass@`` inside a URL, and the value of any secret-looking
    assignment."""
    masked = sanitize_text(text)
    masked = _URL_CREDS_RE.sub(lambda m: f"{m.group('scheme')}{_REDACTED}@", masked)
    masked = _SECRET_ASSIGN_RE.sub(
        lambda m: f"{m.group('key')}{m.group('sep')}{_REDACTED}", masked
    )
    return masked


def redacted_snippet(text: str, match: SignatureMatch) -> str:
    """A short, secret-masked window of ``text`` around ``match`` - the stored
    evidence. The full leaked body is never kept."""
    lo = max(0, match.start - _SNIPPET_WINDOW)
    hi = min(len(text), match.end + _SNIPPET_WINDOW)
    window = text[lo:hi]
    snippet = _mask(window).strip()
    if len(snippet) > _SNIPPET_MAX:
        snippet = snippet[:_SNIPPET_MAX] + "..."
    return snippet


@dataclass
class VerboseErrorsTarget:
    """A single endpoint to inspect for verbose-error / debug leakage.

    ``params`` are parameter names discovered for this endpoint (from
    parameter-discovery); only used by the gated active probe to pick a single
    parameter to send one benign malformed value to.
    """

    endpoint: str
    params: list[str] = field(default_factory=list)
    # ACTIVE probe: send ONE benign malformed value to a discovered parameter
    # and re-check for a provoked trace. Opt-in and gated: requires BOTH this
    # True AND VerboseErrorsScanner(confirm_probe=True), so it never runs on an
    # automatic scan.
    attempt_active_probe: bool = False


class VerboseErrorsScanner(BaseScanner):
    name = "verbose_errors"
    requires_tenant_pair = False
    # Safe by construction: the default path is a single read-only GET and a
    # pure signature scan. The active probe is a separate opt-in gated by
    # confirm_probe below.
    requires_owned_infra = False

    def __init__(
        self,
        scope_manager: ScopeManager | None = None,
        http_engine: HttpEngine | None = None,
        confirm_probe: bool = False,
    ) -> None:
        self.http = http_engine or HttpEngine(scope_manager=scope_manager)
        self._confirm_probe = confirm_probe

    # --- passive detection (always-on, read-only) ------------------------
    def _analyze(
        self, body: str, headers: dict, asset: str, technique: str
    ) -> Finding | None:
        """Pure-ish: given a response body/headers, build a Finding if the
        response carries a concrete application-layer error leak, else None.
        Also scans leaked values out of the ``headers`` (some frameworks put an
        exception class name or version in a header)."""
        header_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
        combined = body if not header_blob else f"{header_blob}\n{body}"

        matches = match_signatures(combined)
        if not matches:
            return None
        if is_generic_gateway_page(combined, matches):
            return None  # unreachable given matches, but explicit by design

        leak_flags = _leak_flags(combined)
        severity = severity_for(matches, leak_flags)
        primary = next(
            (m for m in matches if m.sig_type in _STRONG_SIG_TYPES), matches[0]
        )
        confidence = 0.9 if primary.sig_type in _STRONG_SIG_TYPES else 0.8

        return Finding(
            asset=asset,
            category=CATEGORY,
            severity=severity,
            confidence=confidence,
            discovery_source="scanner",
            evidence={
                "technique": technique,
                "signature_types": [m.sig_type for m in matches],
                "stack_families": sorted({m.lang for m in matches}),
                "primary_signature": primary.sig_type,
                "leak_classes": leak_flags,
                "gateway_markers_present": bool(_GATEWAY_MARKERS.search(combined)),
                "evidence_snippet": redacted_snippet(combined, primary),
            },
            remediation=(
                "Disable debug mode in production (Flask DEBUG=0 / Django "
                "DEBUG=False / ASP.NET customErrors=On / display_errors=Off in "
                "PHP / Rails config.consider_all_requests_local=false) and "
                "return a generic error page. Route unhandled exceptions to a "
                "server-side log, never to the HTTP response, so stack traces, "
                "file paths, framework versions and SQL errors are not exposed."
            ),
        )

    def _passive(self, target: VerboseErrorsTarget) -> Finding | None:
        try:
            resp = self.http.request(method="GET", url=target.endpoint, headers={})
        except Exception:
            return None
        return self._analyze(
            resp.text or "", resp.headers or {}, target.endpoint, "passive_response"
        )

    # --- opt-in, gated active probe --------------------------------------
    def _active_probe(self, target: VerboseErrorsTarget) -> Finding | None:
        """Send ONE benign, unexpected value to the FIRST discovered parameter
        and re-check for a provoked trace. One extra request per endpoint."""
        if not target.params:
            return None
        param = target.params[0]
        value = _ACTIVE_PROBE_VALUES[0]
        sep = "&" if "?" in target.endpoint else "?"
        from urllib.parse import urlencode

        probe_url = f"{target.endpoint}{sep}{urlencode({param: value})}"
        try:
            resp = self.http.request(method="GET", url=probe_url, headers={})
        except Exception:
            return None
        finding = self._analyze(
            resp.text or "", resp.headers or {}, target.endpoint, "active_probe"
        )
        if finding is not None:
            finding.evidence["probed_param"] = param
            finding.evidence["probe_value"] = value
        return finding

    def run(self, target: VerboseErrorsTarget) -> list[Finding]:
        findings: list[Finding] = []

        # Gate the active probe (two independent signals required), mirroring
        # php_shell. Requested without confirmation -> refuse loudly.
        if target.attempt_active_probe and not self._confirm_probe:
            raise ScannerConfirmationError(
                "VerboseErrorsTarget.attempt_active_probe=True but "
                "VerboseErrorsScanner was built without confirm_probe=True. The "
                "active probe sends one benign malformed value to a discovered "
                "parameter and requires an explicit, separate confirmation "
                "(--verbose-error-probe) before it runs. The default automatic "
                "scan uses passive read-only detection only and needs no "
                "confirmation."
            )

        passive = self._passive(target)
        if passive is not None:
            findings.append(passive)

        # Active runs only when gated open AND requested. If the passive GET
        # already found a leak, there is nothing to provoke - skip the extra
        # request entirely.
        if (
            target.attempt_active_probe
            and self._confirm_probe
            and passive is None
        ):
            active = self._active_probe(target)
            if active is not None:
                findings.append(active)

        return findings
