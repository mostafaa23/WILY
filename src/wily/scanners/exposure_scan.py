"""Exposed config / directory listing / default pages scanner.

OWASP A02:2025 - Security Misconfiguration. A **bounded** list of read-only
GET/HEAD probes against one origin, looking for files and default pages that
should never be reachable from the internet:

* ``.env`` and ``.env.bak`` - application secrets in plain text.
* ``.git/config`` and ``.git/HEAD`` - an exposed repository; the whole source
  tree (and its history, including deleted secrets) can be reconstructed.
* an **open directory listing** (autoindex) at ``/`` or a common upload dir.
* ``phpinfo.php`` - full PHP configuration, paths, extensions, env.
* Apache ``/server-status`` and ``/server-info`` - live request URLs, client
  IPs and the server's module/config layout.
* Spring Boot ``/actuator/env`` (effective configuration, often with
  credentials) and ``/actuator/heapdump`` (a full heap dump: every in-memory
  secret, session and token).
* an exposed API contract: ``swagger.json`` / ``openapi.json`` / ``swagger-ui``.
* ``.DS_Store`` - leaks directory names a listing would otherwise hide.
* representative backup/source leftovers: ``config.php~``, ``backup.zip``.

This is a **targeted** list, not a fuzzing wordlist: at most
``MAX_PROBES`` paths per host (see ``PROBES``), each one request, all through
the injected scope-enforcing ``HttpEngine`` so the shared rate limiter still
applies. Nothing is written, no payload is sent, and only GET/HEAD are used.

False positives are the whole problem with this check, so a hit needs **two**
things, never just an HTTP 200:

1. **Content verification.** Each probe has its own verifier that looks for
   the structure of the real artefact: ``KEY=VALUE`` lines that are not HTML
   for ``.env``, ``[core]`` for a git config, ``ref:`` (or a detached-HEAD
   SHA) for ``.git/HEAD``, ``Index of /`` *plus* a parent-directory link for a
   listing, ``PHP Version`` *plus* a phpinfo table marker, Apache's own status
   markup, an ``openapi``/``swagger`` key in parseable JSON/YAML, the
   ``Bud1`` magic bytes for ``.DS_Store``, a literal ``<?php`` for leaked
   source, and a binary content-type with a plausible size (HEAD only) for a
   heap dump or an archive.
2. **A soft-404 baseline.** Before probing, one GET of a random nonexistent
   path records what this origin serves for "not found". A site that answers
   200 + its own HTML for everything is marked as a catch-all, and any probe
   response that closely matches that baseline body
   (``http_engine.similarity`` >= ``SOFT_404_SIMILARITY``) is discarded.

One ``Finding`` per confirmed hit, category
``security-misconfig-exposure-<kind>``, severity by how much the artefact
gives away (``.env`` / heap dump = critical, git / actuator env / leaked
source = high, phpinfo / server-status / listing / archive = medium, API
contract / ``.DS_Store`` = low).

Evidence is **redaction-safe by construction**: for the kinds whose body *is*
the secret (``.env``, ``actuator/env``, leaked source) no body text is stored
at all - only the key/property *names* and the markers that matched. For the
remaining kinds a short snippet is stored with URL credentials and any
secret-looking assignment masked.

Safety: read-only, GET/HEAD only, bounded probe list, no confirmation flag and
no destructive path to gate.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from wily.scanners.base import BaseScanner, Finding
from wily.scanners.http_engine import HttpEngine

logger = logging.getLogger("wily.exposure_scan")

CATEGORY_PREFIX = "security-misconfig-exposure"

# Kinds (the category suffix).
KIND_DOTENV = "dotenv"
KIND_GIT = "git"
KIND_DIRLISTING = "dirlisting"
KIND_PHPINFO = "phpinfo"
KIND_SERVER_STATUS = "server-status"
KIND_ACTUATOR = "actuator"
KIND_SWAGGER = "swagger"
KIND_DS_STORE = "ds-store"
KIND_SOURCE_BACKUP = "source-backup"
KIND_ARCHIVE = "archive"

SEVERITY_BY_KIND = {
    KIND_DOTENV: "critical",
    KIND_GIT: "high",
    KIND_SOURCE_BACKUP: "high",
    KIND_PHPINFO: "medium",
    KIND_SERVER_STATUS: "medium",
    KIND_DIRLISTING: "medium",
    KIND_ARCHIVE: "medium",
    KIND_SWAGGER: "low",
    KIND_DS_STORE: "low",
    # Overridden per path: /actuator/heapdump is critical, /actuator/env high.
    KIND_ACTUATOR: "high",
}

# Kinds whose response body *is* sensitive: never store a snippet of it.
NO_SNIPPET_KINDS = frozenset({KIND_DOTENV, KIND_ACTUATOR, KIND_SOURCE_BACKUP})

# A probe response this similar to the random-path baseline is that baseline.
SOFT_404_SIMILARITY = 0.9
# Only this many characters of each body are compared / inspected.
_INSPECT_CHARS = 8000
_SNIPPET_CHARS = 200

# Plausible size floor for a "real" heap dump / archive (bytes).
MIN_HEAPDUMP_BYTES = 1_000_000
MIN_ARCHIVE_BYTES = 1024

_BINARY_TYPES = (
    "application/octet-stream",
    "application/zip",
    "application/x-zip",
    "application/x-gzip",
    "application/gzip",
    "application/x-tar",
    "binary/octet-stream",
)

_HTML_RE = re.compile(r"<\s*(?:!doctype|html|head|body|title|script|div|span|p)\b", re.IGNORECASE)
_ENV_LINE_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]{0,63})\s*=(.*)$")
# Names that make an "env-looking" file unmistakably an application .env.
_ENV_KEY_HINT_RE = re.compile(
    r"^(?:APP_|DB_|DATABASE_|AWS_|MYSQL_|POSTGRES_|REDIS_|MAIL_|SMTP_|STRIPE_|"
    r"SECRET|JWT_|API_|TWILIO_|SENTRY_|ALGOLIA_|PUSHER_|GOOGLE_|AZURE_)",
    re.IGNORECASE,
)
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_SECRET_KEY_RE = re.compile(r"pass|passwd|password|secret|token|key|credential|auth", re.IGNORECASE)
_URL_CREDS_RE = re.compile(r"(?P<scheme>[a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
_ASSIGNMENT_RE = re.compile(r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)\s*(?P<sep>[=:])\s*(?P<val>\S+)")

REDACTED = "<redacted>"


@dataclass
class ExposureTarget:
    origin: str  # scheme://host[:port]


@dataclass
class _Observed:
    """The part of an HTTP response the verifiers are allowed to look at."""

    status_code: int
    headers: dict
    body: str

    @property
    def content_type(self) -> str:
        return _header(self.headers, "content-type").split(";")[0].strip().lower()

    @property
    def content_length(self) -> int | None:
        raw = _header(self.headers, "content-length")
        try:
            return int(raw) if raw else None
        except ValueError:
            return None


@dataclass(frozen=True)
class Probe:
    """One bounded read-only request and the content check that confirms it."""

    path: str
    kind: str
    method: str
    verifier: Callable[[_Observed], str | None]
    what: str  # human description of the artefact, used in the finding


@dataclass
class Baseline:
    """What this origin serves for a path that certainly does not exist."""

    status_code: int | None = None
    body: str = ""
    is_catch_all: bool = False
    probe_url: str | None = None
    error: str | None = None


def _header(headers: dict | None, name: str) -> str:
    """Case-insensitive header lookup over a plain dict."""
    for key, value in (headers or {}).items():
        if str(key).lower() == name:
            return str(value)
    return ""


def looks_like_html(body: str) -> bool:
    """True when the body is (or is wrapped in) an HTML document - which is
    what a soft-404 or a framework error page looks like."""
    return bool(_HTML_RE.search(body[:4000]))


# --------------------------------------------------------------------------- #
# Content verifiers. Each returns a short "what matched" string on a confirmed
# hit, or None. They are pure functions of the observed response.
# --------------------------------------------------------------------------- #


def env_keys(body: str) -> list[str]:
    """The KEY names of every ``KEY=VALUE`` line in an env-style body.
    Values are never returned."""
    keys: list[str] = []
    for line in body[:_INSPECT_CHARS].splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE_RE.match(stripped)
        if match:
            keys.append(match.group(1))
    return keys


def verify_dotenv(obs: _Observed) -> str | None:
    """A dotenv file: at least two ``KEY=VALUE`` lines (or one with a
    recognisable application key) and not an HTML document."""
    if looks_like_html(obs.body):
        return None
    keys = env_keys(obs.body)
    if not keys:
        return None
    hinted = [k for k in keys if _ENV_KEY_HINT_RE.match(k)]
    if len(keys) < 2 and not hinted:
        return None
    return f"{len(keys)} KEY=VALUE line(s), non-HTML body"


def verify_git_config(obs: _Observed) -> str | None:
    """A git config file: the ``[core]`` section header, not HTML."""
    head = obs.body[:_INSPECT_CHARS]
    if looks_like_html(head) or "[core]" not in head.lower():
        return None
    return "git config contains [core]"


def verify_git_head(obs: _Observed) -> str | None:
    """``.git/HEAD``: a symbolic ref (``ref: refs/heads/...``) or, on a
    detached HEAD, a bare 40-char SHA-1."""
    first = obs.body.strip().splitlines()[0].strip() if obs.body.strip() else ""
    if first.lower().startswith("ref:"):
        return "git HEAD starts with 'ref:'"
    if _SHA1_RE.match(first.lower()):
        return "git HEAD is a detached 40-char SHA-1"
    return None


def verify_dir_listing(obs: _Observed) -> str | None:
    """An autoindex page: Apache/nginx's ``Index of /`` heading together with
    a parent-directory link, so a page that merely says "index of" in prose
    is not enough."""
    low = obs.body[:_INSPECT_CHARS].lower()
    if "index of /" not in low:
        return None
    parent = any(
        marker in low
        for marker in ('parent directory', 'href="../"', "href='../'", ">../<")
    )
    if not parent:
        return None
    return "'Index of /' heading with a parent-directory link"


def verify_phpinfo(obs: _Observed) -> str | None:
    """A phpinfo() page: the ``PHP Version`` label plus one of the markers
    only the real phpinfo table carries."""
    low = obs.body[:_INSPECT_CHARS].lower()
    if "php version" not in low:
        return None
    markers = [
        m
        for m in (
            "phpinfo()",
            "loaded configuration file",
            "build date",
            "php extension",
            "server api",
            "php credits",
        )
        if m in low
    ]
    if not markers:
        return None
    return f"'PHP Version' plus phpinfo marker(s): {', '.join(markers[:3])}"


def verify_server_status(obs: _Observed) -> str | None:
    """Apache's mod_status / mod_info default pages."""
    low = obs.body[:_INSPECT_CHARS].lower()
    if "apache server status" in low and any(
        m in low
        for m in ("server uptime", "total accesses", "requests currently being processed",
                  "restart time", "server load")
    ):
        return "Apache mod_status page (server status markup)"
    if "apache server information" in low and any(
        m in low for m in ("server settings", "module name", "server module")
    ):
        return "Apache mod_info page (server information markup)"
    return None


def actuator_property_sources(body: str) -> list[str]:
    """The *names* of the property sources in an ``/actuator/env`` response.
    Property values are never returned."""
    try:
        data = json.loads(body[:_INSPECT_CHARS * 8])
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    sources = data.get("propertySources")
    if not isinstance(sources, list):
        return []
    return [str(s.get("name")) for s in sources if isinstance(s, dict) and s.get("name")]


def verify_actuator_env(obs: _Observed) -> str | None:
    """Spring Boot ``/actuator/env``: JSON carrying ``propertySources`` (or
    ``activeProfiles``), which is the effective configuration."""
    if looks_like_html(obs.body):
        return None
    names = actuator_property_sources(obs.body)
    if names:
        return f"actuator env JSON with {len(names)} propertySource(s)"
    try:
        data = json.loads(obs.body[:_INSPECT_CHARS])
    except Exception:
        return None
    if isinstance(data, dict) and "activeProfiles" in data:
        return "actuator env JSON with activeProfiles"
    return None


def verify_actuator_heapdump(obs: _Observed) -> str | None:
    """Spring Boot ``/actuator/heapdump``, confirmed by HEAD alone: a binary
    content-type (or a heapdump attachment) and a plausible dump size. The
    dump itself is never downloaded."""
    content_type = obs.content_type
    disposition = _header(obs.headers, "content-disposition").lower()
    length = obs.content_length
    binary = content_type in _BINARY_TYPES or "heapdump" in disposition
    if not binary:
        return None
    if length is not None and length < MIN_HEAPDUMP_BYTES:
        return None
    size = "unreported size" if length is None else f"{length} bytes"
    return f"HEAD: binary heap dump ({content_type or 'no content-type'}, {size})"


def openapi_version(body: str) -> str | None:
    """The declared ``openapi``/``swagger`` version of a contract document,
    accepting JSON and the simple top-level YAML form."""
    head = body[:_INSPECT_CHARS * 2]
    try:
        data = json.loads(head)
    except Exception:
        data = None
    if isinstance(data, dict):
        for key in ("openapi", "swagger"):
            if key in data:
                return f"{key} {data[key]}"
        return None
    for line in head.splitlines()[:20]:
        match = re.match(r'^\s*["\']?(openapi|swagger)["\']?\s*:\s*["\']?([0-9][0-9.]*)', line)
        if match:
            return f"{match.group(1)} {match.group(2)}"
    return None


def verify_openapi_document(obs: _Observed) -> str | None:
    """A machine-readable API contract (``swagger.json`` / ``openapi.json``)."""
    version = openapi_version(obs.body)
    if version is None:
        return None
    return f"API contract declaring {version}"


def verify_swagger_ui(obs: _Observed) -> str | None:
    """A hosted Swagger UI console: the real bundle's own markers, not just
    the word "swagger" on a page."""
    low = obs.body[:_INSPECT_CHARS].lower()
    markers = [
        m
        for m in ("swaggeruibundle", "swagger-ui.css", "swagger-ui-bundle.js",
                  "swagger-ui-standalone-preset", 'id="swagger-ui"')
        if m in low
    ]
    if not markers:
        return None
    return f"Swagger UI console (marker(s): {', '.join(markers[:2])})"


def verify_ds_store(obs: _Observed) -> str | None:
    """A macOS ``.DS_Store``: the ``Bud1`` magic at the start of the file."""
    head = obs.body[:64]
    if "Bud1" not in head:
        return None
    if looks_like_html(obs.body):
        return None
    return "'Bud1' magic bytes at the start of the file"


def verify_php_source(obs: _Observed) -> str | None:
    """Leaked PHP source (an editor/backup leftover served as text): a
    literal ``<?php`` opening tag, which a *rendered* PHP page never emits."""
    if "<?php" not in obs.body[:_INSPECT_CHARS]:
        return None
    return "served PHP source (literal '<?php' opening tag)"


def verify_archive(obs: _Observed) -> str | None:
    """A downloadable backup archive, confirmed by HEAD alone: an archive
    content-type (or an attachment) of a plausible size. Never downloaded."""
    content_type = obs.content_type
    disposition = _header(obs.headers, "content-disposition").lower()
    length = obs.content_length
    if content_type not in _BINARY_TYPES and "attachment" not in disposition:
        return None
    if length is not None and length < MIN_ARCHIVE_BYTES:
        return None
    size = "unreported size" if length is None else f"{length} bytes"
    return f"HEAD: archive download ({content_type or 'no content-type'}, {size})"


# --------------------------------------------------------------------------- #
# The bounded probe list
# --------------------------------------------------------------------------- #

PROBES: tuple[Probe, ...] = (
    Probe("/.env", KIND_DOTENV, "GET", verify_dotenv, "application .env file"),
    Probe("/.env.bak", KIND_DOTENV, "GET", verify_dotenv, "backup copy of the .env file"),
    Probe("/.git/config", KIND_GIT, "GET", verify_git_config, "exposed .git repository (config)"),
    Probe("/.git/HEAD", KIND_GIT, "GET", verify_git_head, "exposed .git repository (HEAD)"),
    Probe("/", KIND_DIRLISTING, "GET", verify_dir_listing, "open directory listing at the web root"),
    Probe("/uploads/", KIND_DIRLISTING, "GET", verify_dir_listing, "open directory listing of /uploads/"),
    Probe("/backup/", KIND_DIRLISTING, "GET", verify_dir_listing, "open directory listing of /backup/"),
    Probe("/phpinfo.php", KIND_PHPINFO, "GET", verify_phpinfo, "phpinfo() diagnostic page"),
    Probe("/server-status", KIND_SERVER_STATUS, "GET", verify_server_status, "Apache mod_status page"),
    Probe("/server-info", KIND_SERVER_STATUS, "GET", verify_server_status, "Apache mod_info page"),
    Probe("/actuator/env", KIND_ACTUATOR, "GET", verify_actuator_env, "Spring Boot /actuator/env"),
    Probe("/actuator/heapdump", KIND_ACTUATOR, "HEAD", verify_actuator_heapdump,
          "Spring Boot /actuator/heapdump"),
    Probe("/swagger.json", KIND_SWAGGER, "GET", verify_openapi_document, "exposed swagger.json"),
    Probe("/openapi.json", KIND_SWAGGER, "GET", verify_openapi_document, "exposed openapi.json"),
    Probe("/swagger-ui/", KIND_SWAGGER, "GET", verify_swagger_ui, "hosted Swagger UI console"),
    Probe("/.DS_Store", KIND_DS_STORE, "GET", verify_ds_store, "macOS .DS_Store directory index"),
    Probe("/config.php~", KIND_SOURCE_BACKUP, "GET", verify_php_source,
          "editor backup of config.php (source leak)"),
    Probe("/backup.zip", KIND_ARCHIVE, "HEAD", verify_archive, "downloadable backup archive"),
)

# Hard ceiling: this check must stay a targeted probe list, never a wordlist.
MAX_PROBES = 20

# Severity of /actuator/heapdump is critical; /actuator/env is high. Both
# share the "actuator" kind, so the override is per path.
SEVERITY_BY_PATH = {
    "/actuator/heapdump": "critical",
    "/actuator/env": "high",
}

CONFIDENCE_BY_KIND = {
    KIND_DOTENV: 0.9,
    KIND_GIT: 0.95,
    KIND_DIRLISTING: 0.9,
    KIND_PHPINFO: 0.95,
    KIND_SERVER_STATUS: 0.9,
    KIND_ACTUATOR: 0.9,
    KIND_SWAGGER: 0.9,
    KIND_DS_STORE: 0.85,
    KIND_SOURCE_BACKUP: 0.9,
    # HEAD-only size/type inference, so weaker than a parsed body.
    KIND_ARCHIVE: 0.6,
}

REMEDIATION_BY_KIND = {
    KIND_DOTENV: (
        "Remove the .env (and any .bak copy) from the web root and block dotfiles at the "
        "web server / CDN. Treat every credential in it as compromised and rotate it."
    ),
    KIND_GIT: (
        "Stop serving the .git directory (deny /.git at the web server or deploy only the "
        "build output). Rotate any secret that was ever committed - history is recoverable."
    ),
    KIND_DIRLISTING: (
        "Disable automatic directory indexing (Apache `Options -Indexes`, nginx "
        "`autoindex off;`) and serve an index document or 403 instead."
    ),
    KIND_PHPINFO: (
        "Delete the phpinfo() page from the document root; it discloses paths, extensions, "
        "environment variables and the full PHP configuration."
    ),
    KIND_SERVER_STATUS: (
        "Restrict mod_status / mod_info to localhost or disable the modules; the pages leak "
        "live request URLs, client IPs and the server's configuration layout."
    ),
    KIND_ACTUATOR: (
        "Do not expose Spring Boot actuators publicly: set "
        "`management.endpoints.web.exposure.include` to health/info only, put the management "
        "port behind the internal network, and require authentication. Rotate any credential "
        "in the exposed configuration or heap dump."
    ),
    KIND_SWAGGER: (
        "If the API is not public, require authentication for the contract and the Swagger UI "
        "console, or serve them only in non-production environments."
    ),
    KIND_DS_STORE: (
        "Remove .DS_Store files from deployments and block dotfiles at the web server; they "
        "reveal file and directory names that are otherwise unlisted."
    ),
    KIND_SOURCE_BACKUP: (
        "Remove editor/backup leftovers (`~`, `.bak`, `.old`, `.save`) from the document root "
        "and deny those extensions at the web server. Rotate any credential in the file."
    ),
    KIND_ARCHIVE: (
        "Remove backup archives from the web root and keep backups outside any "
        "web-served directory, with access controls and encryption."
    ),
}


def probe_url(origin: str, path: str) -> str:
    return origin.rstrip("/") + path


def severity_for(probe: Probe) -> str:
    return SEVERITY_BY_PATH.get(probe.path) or SEVERITY_BY_KIND.get(probe.kind, "low")


def category_for(probe: Probe) -> str:
    return f"{CATEGORY_PREFIX}-{probe.kind}"


def mask_secrets(text: str) -> str:
    """Mask credentials in a snippet: ``user:pass@`` inside a URL, and the
    value of any assignment whose key looks like a secret."""
    masked = _URL_CREDS_RE.sub(lambda m: f"{m.group('scheme')}{REDACTED}@", text)

    def _mask_assignment(match: re.Match) -> str:
        if _SECRET_KEY_RE.search(match.group("key")):
            return f"{match.group('key')}{match.group('sep')}{REDACTED}"
        return match.group(0)

    return _ASSIGNMENT_RE.sub(_mask_assignment, masked)


def mask_markup_snippet(body: str, max_len: int) -> str:
    """A length-capped, secret-masked snippet of an XML/JSON response body.

    ``mask_secrets`` finds ``key=value`` pairs whose value runs to the next
    whitespace, which is exactly what an XML or JSON body does not have: in
    ``<x>aws_secret_key=AKIA...</x>`` the "value" would swallow the rest of the
    document, so an earlier harmless assignment can shadow a real secret and
    leave it unmasked. Treating ``<``/``>`` as delimiters (and collapsing
    whitespace afterwards) makes each value terminate at its own tag boundary,
    so every assignment is judged on its own key. The snippet is evidence, not
    a byte-exact copy, so the normalised whitespace costs nothing.
    """
    raw = (body or "")[: max_len * 4]
    delimited = raw.replace("<", " <").replace(">", "> ")
    collapsed = re.sub(r"\s+", " ", mask_secrets(delimited)).strip()
    return collapsed[:max_len]


def redacted_snippet(kind: str, body: str) -> str | None:
    """A short, secret-free snippet for the finding, or ``None`` for the kinds
    whose body *is* the secret (dotenv / actuator env / leaked source)."""
    if kind in NO_SNIPPET_KINDS:
        return None
    collapsed = re.sub(r"\s+", " ", body[: _SNIPPET_CHARS * 4]).strip()
    if not collapsed:
        return None
    snippet = mask_secrets(collapsed)[:_SNIPPET_CHARS]
    return snippet or None


def _redaction_note(kind: str) -> str:
    if kind in NO_SNIPPET_KINDS:
        return (
            "No response body is stored for this kind: only the names of the keys / "
            "property sources that matched. Values were never copied."
        )
    return (
        "A short snippet is stored with URL credentials and secret-looking assignments "
        "masked."
    )


def _matched_names(kind: str, body: str) -> list[str]:
    """Secret-free identifiers worth keeping as proof (never values)."""
    if kind == KIND_DOTENV:
        return env_keys(body)[:15]
    if kind == KIND_ACTUATOR:
        return actuator_property_sources(body)[:15]
    return []


class ExposureScanner(BaseScanner):
    name = "exposure_scan"
    requires_tenant_pair = False
    # Read-only GET/HEAD against the target itself; no owned infra needed.
    requires_owned_infra = False

    def __init__(
        self,
        scope_manager=None,
        http_engine: HttpEngine | None = None,
        probes: tuple[Probe, ...] = PROBES,
    ) -> None:
        self.scope = scope_manager
        if http_engine is None and scope_manager is not None:
            http_engine = HttpEngine(scope_manager=scope_manager)
        self.http = http_engine
        if len(probes) > MAX_PROBES:
            raise ValueError(
                f"exposure_scan is a targeted check, not a wordlist: "
                f"{len(probes)} probes exceeds MAX_PROBES={MAX_PROBES}"
            )
        self.probes = probes

    # -- soft-404 baseline --------------------------------------------------
    def _baseline(self, origin: str) -> Baseline:
        """GET one random path that cannot exist, to learn what this origin
        serves for "not found"."""
        url = probe_url(origin, f"/wily-exposure-baseline-{uuid.uuid4().hex[:16]}")
        try:
            resp = self.http.request(method="GET", url=url, headers={})
        except Exception as exc:
            logger.info("exposure_scan: baseline GET %s failed (%s)", url, exc)
            return Baseline(probe_url=url, error=str(exc))
        status = getattr(resp, "status_code", None)
        body = (getattr(resp, "text", "") or "")[:_INSPECT_CHARS]
        return Baseline(
            status_code=status,
            body=body,
            is_catch_all=bool(status is not None and 200 <= status < 300),
            probe_url=url,
        )

    def _soft_404_similarity(self, baseline: Baseline, body: str) -> float | None:
        """Similarity of a probe body to the baseline, or ``None`` when there
        is nothing meaningful to compare (HEAD / empty bodies)."""
        if not baseline.body.strip() or not body.strip():
            return None
        try:
            return self.http.similarity(body[:_INSPECT_CHARS], baseline.body)
        except Exception:
            return None

    def run(self, target: ExposureTarget) -> list[Finding]:
        if self.http is None:
            return []

        baseline = self._baseline(target.origin)
        findings: list[Finding] = []

        for probe in self.probes:
            url = probe_url(target.origin, probe.path)
            try:
                resp = self.http.request(method=probe.method, url=url, headers={})
            except Exception as exc:
                logger.info("exposure_scan: %s %s failed (%s)", probe.method, url, exc)
                continue

            status = getattr(resp, "status_code", None)
            if status is None or not 200 <= status < 300:
                continue

            body = getattr(resp, "text", "") or ""
            obs = _Observed(
                status_code=status,
                headers=dict(getattr(resp, "headers", None) or {}),
                body=body,
            )

            # Soft-404 / catch-all guard: a response that *is* the baseline is
            # not a finding, whatever it happens to contain.
            similarity = self._soft_404_similarity(baseline, body)
            if similarity is not None and similarity >= SOFT_404_SIMILARITY:
                logger.info(
                    "exposure_scan: %s looks like this origin's soft-404 (similarity %.2f)",
                    url, similarity,
                )
                continue

            matched = probe.verifier(obs)
            if not matched:
                continue

            findings.append(self._finding(target, probe, obs, matched, baseline, similarity))

        return findings

    def _finding(
        self,
        target: ExposureTarget,
        probe: Probe,
        obs: _Observed,
        matched: str,
        baseline: Baseline,
        similarity: float | None,
    ) -> Finding:
        evidence: dict = {
            "path": probe.path,
            "url": probe_url(target.origin, probe.path),
            "method": probe.method,
            "kind": probe.kind,
            "exposed": probe.what,
            "status_code": obs.status_code,
            "content_type": obs.content_type or None,
            "content_length": obs.content_length,
            "verification": matched,
            "redaction_note": _redaction_note(probe.kind),
            "baseline": {
                "probe_url": baseline.probe_url,
                "status_code": baseline.status_code,
                "catch_all_200": baseline.is_catch_all,
                "similarity_to_baseline": similarity,
                "error": baseline.error,
            },
            "probes_attempted": len(self.probes),
        }
        names = _matched_names(probe.kind, obs.body)
        if names:
            evidence["matched_keys"] = names
        snippet = redacted_snippet(probe.kind, obs.body)
        if snippet:
            evidence["redacted_snippet"] = snippet

        return Finding(
            asset=probe_url(target.origin, probe.path),
            category=category_for(probe),
            severity=severity_for(probe),
            confidence=CONFIDENCE_BY_KIND.get(probe.kind, 0.7),
            discovery_source="scanner",
            evidence=evidence,
            remediation=REMEDIATION_BY_KIND.get(probe.kind),
        )
