#!/usr/bin/env python3
"""Black-box API endpoint discovery pipeline.

Falls back through increasingly active sources until enough endpoints are
found: a user-provided OpenAPI/Swagger spec, then common docs paths
(/swagger.json, /api-docs, ...), then JS-scraped routes, then a built-in
wordlist probe. Non-destructive throughout: GET/HEAD only, no payloads.

    from wily.recon.api_discovery import ApiDiscoveryPipeline, DiscoveryConfig
    report = await ApiDiscoveryPipeline(DiscoveryConfig(target=url)).run()

YAML specs require PyYAML; JSON specs always work.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import re
import secrets
import socket
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urldefrag, urljoin, urlparse

from wily.core.cloud_refs import (
    PROVIDER_ALIBABA_OSS,
    PROVIDER_AWS,
    PROVIDER_AZURE,
    PROVIDER_DO_SPACES,
    PROVIDER_GCP,
)
from wily.core.scope_manager import ScopeManager

try:
    import aiohttp
except ImportError:  # pragma: no cover
    sys.stderr.write("Wily requires aiohttp. Install it with:  pip install aiohttp\n")
    raise SystemExit(2) from None

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    yaml = None  # YAML specs will be skipped with an informative log message.


logger = logging.getLogger("wily.api_discovery")

__all__ = [
    "PARAM_NAME_ID_MARKER",
    "ApiDiscoveryPipeline",
    "DiscoveryConfig",
    "DiscoveryReport",
    "EndpointRecord",
    "canonical_url",
    "id_like_names",
    "same_site",
]

# ---------------------------------------------------------------------------
# Constants and signatures
# ---------------------------------------------------------------------------

# A realistic modern-browser User-Agent: the previous self-identifying
# "Wily/0.1 (...scanner...)" string was an instant WAF block signature and
# made discovery return nothing on protected targets. Blend in instead.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)
DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "application/json;q=0.9,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Upgrade-Insecure-Requests": "1",
}

# Stage 1: common hidden documentation locations (ordered by popularity).
DOCUMENTATION_PATHS: tuple[str, ...] = (
    "/swagger.json",
    "/swagger.yaml",
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/api-docs",
    "/api-docs.json",
    "/api/docs",
    "/api/swagger.json",
    "/api/openapi.json",
    "/api/v1/swagger.json",
    "/api/v2/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/swagger/v1/swagger.json",
    "/swagger/v2/swagger.json",
    "/swagger-resources",
    "/docs",
    "/redoc",
    "/swagger",
    "/swagger-ui.html",
    "/.well-known/openapi.json",
)

# Stage 3: built-in lightweight wordlist of common API routes. The list is
# intentionally small and "quiet" so the fuzzing stage stays fast and
# non-destructive; extend it in your own deployment if needed.
FUZZ_ROUTES: tuple[str, ...] = (
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/v3",
    "/api/health",
    "/api/status",
    "/api/version",
    "/api/ping",
    "/api/info",
    "/api/users",
    "/api/user",
    "/api/me",
    "/api/account",
    "/api/accounts",
    "/api/auth",
    "/api/login",
    "/api/logout",
    "/api/session",
    "/api/config",
    "/api/settings",
    "/api/metrics",
    "/api/admin",
    "/api/keys",
    "/api/tokens",
    "/api/search",
    "/api/upload",
    "/api/files",
    "/api/v1/users",
    "/api/v1/auth",
    "/api/v1/login",
    "/api/v1/me",
    "/api/v1/health",
    "/api/v1/status",
    "/api/v1/version",
    "/api/v1/config",
    "/api/v2/users",
    "/api/v2/auth",
    "/api/v2/health",
    "/api/graphql",
    "/graphql",
    "/gql",
    "/graphql/schema",
    "/rest",
    "/rest/api",
    "/services",
    "/internal/api",
    "/admin/api",
    "/v1",
    "/v2",
    "/health",
    "/healthz",
    "/readyz",
    "/livez",
    "/version",
    "/api/swagger.json",
    "/api/openapi.json",
)

def _load_extended_wordlist() -> tuple[str, ...]:
    """Load the SecLists-derived wordlist (thousands of routes) if it ships with this install.

    Deliberately NOT merged into ``FUZZ_ROUTES``: that constant backs the
    default "thin harvest -> fuzz a little" fallback, which is meant to be
    quick and quiet. This extended list is opt-in only (``DiscoveryConfig.
    deep_fuzz=True`` / CLI ``--deep-fuzz``) for when the tester deliberately
    wants a much wider sweep. Missing file -> empty tuple, logged once, never
    a hard failure.
    """
    path = Path(__file__).resolve().parent / "wordlists" / "api_fuzz_extended.txt"
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        logger.debug("Extended wordlist not found at %s; --deep-fuzz will have nothing to add", path)
        return ()
    routes: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = "/" + line.strip("/")
        routes.append(line)
    return tuple(routes)


# Loaded lazily at import time; harmless if the data file isn't shipped.
EXTENDED_FUZZ_ROUTES: tuple[str, ...] = _load_extended_wordlist()

# HTTP methods recognised in OpenAPI path items.
HTTP_METHODS = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)

# Statuses that prove "something is listening" during the fuzzing stage.
# 401/403/405 mean the route exists but is protected / method-restricted.
LIVE_STATUSES = frozenset(
    {301, 302, 303, 307, 308, 401, 403, 405}  # 2xx handled by range check
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

# Target access posture, decided by _calibrate_access before the fuzz sweep.
ACCESS_OPEN = "open"            # normal target - fuzz as usual
ACCESS_AUTH_WALL = "auth_wall"  # every path redirects to a login gate / 401-403
ACCESS_DEAD = "dead"            # host unreachable - every probe failed
ACCESS_CATCH_ALL = "catch_all"  # every path answers the same 2xx (soft-404 wall)

# Well-known identity-provider hosts, used ONLY to print a friendlier name on
# an auth wall. Detection never depends on this list - the general signal is
# "every random path redirects off-scope"; this just prettifies the message.
_AUTH_PROVIDER_HOSTS: tuple[tuple[str, str], ...] = (
    ("login.microsoftonline.com", "Microsoft Entra ID"),
    ("login.windows.net", "Microsoft Entra ID"),
    ("sts.windows.net", "Microsoft Entra ID"),
    ("accounts.google.com", "Google"),
    ("okta.com", "Okta"),
    ("auth0.com", "Auth0"),
    ("onelogin.com", "OneLogin"),
    ("pingidentity.com", "Ping Identity"),
)

# Only this many discovery errors are serialized into the JSON report - a
# nothing/auth-wall scan can otherwise generate thousands of near-identical
# scope-guard refusals (seen: a 2.6-4.6 MB discovery.json). The full live log
# still goes to scan.log.
_MAX_ERRORS_SERIALIZED = 200


def _capped_errors(errors: list[str]) -> list[str]:
    """Serialize at most _MAX_ERRORS_SERIALIZED errors, with a tail note when
    truncated - keeps the JSON report from ballooning to megabytes of near-
    identical scope-guard refusals on an auth-wall / dead target."""
    if len(errors) <= _MAX_ERRORS_SERIALIZED:
        return list(errors)
    hidden = len(errors) - _MAX_ERRORS_SERIALIZED
    return [*errors[:_MAX_ERRORS_SERIALIZED], f"... ({hidden} more errors truncated)"]


def _auth_provider_name(host: str | None) -> str | None:
    """Friendly provider name for a known login host, else None."""
    if not host:
        return None
    h = host.lower()
    for needle, name in _AUTH_PROVIDER_HOSTS:
        if h == needle or h.endswith("." + needle):
            return name
    return None

# Generic HTTP verbs that sometimes appear as quoted strings in JS bundles.
_HTTP_VERBS = frozenset(
    {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
)

# ---------------------------------------------------------------------------
# Regex arsenal
# ---------------------------------------------------------------------------

# --- JavaScript endpoint mining -------------------------------------------------
# Each pattern exposes one named group: "path".
JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # 1) Anything that smells like an API route by its markers.
    (
        "api-path",
        re.compile(
            r"""["'`](?P<path>/(?:api|rest|graphql|gql|rpc|webhooks?|internal|services?|admin|auth|oauth2?|sso|v\d+)\b[^"'`\s\\]{0,250})["'`]""",
            re.IGNORECASE,
        ),
    ),
    # 2) Strings passed to networking primitives / config keys.
    (
        "request-call",
        re.compile(
            r"""\b(?:fetch|axios(?:\.\w+)?|\.open|\.send|url|uri|endpoint|baseUrl|baseurl|apiUrl|api_url|api_base|API_BASE|API_URL)\s*[=(:,]\s*["'`](?P<path>[^"'`\s\\]{2,250})["'`]""",
            re.IGNORECASE,
        ),
    ),
    # 3) Absolute URLs (same-site filtering happens later).
    (
        "absolute-url",
        re.compile(
            r"""["'`](?P<path>https?://[^"'`\s\\<>]{4,300})["'`]""",
            re.IGNORECASE,
        ),
    ),
    # 4) Generic multi-segment paths and templated routes (/users/{id}).
    (
        "path-like",
        re.compile(
            r"""["'`](?P<path>/[A-Za-z0-9._~\-{}:]+(?:/[A-Za-z0-9._~\-{}:]*)+)["'`]"""
        ),
    ),
)

# Webpack/Vite-style chunk references, used to crawl lazy-loaded bundles.
JS_CHUNK_SRC = re.compile(
    r"""["']([^"'\s<>]{1,180}?\.(?:js|mjs))(?:\?[^"'\s]*)?["']""", re.IGNORECASE
)

# Swagger-UI / ReDoc HTML often reveals the real spec URL. Also matches
# inline SwaggerUIBundle({ url: "..." }) configuration.
UI_SPEC_URL = re.compile(
    r"""(?:spec-url|specUrl|spec|url)\s*[:=]\s*["'](?P<target>[^"']{1,300})["']""",
    re.IGNORECASE,
)

# --- Filtering heuristics -------------------------------------------------------

# File extensions that are never API endpoints. NOTE: ".json" is deliberately
# allowed - JSON endpoints are frequently real APIs.
STATIC_SUFFIX_BLACKLIST = re.compile(
    r"\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|"
    r"woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|pdf|zip|tar|gz|7z|rar|"
    r"exe|dmg|apk|txt|xml|html?|md|ya?ml)$",
    re.IGNORECASE,
)

# API markers used to promote a path to "plausible route".
API_MARKERS = re.compile(
    r"/(?:api|rest|graphql|gql|rpc|webhooks?|internal|services?|admin|auth|"
    r"oauth2?|sso|v\d+)(?:/|$)",
    re.IGNORECASE,
)

# Template placeholders: {id}, :id, <id>.
PLACEHOLDER = re.compile(r"\{[^/{}]{1,64}\}|:[A-Za-z_][A-Za-z0-9_]{0,63}(?:/|$)|<[^/<>]{1,64}>")

# A candidate starting with a path segment (relative request like "api/x").
RELATIVE_SEGMENT = re.compile(r"^[A-Za-z0-9._~\-%]+/")

# Any plausibly meaningful segment (used to accept fetch("...") arguments).
SEGMENT_LIKE = re.compile(r"/[A-Za-z0-9._~\-%]{2,}")

SCRIPT_TAG = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
LINK_TAG = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
ATTR_RE = re.compile(
    r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)

# AWS S3 bucket references that a page or its JS points at. These are
# deliberately OFF the HTTP-endpoint scope (a bucket host is not same-site as
# the target, so ``_ingest_candidate`` drops them), yet they are exactly what
# the S3 misconfiguration scanner needs. They are collected separately and
# handed to the cloud scanners, so S3 runs automatically on a plain domain scan
# whenever the target itself references a bucket - no --scope-bucket needed.
# Matches the three forms ``extract_bucket_name`` understands: s3:// URIs,
# virtual-hosted ``bucket.s3[.-region].amazonaws.com`` and path-style
# ``s3[.-region].amazonaws.com/bucket``.
S3_REFERENCE_RE = re.compile(
    r"""(?ix)
    (?:
        s3://[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9](?:/[^\s"'<>)\]}]*)?
      | https?://
        (?:
            [a-z0-9][a-z0-9.\-]{1,61}\.s3(?:[.\-][a-z0-9\-]+)*\.amazonaws\.com
          | s3(?:[.\-][a-z0-9\-]+)*\.amazonaws\.com/[a-z0-9][a-z0-9.\-]{1,61}
        )
        (?:/[^\s"'<>)\]}]*)?
    )
    """
)

# The same idea for the four non-AWS object-storage providers Wily scans. Each
# pattern is host-anchored so it cannot swallow an unrelated URL, and every form
# it matches is parseable by ``parse_cloud_ref`` (wily.core.cloud_refs), which
# the cloud scanners use to decide which deep check to run and against which
# host. Keeping them as separate siblings of ``S3_REFERENCE_RE`` (rather than
# one mega-alternation) keeps each provider's form reviewable on its own.

# Google Cloud Storage: ``gs://bucket``, path-style
# ``storage.googleapis.com/bucket`` and virtual-hosted
# ``bucket.storage.googleapis.com``.
GCS_REFERENCE_RE = re.compile(
    r"""(?ix)
    (?:
        gs://[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9](?:/[^\s"'<>)\]}]*)?
      | https?://
        (?:
            [a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]\.storage\.googleapis\.com
          | storage\.googleapis\.com/[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]
        )
        (?:/[^\s"'<>)\]}]*)?
    )
    """
)

# Azure Blob Storage: ``account.blob.core.windows.net/container``. The container
# segment is required - an account root alone has nothing to scan deeply.
AZURE_BLOB_REFERENCE_RE = re.compile(
    r"""(?ix)
    https?://
    [a-z0-9][a-z0-9\-]{1,61}[a-z0-9]\.blob\.core\.windows\.net
    /[a-z0-9$][a-z0-9.\-$]{1,61}
    (?:/[^\s"'<>)\]}]*)?
    """
)

# DigitalOcean Spaces (S3-API compatible): ``bucket.region.digitaloceanspaces.com``
# and the ``bucket.region.cdn.digitaloceanspaces.com`` edge host, plus the
# path-style ``region.digitaloceanspaces.com/bucket`` form.
DO_SPACES_REFERENCE_RE = re.compile(
    r"""(?ix)
    https?://
    (?:
        [a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]\.[a-z0-9\-]{2,20}
        (?:\.cdn)?\.digitaloceanspaces\.com
      | [a-z0-9\-]{2,20}\.digitaloceanspaces\.com
        /[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]
    )
    (?:/[^\s"'<>)\]}]*)?
    """
)

# Alibaba Cloud OSS (S3-API compatible): ``oss://bucket``, virtual-hosted
# ``bucket.oss-<region>[-internal].aliyuncs.com`` and path-style
# ``oss-<region>.aliyuncs.com/bucket``.
ALIBABA_OSS_REFERENCE_RE = re.compile(
    r"""(?ix)
    (?:
        oss://[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9](?:/[^\s"'<>)\]}]*)?
      | https?://
        (?:
            [a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]\.oss-[a-z0-9\-]{2,40}\.aliyuncs\.com
          | oss-[a-z0-9\-]{2,40}\.aliyuncs\.com
            /[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]
        )
        (?:/[^\s"'<>)\]}]*)?
    )
    """
)

# Every object-storage reference pattern ``_mine_text`` scrapes, paired with the
# provider the hit belongs to. The provider is recorded alongside the raw
# reference in the report so the orchestrator can route each one to the right
# deep check without re-sniffing the string.
CLOUD_REFERENCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (PROVIDER_AWS, S3_REFERENCE_RE),
    (PROVIDER_GCP, GCS_REFERENCE_RE),
    (PROVIDER_AZURE, AZURE_BLOB_REFERENCE_RE),
    (PROVIDER_DO_SPACES, DO_SPACES_REFERENCE_RE),
    (PROVIDER_ALIBABA_OSS, ALIBABA_OSS_REFERENCE_RE),
)


# Script-asset extensions whose *URL itself* is worth keeping (so the secret /
# IAM-clue scanners can fetch and scan the bundle). ``_ingest_candidate`` drops
# these as endpoints (they are not API routes), so they are recorded separately.
_JS_ASSET_SUFFIXES = (".js", ".mjs", ".cjs")


# ---------------------------------------------------------------------------
# Small pure helpers (unit-testable, no I/O)
# ---------------------------------------------------------------------------


def canonical_url(url: str) -> str | None:
    """Normalise an endpoint URL into a stable dedupe key.

    Rules: lowercase host, strip leading ``www.``, drop default ports,
    drop query string and fragment, strip trailing slash (except root).
    Returns ``None`` for non-HTTP(S) or malformed input.
    """
    if not url:
        return None
    clean, _ = urldefrag(url.strip())
    try:
        parts = urlparse(clean)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    host = host.removeprefix("www.")
    netloc = host
    if port and port not in (80, 443):
        netloc = f"{host}:{port}"
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return f"{parts.scheme}://{netloc}{path}"


def _root_domain(host: str) -> str:
    """Naive eTLD+1 approximation (last two labels). No Public Suffix List."""
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) > 2 else host


def _is_ip(host: str) -> bool:
    """True when ``host`` is an IPv4/IPv6 literal."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def same_site(host_a: str, host_b: str) -> bool:
    """Heuristic same-site check: exact host or shared root domain."""
    a = (host_a or "").lower().rstrip(".")
    b = (host_b or "").lower().rstrip(".")
    if not a or not b:
        return False
    if a == b:
        return True
    if _is_ip(a) or _is_ip(b):
        return a == b
    return _root_domain(a) == _root_domain(b)


# Hostnames that resolve to the local machine via convention (/etc/hosts,
# browser-reserved names) rather than a literal loopback string - blocked
# even though they don't parse as an ipaddress literal themselves.
_LOCAL_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})


def _ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """SSRF guard core: is ``ip`` somewhere Wily must never connect to?

    Covers private/RFC1918, loopback, link-local (this is what blocks the
    169.254.169.254 cloud instance-metadata service on AWS/GCP/Azure/
    DigitalOcean), multicast, reserved and unspecified ranges. Loopback
    is permitted only when ``allow_local_targets`` is explicitly enabled.
    Using the stdlib's own classification rather than a hand-rolled CIDR
    list means IPv6 equivalents (::1, fe80::/10, the IPv4-mapped
    ::ffff:169.254.169.254 form, ...) are covered for free instead of
    being a second list to keep in sync.
    """
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def plausible_route(path: str) -> bool:
    """Heuristic: does a path look like an API route (markers or placeholders)?"""
    return bool(API_MARKERS.search(path) or PLACEHOLDER.search(path))


PARAM_NAME_ID_MARKER = re.compile(
    r"(?:^|[_\-])(?:id|uuid|guid)$|tenant|account|customer|owner|org(?:anization)?[_\-]?id"
    # camelCase boundary (userId, accountId, orderId, ...): a lowercase letter
    # immediately followed by a capital-I "Id" at the end. Deliberately
    # case-SENSITIVE (the rest of the pattern is IGNORECASE) so this only
    # ever matches the camelCase shape itself, never an ordinary lowercase
    # word that happens to end in "id" (paid, valid, grid, ...) - those have
    # no capital letter at all, so they can't match (?-i:[a-z]Id$).
    r"|(?-i:[a-z]Id$)",
    re.IGNORECASE,
)


def id_like_names(names: Iterable[str]) -> list[str]:
    """Query/body parameter *names* that smell like an object or tenant
    reference, independent of what their value looks like.

    Separate from the ID-*shape* regexes (``_NUMERIC_ID``/``_UUID``/
    ``_MONGO_OBJECT_ID`` in ``traffic_monitor``), which only ever look at
    *path* segments. A cross-tenant parameter is very often carried as
    ``?tenant_id=123`` or a JSON body field instead of a path segment - a
    name-based check is the only way to catch that case.
    """
    return sorted(n for n in names if isinstance(n, str) and PARAM_NAME_ID_MARKER.search(n))


def _path_param_positions(raw_path: str, names: set[str]) -> list[int]:
    """0-based path-segment index of each named path parameter.

    OpenAPI path templates write a parameter as a literal ``{name}``
    segment, so this is a straight string match against the declared
    parameter names - no guessing involved, unlike the ID-*shape* regexes
    ``traffic_monitor`` has to fall back on for live, already-filled-in URLs.
    """
    positions: list[int] = []
    segments = [s for s in raw_path.split("/") if s]
    for i, seg in enumerate(segments):
        if seg.startswith("{") and seg.endswith("}") and seg[1:-1] in names:
            positions.append(i)
    return positions


def _status_is_live(status: int) -> bool:
    """Fuzzing liveness: 2xx plus explicit protected/redirect statuses."""
    return 200 <= status < 300 or status in LIVE_STATUSES


def _to_int(value: str | None) -> int | None:
    """Best-effort int conversion for header values."""
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _parse_attrs(tag: str) -> dict[str, str]:
    """Extract HTML attributes from a raw tag string."""
    attrs: dict[str, str] = {}
    for match in ATTR_RE.finditer(tag):
        name = match.group(1).lower()
        attrs[name] = match.group(2) or match.group(3) or match.group(4) or ""
    return attrs


def extract_script_urls(html: str, base_url: str) -> list[str]:
    """Return absolute URLs of <script src> and modulepreload/preload scripts."""
    found: list[str] = []

    def _add(raw: str) -> None:
        raw = raw.strip()
        if not raw or raw.startswith(("data:", "javascript:", "blob:", "mailto:", "#")):
            return
        resolved = urljoin(base_url, raw)
        parts = urlparse(resolved)
        if parts.scheme in ("http", "https") and parts.hostname:
            found.append(resolved)

    for tag in SCRIPT_TAG.findall(html):
        attrs = _parse_attrs(tag)
        if attrs.get("src"):
            _add(attrs["src"])

    for tag in LINK_TAG.findall(html):
        attrs = _parse_attrs(tag)
        rel = attrs.get("rel", "").lower()
        if (
            "modulepreload" in rel
            or ("preload" in rel and attrs.get("as", "").lower() == "script")
        ) and attrs.get("href"):
            _add(attrs["href"])

    # Preserve order while removing duplicates.
    return list(dict.fromkeys(found))


def parse_spec_bytes(data: bytes) -> dict[str, Any] | None:
    """Parse JSON or YAML bytes into a dict that really looks like a spec."""
    text = data.decode("utf-8", errors="replace")
    obj: Any = None

    # Fast path: JSON. Only fall back to YAML when the payload hints at it.
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        if yaml is None:
            if re.search(r"^\s*(openapi|swagger)\s*:", text, re.IGNORECASE | re.MULTILINE):
                logger.warning(
                    "Found a YAML spec but PyYAML is not installed "
                    "(pip install PyYAML) - skipping this document"
                )
            return None
        if not re.search(r"^\s*(openapi|swagger|paths)\s*:|^---", text, re.IGNORECASE | re.MULTILINE):
            return None
        try:
            obj = yaml.safe_load(text)
        except Exception:
            return None

    if not isinstance(obj, dict):
        return None
    if "openapi" in obj or "swagger" in obj:
        return obj
    if isinstance(obj.get("paths"), dict) and obj["paths"]:
        return obj
    return None


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


class _RateLimiter:
    """Small async token-bucket pacing helper (requests per second).

    ``rate <= 0`` disables throttling entirely.
    """

    def __init__(self, rate: float) -> None:
        self._interval = 1.0 / rate if rate and rate > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next_ts = 0.0

    async def acquire(self) -> None:
        if self._interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait = max(0.0, self._next_ts - now)
            self._next_ts = max(self._next_ts, now) + self._interval
        if wait:
            await asyncio.sleep(wait)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class _Response:
    """Lightweight HTTP response container."""

    status: int
    url: str
    headers: dict[str, str]
    body: bytes | None = None


@dataclass
class _Probe:
    """Result of a liveness probe (HEAD, GET fallback)."""

    status: int
    length: int | None
    content_type: str | None
    # For a 3xx response: the hostname the Location header points at. Lets the
    # fuzzer tell a real in-scope redirect from an off-scope auth/login gate.
    redirect_host: str | None = None


@dataclass
class EndpointRecord:
    """One discovered endpoint and its provenance."""

    url: str  # canonical URL (dedupe key)
    path: str
    methods: set[str] = field(default_factory=lambda: {"*"})
    sources: set[str] = field(default_factory=set)
    status: int | None = None
    content_type: str | None = None
    # Populated only by richer sources (currently: traffic monitoring).
    # Kept optional/None for Stage 1-3 endpoints so their output stays lean.
    details: dict[str, Any] | None = None


@dataclass
class DiscoveryReport:
    """Aggregated discovery result; ``to_json()`` yields the final JSON map."""

    target: str
    spec_source: str | None = None
    endpoints: dict[str, EndpointRecord] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    # Off-endpoint assets the target references, collected for the cloud
    # scanners (they are not HTTP API endpoints, so they are not in
    # ``endpoints``): object-storage bucket URLs across the five providers Wily
    # scans, and the target's own JS bundle URLs.
    cloud_assets: set[str] = field(default_factory=set)
    # ``cloud_assets`` entry -> provider ("aws" / "gcp" / "azure" /
    # "digitalocean" / "alibaba"), recorded by the regex that matched so the
    # orchestrator routes each reference to the right deep check.
    cloud_asset_providers: dict[str, str] = field(default_factory=dict)
    js_assets: set[str] = field(default_factory=set)

    def add_endpoint(
        self,
        url: str,
        source: str,
        methods: Iterable[str] | None = None,
        status: int | None = None,
        content_type: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Add or merge an endpoint, keyed by its canonical URL.

        List-valued ``details`` keys (query/body/path params) are unioned on
        merge, so an endpoint seen across multiple sources keeps detail from
        all of them instead of the later source overwriting the earlier one.
        """
        key = canonical_url(url)
        if not key:
            return
        normalised_methods = {m.upper() for m in methods} if methods else {"*"}
        record = self.endpoints.get(key)
        if record is None:
            self.endpoints[key] = EndpointRecord(
                url=key,
                path=urlparse(key).path or "/",
                methods=normalised_methods,
                sources={source},
                status=status,
                content_type=content_type,
                details=dict(details) if details else None,
            )
            return
        # Merge into existing record.
        record.sources.add(source)
        if "*" in record.methods or "*" in normalised_methods:
            record.methods = {"*"}
        else:
            record.methods |= normalised_methods
        if status is not None:
            record.status = status
        if content_type and not record.content_type:
            record.content_type = content_type
        if details:
            if record.details is None:
                record.details = dict(details)
            else:
                for dkey, dval in details.items():
                    if dkey in (
                        "query_params",
                        "body_params",
                        "path_param_positions",
                        "id_like_query_params",
                        "id_like_body_params",
                    ) and isinstance(dval, list):
                        existing = set(record.details.get(dkey) or [])
                        record.details[dkey] = sorted(existing | set(dval))
                    elif dkey not in record.details or not record.details[dkey]:
                        record.details[dkey] = dval

    def to_json(self) -> dict[str, Any]:
        """Render the final, deterministic JSON map."""
        by_source: dict[str, int] = {}
        for record in self.endpoints.values():
            for source in record.sources:
                by_source[source] = by_source.get(source, 0) + 1
        stats = dict(self.stats)
        stats["total_endpoints"] = len(self.endpoints)
        stats["by_source"] = by_source
        return {
            "tool": "wily-api-discovery",
            "target": self.target,
            "spec_source": self.spec_source,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stats": stats,
            "endpoints": {
                url: {
                    "path": record.path,
                    "methods": sorted(record.methods),
                    "sources": sorted(record.sources),
                    "status": record.status,
                    "content_type": record.content_type,
                    **({"details": record.details} if record.details else {}),
                }
                for url, record in sorted(self.endpoints.items())
            },
            "cloud_assets": sorted(self.cloud_assets),
            "cloud_asset_providers": dict(sorted(self.cloud_asset_providers.items())),
            "js_assets": sorted(self.js_assets),
            "errors": _capped_errors(self.errors),
        }


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class DiscoveryConfig:
    """Everything the pipeline needs to run (safe defaults for CLI use)."""

    target: str
    spec: str | None = None  # user-provided OpenAPI/Swagger spec (path or URL)
    augment: bool = False  # keep discovering even when a spec was supplied
    aggressive: bool = False  # run every stage regardless of early hits
    enable_fuzzing: bool = True
    fuzz_threshold: int = 8  # fuzz only when fewer endpoints were found
    # Off by default on purpose: FUZZ_ROUTES (~56 routes) is the quiet
    # fallback. Flip this on to also sweep EXTENDED_FUZZ_ROUTES, the
    # SecLists-derived wordlist (thousands of routes) - a deliberate,
    # heavier pass, not something every automatic run should pay for.
    deep_fuzz: bool = False
    concurrency: int = 15  # max in-flight HTTP requests
    timeout: float = 10.0  # per-request total timeout (seconds)
    rate_limit: float = 0.0  # requests/second; 0 disables throttling
    verify_ssl: bool = True
    include_external_js: bool = False  # off by default: third-party/CDN JS is
    # essentially never where a target's own API routes live, so fetching it
    # only adds SSRF surface and wasted budget. Flip on with --include-external-js
    # for a target you know lazy-loads its own bundles from another host you control.
    max_js_files: int = 40  # crawl budget for JS assets
    max_body_bytes: int = 3_000_000  # cap for any downloaded body
    allow_local_targets: bool = False
    scope: ScopeManager | None = None


# ---------------------------------------------------------------------------
# The pipeline
# ---------------------------------------------------------------------------


class ApiDiscoveryPipeline:
    """Smart fallback pipeline for black-box API endpoint discovery."""

    def __init__(self, config: DiscoveryConfig) -> None:
        self.cfg = config
        self.scope_manager = config.scope
        if self.scope_manager is not None and not self.scope_manager.is_in_scope(config.target):
            raise ValueError(
                f"Target is outside the authorized scope: {config.target}"
            )
        target = (config.target or "").strip()
        if not re.match(r"^https?://", target, re.IGNORECASE):
            target = "https://" + target
        target = target.rstrip("/")
        parts = urlparse(target)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"Invalid target URL: {config.target!r}")
        self.base_url = target
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.host = parts.hostname or ""

        self._sem = asyncio.Semaphore(max(1, config.concurrency))
        self._limiter = _RateLimiter(config.rate_limit)
        self._session: aiohttp.ClientSession | None = None
        self._requests = 0
        self._errors: list[str] = []
        # SSRF guard: cache DNS-resolution verdicts per host for this run only
        # (not persisted across runs) so repeated fuzz/doc/JS probes against
        # the same host don't each pay a fresh DNS round trip.
        self._host_safety_cache: dict[str, bool] = {}

    # -- low-level HTTP ------------------------------------------------------

    async def _host_is_safe(self, hostname: str) -> bool:
        """Resolve ``hostname`` and confirm every address it maps to is public.

        This is the pipeline's SSRF guard. It is checked before the first
        connection attempt to a URL *and* again on every redirect hop (see
        ``_request``), so a malicious or compromised target cannot bounce
        Wily into 169.254.169.254 (cloud instance metadata on AWS/GCP/Azure/
        DigitalOcean), 127.0.0.1, an RFC1918-internal service, etc. - whether
        that address is reached directly, via DNS, or via a ``Location``
        header. Verdicts are cached per host for this run only; a host that
        re-resolves differently mid-scan (DNS rebinding) is a known, accepted
        residual risk for a scan that typically completes in minutes - see
        the module notes.
        """
        host = (hostname or "").strip().rstrip(".").lower()
        if not host:
            return False
        if host in _LOCAL_HOSTNAMES and not self.cfg.allow_local_targets:
            return False
        if host in self._host_safety_cache:
            return self._host_safety_cache[host]

        safe = True
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
            safe = not _ip_is_blocked(ip) or (
                self.cfg.allow_local_targets and ip.is_loopback
            )
        except ValueError:
            try:
                loop = asyncio.get_event_loop()
                infos = await loop.getaddrinfo(host, None)
            except (socket.gaierror, UnicodeError, OSError):
                safe = False  # unresolvable host is not a safe host
            else:
                for info in infos:
                    try:
                        candidate = ipaddress.ip_address(str(info[4][0]).split("%")[0])
                    except ValueError:
                        safe = False
                        break
                    if _ip_is_blocked(candidate) and not (
                        self.cfg.allow_local_targets and candidate.is_loopback
                    ):
                        safe = False
                        break
        self._host_safety_cache[host] = safe
        return safe

    async def _request(
        self,
        url: str,
        *,
        method: str = "GET",
        read_body: bool = False,
        follow: bool = True,
    ) -> _Response | None:
        """Perform one HTTP request with throttling, timeout, SSRF guarding
        and error capture.

        Returns ``None`` on any transport failure, or when the host (or a
        redirect target) resolves to a private/internal/metadata address.
        Redirects are followed manually, one hop at a time - specifically so
        every hop gets its own SSRF check. aiohttp's own ``allow_redirects``
        would follow a 302 straight to 169.254.169.254 without ever
        re-checking it, which defeats the point of checking the first URL.
        """
        assert self._session is not None, "pipeline session not initialised"
        current_url, current_method = url, method
        # Enforce the authorized scope before making any request.
        if self.scope_manager is not None and not self.scope_manager.is_in_scope(current_url):
            self._errors.append(
                f"{current_method} {current_url}: blocked by scope manager"
            )
            logger.warning(
                "Scope guard: refusing out-of-scope URL %s",
                current_url,
            )
            return None

        for hop in range(6):  # original attempt + up to 5 redirects
            hostname = urlparse(current_url).hostname or ""
            if not await self._host_is_safe(hostname):
                self._errors.append(
                    f"{current_method} {current_url}: blocked by SSRF guard "
                    "(private/internal/metadata address)"
                )
                logger.warning("SSRF guard: refusing to connect to %s", hostname)
                return None

            await self._limiter.acquire()
            async with self._sem:
                try:
                    async with self._session.request(
                        current_method, current_url, allow_redirects=False
                    ) as resp:
                        self._requests += 1
                        if (
                            follow
                            and resp.status in (301, 302, 303, 307, 308)
                            and hop < 5
                        ):
                            location = resp.headers.get("Location")
                            if location:
                                next_url = urljoin(str(resp.url), location)
                                # Reject redirects outside the authorized scope.
                                if (
                                    self.scope_manager is not None
                                    and not self.scope_manager.is_in_scope(next_url)
                                ):
                                    self._errors.append(
                                        f"{current_method} {current_url}: "
                                        f"redirect blocked by scope manager: {next_url}"
                                    )
                                    logger.warning(
                                        "Scope guard: refusing redirect to %s",
                                        next_url,
                                    )
                                    return None
                                current_url = next_url
                                if resp.status == 303 and current_method != "HEAD":
                                    current_method = "GET"
                                continue  # next hop re-checks scope and SSRF
                        body: bytes | None = None
                        if read_body and current_method != "HEAD":
                            body = await resp.content.read(self.cfg.max_body_bytes)
                        return _Response(
                            status=resp.status,
                            url=str(resp.url),
                            headers=dict(resp.headers),
                            body=body,
                        )
                except (TimeoutError, aiohttp.ClientError, OSError, ValueError) as exc:
                    self._errors.append(
                        f"{current_method} {current_url}: {type(exc).__name__}: {exc}"
                    )
                    logger.debug("Request failed: %s %s (%s)", current_method, current_url, exc)
                    return None

        self._errors.append(f"{method} {url}: too many redirects")
        return None

    async def _fetch_text(self, url: str) -> str | None:
        """GET a URL and decode it as UTF-8 (with lossy fallback)."""
        resp = await self._request(url, read_body=True)
        if resp is None or resp.status >= 400 or not resp.body:
            return None
        return resp.body.decode("utf-8", errors="replace")

    async def _probe(self, url: str) -> _Probe | None:
        """Liveness probe: HEAD first, GET fallback for method-blocking servers."""
        resp = await self._request(url, method="HEAD", follow=False)
        if resp is None:
            return None
        if resp.status in (405, 501):  # HEAD unsupported -> retry with GET
            resp = await self._request(url, method="GET", follow=False)
            if resp is None:
                return None
        redirect_host: str | None = None
        if resp.status in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            if location:
                redirect_host = urlparse(urljoin(resp.url, location)).hostname
        return _Probe(
            status=resp.status,
            length=_to_int(resp.headers.get("Content-Length")),
            content_type=resp.headers.get("Content-Type"),
            redirect_host=redirect_host,
        )

    # -- stage 0: user-provided spec ----------------------------------------

    async def _stage_user_spec(self, report: DiscoveryReport) -> bool:
        """Load a user-supplied OpenAPI/Swagger spec (file or URL)."""
        spec_ref = self.cfg.spec
        if not spec_ref:
            return False

        data: bytes | None = None
        source_url: str | None = None

        if re.match(r"^https?://", spec_ref, re.IGNORECASE):
            resp = await self._request(spec_ref, read_body=True, follow=True)
            if resp is not None and resp.status == 200:
                data, source_url = resp.body, resp.url
        else:
            path = Path(spec_ref)
            if path.is_file():
                try:
                    data = path.read_bytes()
                except OSError as exc:
                    self._errors.append(f"cannot read spec file {spec_ref}: {exc}")
            else:
                self._errors.append(f"spec file not found: {spec_ref}")

        spec = parse_spec_bytes(data) if data else None
        if spec is None:
            logger.error("Could not load a valid OpenAPI/Swagger spec from %s", spec_ref)
            self._errors.append(f"invalid user spec: {spec_ref}")
            return False

        report.spec_source = source_url or spec_ref
        count = self._endpoints_from_spec(spec, report, "user_spec", source_url)
        logger.info("Loaded user spec from %s (%d operation(s))", report.spec_source, count)
        return count > 0

    # -- stage 1: documentation discovery ------------------------------------

    async def _stage_docs(self, report: DiscoveryReport) -> str | None:
        """Probe common documentation paths; return the spec URL on a hit."""
        logger.info(
            "Stage 1 (doc discovery): probing %d common documentation paths", len(DOCUMENTATION_PATHS)
        )

        async def probe(doc_path: str) -> tuple[str, dict[str, Any]] | None:
            """Try one doc path; returns (spec_url, spec_obj) when valid."""
            try:
                doc_url = self.origin + doc_path
                resp = await self._request(doc_url, read_body=True, follow=True)
                if resp is None or resp.status != 200 or not resp.body:
                    return None
                ctype = resp.headers.get("Content-Type", "")
                spec = parse_spec_bytes(resp.body)
                if spec is not None:
                    return doc_url, spec
                # Not a raw spec: maybe a Swagger-UI/ReDoc page or a
                # springfox /swagger-resources listing pointing at the spec.
                sniffed = await self._sniff_ui_spec(resp.body, doc_url, ctype)
                if sniffed is not None:
                    return sniffed
                return None
            except Exception as exc:
                logger.debug("Doc probe failed for %s: %s", doc_path, exc)
                return None

        pending = {asyncio.create_task(probe(p)) for p in DOCUMENTATION_PATHS}
        result: tuple[str, dict[str, Any]] | None = None
        while pending and result is None:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if task.cancelled():
                    continue
                try:
                    res = task.result()
                except Exception:
                    res = None
                if res:
                    result = res
                    break
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

        if result is None:
            logger.info("No documentation/spec found via common paths")
            return None

        spec_url, spec = result
        added = self._endpoints_from_spec(spec, report, "doc_discovery", spec_url)
        if added == 0:
            logger.info("Spec at %s contained no usable operations", spec_url)
            return None
        report.spec_source = spec_url
        logger.info("Discovered usable spec at %s (%d operation(s))", spec_url, added)
        return spec_url

    async def _sniff_ui_spec(
        self, body: bytes, doc_url: str, ctype: str
    ) -> tuple[str, dict[str, Any]] | None:
        """Follow Swagger-UI/ReDoc pages and springfox resource listings.

        Bounded to a single hop: sniff a candidate spec URL, fetch it once,
        parse it, return it - or give up quietly.
        """
        text = body[:262144].decode("utf-8", errors="replace")
        candidates: list[str] = []

        # springfox: /swagger-resources returns [{"name": ..., "url": "/v2/api-docs"}]
        if "json" in ctype.lower() or text.lstrip().startswith("["):
            try:
                listing = json.loads(text)
            except (ValueError, TypeError):
                listing = None
            if isinstance(listing, list):
                for item in listing:
                    if isinstance(item, dict) and isinstance(item.get("url"), str):
                        candidates.append(item["url"])

        # Swagger-UI / ReDoc HTML: url: "...", spec-url="..."
        low = text.lower()
        if not candidates and any(k in low for k in ("swagger", "redoc", "openapi", "api-docs")):
            for match in UI_SPEC_URL.finditer(text):
                target = match.group("target").strip()
                low_target = target.lower()
                if re.search(r"\.(?:json|ya?ml)$", low_target) or any(
                    k in low_target for k in ("api-docs", "openapi", "swagger", "/docs")
                ):
                    candidates.append(target)

        for candidate in candidates[:2]:  # keep it cheap and predictable
            spec_url = urljoin(doc_url, candidate)
            resp = await self._request(spec_url, read_body=True, follow=True)
            if resp is None or resp.status != 200 or not resp.body:
                continue
            spec = parse_spec_bytes(resp.body)
            if spec is not None:
                logger.info("Followed documentation reference -> %s", spec_url)
                return spec_url, spec
        return None

    # -- OpenAPI/Swagger parsing ---------------------------------------------

    def _endpoints_from_spec(
        self,
        spec: dict[str, Any],
        report: DiscoveryReport,
        source: str,
        spec_url: str | None,
    ) -> int:
        """Extract method+path operations - *with their parameters* - from a
        parsed spec into the report.

        A spec is the single best source of truth the pipeline ever sees:
        unlike a JS-mined or fuzzed guess, it states directly which path
        segments are object identifiers and what a request body expects -
        exactly what a later two-account BOLA/authorization-testing stage
        needs to target. That detail is captured here in the same
        ``details`` shape ``traffic_monitor.CapturedEndpoint`` produces
        (``path_param_positions`` / ``query_params`` / ``body_params``), so
        a spec-sourced hit and a later traffic-sourced hit on the same URL
        merge into one richer record instead of either one being discarded.
        """
        paths = spec.get("paths")
        if not isinstance(paths, dict):
            return 0
        base = self._spec_base_url(spec, spec_url)
        added = 0
        for raw_path, item in paths.items():
            if not isinstance(raw_path, str) or not isinstance(item, dict):
                continue

            # Path-level parameters apply to every operation on this path;
            # each operation can add more of its own.
            path_level_params = item.get("parameters")
            path_level_params = path_level_params if isinstance(path_level_params, list) else []

            methods: set[str] = set()
            path_names: set[str] = set()
            query_names: set[str] = set()
            body_names: set[str] = set()

            for m, operation in item.items():
                if not (
                    isinstance(m, str)
                    and m.lower() in HTTP_METHODS
                    and isinstance(operation, dict)
                ):
                    continue
                methods.add(m.upper())
                op_params = operation.get("parameters")
                op_params = op_params if isinstance(op_params, list) else []
                for param in (*path_level_params, *op_params):
                    if not isinstance(param, dict):
                        continue
                    name, location = param.get("name"), param.get("in")
                    if not isinstance(name, str):
                        continue
                    if location == "path":
                        path_names.add(name)
                    elif location == "query":
                        query_names.add(name)
                body_names |= self._request_body_field_names(operation)

            if not methods:
                continue

            url = self._join_url(base, raw_path)
            details: dict[str, Any] | None = None
            path_positions = _path_param_positions(raw_path, path_names)
            id_like_query = id_like_names(query_names)
            id_like_body = id_like_names(body_names)
            if path_positions or query_names or body_names:
                details = {
                    "path_param_positions": path_positions,
                    "query_params": sorted(query_names),
                    "body_params": sorted(body_names),
                    "id_like_query_params": id_like_query,
                    "id_like_body_params": id_like_body,
                    # A path-position ID (/orders/{id}) and a tenant-shaped
                    # query/body field (?tenant_id=...) are the same BOLA
                    # risk class - this candidate from the Gemini walkthrough
                    # uses ?tenant_id=, which only the name-based check below
                    # ever catches.
                    "bola_candidate": bool(path_positions or id_like_query or id_like_body),
                }
            report.add_endpoint(url, source=source, methods=methods, details=details)
            added += 1
        return added

    @staticmethod
    def _request_body_field_names(operation: dict[str, Any]) -> set[str]:
        """Best-effort top-level property names from an OpenAPI 3.x ``requestBody``.

        Only resolves the common case - an inline object schema under a
        JSON/form media type. ``$ref``, ``allOf``/``oneOf`` and nested
        schemas are left alone; this seeds a candidate list for the testing
        stage, it is not a full OpenAPI schema resolver.
        """
        body = operation.get("requestBody")
        if not isinstance(body, dict):
            return set()
        content = body.get("content")
        if not isinstance(content, dict):
            return set()
        names: set[str] = set()
        for media in content.values():
            if not isinstance(media, dict):
                continue
            schema = media.get("schema")
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                names |= {k for k in schema["properties"] if isinstance(k, str)}
        return names

    def _spec_base_url(self, spec: dict[str, Any], spec_url: str | None) -> str:
        """Resolve the server base URL from OpenAPI 3.x ``servers`` or Swagger 2.0."""
        servers = spec.get("servers")
        if isinstance(servers, list):
            for server in servers:
                if isinstance(server, dict) and server.get("url"):
                    return self._absolute_base(str(server["url"]), spec_url)

        host = spec.get("host")
        base_path = str(spec.get("basePath") or "")
        if isinstance(host, str) and host:
            schemes = spec.get("schemes")
            if isinstance(schemes, list) and schemes:
                scheme = str(schemes[0])
            elif spec_url:
                scheme = urlparse(spec_url).scheme or "https"
            else:
                scheme = urlparse(self.base_url).scheme or "https"
            return f"{scheme}://{host}{base_path}".rstrip("/")
        return (self.origin + base_path).rstrip("/")

    def _absolute_base(self, url: str, spec_url: str | None) -> str:
        """Turn a possibly-relative server URL into an absolute base."""
        if url.startswith(("http://", "https://")):
            return url.rstrip("/")
        if url.startswith("/"):
            return (self.origin + url).rstrip("/")
        ref = self.origin
        if spec_url:
            parts = urlparse(spec_url)
            if parts.scheme in ("http", "https") and same_site(parts.hostname or "", self.host):
                ref = f"{parts.scheme}://{parts.netloc}"
        return urljoin(ref + "/", url).rstrip("/")

    def _join_url(self, base: str, path: str) -> str:
        """Concatenate base + spec path (spec paths are absolute by definition)."""
        base = (base or self.origin).rstrip("/")
        if path.startswith("/"):
            return base + path
        return base + "/" + path

    # -- stage 2: JavaScript scraping -----------------------------------------

    async def _stage_js(self, report: DiscoveryReport) -> None:
        """Mine endpoints from inline HTML config, <script> assets and chunks."""
        logger.info("Stage 2 (JS scraping): scraping homepage and JavaScript assets")
        html = await self._fetch_text(self.base_url)
        if not html:
            logger.info("Could not fetch homepage - skipping JS scraping")
            return

        queue: asyncio.Queue[str] = asyncio.Queue()
        seen: set[str] = set()

        def enqueue(raw_url: str, base: str) -> None:
            """Schedule a JS asset for download (respecting scope and budget)."""
            resolved = urljoin(base, raw_url.strip())
            key = canonical_url(resolved)
            if not key or key in seen or len(seen) >= self.cfg.max_js_files:
                return
            host = urlparse(key).hostname or ""
            if not self.cfg.include_external_js and not same_site(host, self.host):
                return
            seen.add(key)
            # Keep the JS bundle URL itself (dropped as an endpoint) so the
            # secret / IAM-clue scanners can fetch and scan it for leaked keys.
            if urlparse(key).path.lower().endswith(_JS_ASSET_SUFFIXES):
                report.js_assets.add(key)
            queue.put_nowait(key)

        # 1) Inline HTML (window.__CONFIG__, data attributes, <a href> hints).
        self._mine_text(html, self.base_url, report, enqueue, scan_chunks=False)

        # 2) <script src> + modulepreload assets, then lazily discovered chunks.
        for script_url in extract_script_urls(html, self.base_url):
            enqueue(script_url, self.base_url)

        if queue.empty():
            logger.info("No JavaScript assets referenced by the homepage")
            return

        workers = [
            asyncio.create_task(self._js_worker(queue, report, enqueue))
            for _ in range(max(1, min(4, self.cfg.concurrency)))
        ]
        try:
            await queue.join()  # waits until all (incl. newly enqueued) items are done
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

        logger.info("JS scraping finished: %d asset(s) analysed", len(seen))

    async def _js_worker(
        self,
        queue: asyncio.Queue[str],
        report: DiscoveryReport,
        enqueue: Any,
    ) -> None:
        """Consume JS asset URLs, mine endpoints and discover more chunks."""
        while True:
            asset_url = await queue.get()
            try:
                text = await self._fetch_text(asset_url)
                if text:
                    self._mine_text(text, asset_url, report, enqueue, scan_chunks=True)
            except Exception as exc:
                logger.debug("JS mining failed for %s: %s", asset_url, exc)
            finally:
                queue.task_done()

    def _mine_text(
        self,
        text: str,
        base_url: str,
        report: DiscoveryReport,
        enqueue: Any,
        *,
        scan_chunks: bool,
    ) -> None:
        """Apply the regex arsenal to a text blob (HTML or JS)."""
        for label, pattern in JS_PATTERNS:
            for match in pattern.finditer(text):
                self._ingest_candidate(match.group("path"), base_url, label, report)
        # Object-storage references the page/JS points at, across every provider
        # in ``CLOUD_REFERENCE_PATTERNS``: not API endpoints, but exactly what
        # the cloud scanners consume. Each hit is tagged with its provider so
        # the orchestrator routes it to the matching deep check. Bounded so a
        # hostile page cannot make the scan probe an unbounded list of buckets.
        self._mine_cloud_refs(text, report)
        if scan_chunks:
            for match in JS_CHUNK_SRC.finditer(text):
                enqueue(match.group(1), base_url)

    def _mine_cloud_refs(self, text: str, report: DiscoveryReport) -> None:
        """Scrape object-storage references out of one text blob.

        Every provider pattern is applied and each hit is recorded both as a
        raw reference (``cloud_assets``, unchanged for existing consumers) and
        with its provider (``cloud_asset_providers``). The shared cap is the
        same ``max_js_files`` budget the AWS-only version used, so adding four
        providers cannot widen how many hosts a single page makes Wily probe.
        """
        budget = self.cfg.max_js_files
        for provider, pattern in CLOUD_REFERENCE_PATTERNS:
            if len(report.cloud_assets) >= budget:
                return
            for match in pattern.finditer(text):
                ref = match.group(0)
                report.cloud_assets.add(ref)
                # First pattern to claim a reference wins; the patterns are
                # host-anchored and mutually exclusive, so this only matters if
                # one is ever loosened.
                report.cloud_asset_providers.setdefault(ref, provider)
                if len(report.cloud_assets) >= budget:
                    return

    def _ingest_candidate(
        self, raw: str, base_url: str, label: str, report: DiscoveryReport
    ) -> None:
        """Normalise, filter and record one regex-extracted candidate endpoint."""
        if not raw:
            return
        raw = raw.strip()
        if not raw or len(raw) > 300:
            return
        if any(ch in raw for ch in (" ", "\t", "\\", "<", ">", "\n")):
            return
        if raw.upper() in _HTTP_VERBS:
            return
        if not raw.startswith(("/", "http://", "https://")) and not RELATIVE_SEGMENT.match(raw):
            return

        resolved = urljoin(base_url, raw)
        parts = urlparse(resolved)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return
        # Endpoint scope: only the target's own site (heuristic eTLD+1).
        if not same_site(parts.hostname, self.host):
            return

        path = parts.path or ""
        if len(path) < 2 or len(path) > 300:
            return
        if STATIC_SUFFIX_BLACKLIST.search(path):
            return

        # Noise control by match provenance:
        #  - api-path        : already marker-qualified by the regex
        #  - request-call    : explicit network/config string -> require at
        #                      least one meaningful segment
        #  - absolute-url /
        #    path-like       : require an API marker or template placeholder
        if label == "request-call":
            if not plausible_route(path) and not SEGMENT_LIKE.search(path):
                return
        elif label in ("absolute-url", "path-like") and not plausible_route(path):
            return

        report.add_endpoint(resolved, source="js_scraping", methods={"*"})

    # -- stage 3: smart fuzzing -----------------------------------------------

    def _redirect_is_offscope(self, probe: _Probe | None) -> bool:
        """True when ``probe`` is a 3xx whose Location points at a host OUTSIDE
        the authorized scope - i.e. an SSO/login gate answering for this path,
        not a real in-scope endpoint. With no scope manager we cannot judge, so
        the answer is False (keep the old, permissive behavior)."""
        if probe is None or probe.status not in _REDIRECT_STATUSES or not probe.redirect_host:
            return False
        if self.scope_manager is None:
            return False
        return not self.scope_manager.is_in_scope(f"https://{probe.redirect_host}/")

    async def _calibrate_access(self) -> dict[str, Any]:
        """Characterize the target's NEGATIVE response before the fuzz sweep -
        the wildcard / auto-calibration step ffuf and feroxbuster use.

        Probes a few certainly-absent random paths and classifies the target:
          * ``dead`` - nothing answers (unreachable / all timeouts).
          * ``auth_wall`` - every path redirects off-scope to a login gate, or
            every path returns 401/403. There are no publicly discoverable
            endpoints; each 3xx is the gate, not a route. (This is exactly the
            case that otherwise reports thousands of fake endpoints.)
          * ``catch_all`` - every path answers the same 2xx body (soft-404 SPA).
          * ``open`` - genuine 404s / mixed responses: a normal target.

        Returns a profile dict; ``soft_signature`` (for ``catch_all``) is kept
        out of the report-facing copy.
        """
        samples = [
            await self._probe(f"{self.origin}/wily-{secrets.token_hex(6)}")
            for _ in range(3)
        ]
        live = [p for p in samples if p is not None]

        if not live:
            return {"state": ACCESS_DEAD, "reason": "host unreachable - every probe failed"}

        if all(self._redirect_is_offscope(p) for p in live):
            host = live[0].redirect_host
            provider = _auth_provider_name(host)
            reason = (
                f"requires authentication ({provider})"
                if provider
                else f"requires authentication - redirects off-site to {host}"
            )
            return {"state": ACCESS_AUTH_WALL, "reason": reason, "auth_host": host}

        if all(p.status in (401, 403) for p in live):
            return {
                "state": ACCESS_AUTH_WALL,
                "reason": f"requires authentication - every path returns {live[0].status}",
            }

        if all(200 <= p.status < 300 for p in live):
            lengths = [p.length for p in live if p.length is not None]
            if (
                len({p.status for p in live}) == 1
                and len(lengths) == len(live)
                and max(lengths) - min(lengths) <= 32
            ):
                p0 = live[0]
                return {
                    "state": ACCESS_CATCH_ALL,
                    "reason": "every path returns the same 2xx body (soft-404 wall)",
                    "soft_signature": (p0.status, p0.length, (p0.content_type or "").split(";")[0]),
                }

        return {"state": ACCESS_OPEN, "reason": "normal target"}

    async def _stage_fuzz(self, report: DiscoveryReport) -> None:
        """Probe a route wordlist, filtering soft-404s via a baseline.

        Uses the quiet, built-in FUZZ_ROUTES by default. With
        ``cfg.deep_fuzz``, also sweeps EXTENDED_FUZZ_ROUTES (SecLists-derived
        api-endpoints.txt + api-seen-in-wild.txt, thousands of routes) - a
        deliberately heavier, opt-in pass.
        """
        wordlist: tuple[str, ...] = FUZZ_ROUTES
        if self.cfg.deep_fuzz:
            if EXTENDED_FUZZ_ROUTES:
                wordlist = FUZZ_ROUTES + EXTENDED_FUZZ_ROUTES
            else:
                logger.warning(
                    "deep_fuzz requested but no extended wordlist file was found "
                    "(expected wily/wordlists/api_fuzz_extended.txt) - falling back "
                    "to the built-in %d routes only",
                    len(FUZZ_ROUTES),
                )
        logger.info(
            "Stage 3 (smart fuzzing): running (%d candidate routes%s)",
            len(wordlist),
            ", deep fuzz / SecLists" if self.cfg.deep_fuzz and len(wordlist) > len(FUZZ_ROUTES) else "",
        )

        # Negative-response calibration BEFORE the sweep: decide whether this
        # target is an auth wall / dead / catch-all, so we don't count the
        # login gate as thousands of endpoints or grind a wordlist for nothing.
        access = await self._calibrate_access()
        report.stats["access"] = {k: v for k, v in access.items() if k != "soft_signature"}
        if access["state"] in (ACCESS_AUTH_WALL, ACCESS_DEAD):
            logger.info(
                "Access calibration: %s - skipping the %d-route fuzz sweep "
                "(0 endpoints; every path is the gate, not a route)",
                access["reason"],
                len(wordlist),
            )
            return

        soft_signature: tuple[int, int | None, str] | None = access.get("soft_signature")

        targets: list[str] = []
        queued_keys: set[str] = set()
        for route in wordlist:
            key = canonical_url(self.origin + route)
            if not key or key in report.endpoints or key in queued_keys:
                continue
            queued_keys.add(key)
            targets.append(key)

        async def check(key_url: str) -> None:
            try:
                probe = await self._probe(key_url)
                if probe is None or not _status_is_live(probe.status):
                    return
                # A redirect to an OFF-SCOPE host (an SSO/login gate) is the
                # auth wall answering for this path, never a real endpoint here.
                if self._redirect_is_offscope(probe):
                    logger.debug("Off-scope redirect (auth gate), not an endpoint: %s", key_url)
                    return
                # Soft-404 / blanket-response filter: same status, near-same
                # body size and same content type as the "nothing here" baseline.
                if soft_signature is not None:
                    sig_status, sig_length, sig_ctype = soft_signature
                    if probe.status == sig_status and probe.length is not None:
                        same_type = (
                            not probe.content_type
                            or not sig_ctype
                            or probe.content_type.split(";")[0] == sig_ctype
                        )
                        if same_type and abs(probe.length - sig_length) <= 24:
                            logger.debug("Soft-404 filtered: %s", key_url)
                            return
                report.add_endpoint(
                    key_url,
                    source="fuzzing",
                    status=probe.status,
                    content_type=probe.content_type,
                )
            except Exception as exc:
                logger.debug("Fuzz probe failed for %s: %s", key_url, exc)

        await asyncio.gather(*(check(key) for key in targets))
        logger.info("Fuzzing finished")

    # -- orchestration ----------------------------------------------------------

    async def run(self) -> DiscoveryReport:
        """Execute the fallback pipeline and return the aggregated report."""
        started = time.monotonic()
        report = DiscoveryReport(target=self.base_url)

        connector_kwargs: dict[str, Any] = {
            "limit": max(2, self.cfg.concurrency * 2),
        }
        if not self.cfg.verify_ssl:
            connector_kwargs["ssl"] = False
            logger.warning("TLS certificate verification disabled (--insecure)")

        timeout = aiohttp.ClientTimeout(
            total=self.cfg.timeout, connect=min(self.cfg.timeout, 6.0)
        )

        async with aiohttp.ClientSession(
            headers=DEFAULT_HEADERS,
            timeout=timeout,
            connector=aiohttp.TCPConnector(**connector_kwargs),
        ) as session:
            self._session = session
            discovery_requested = self.cfg.spec is None or self.cfg.augment

            # Stage 0: user-provided spec short-circuits discovery by default.
            if self.cfg.spec:
                logger.info("Stage 0 (user spec): loading %s", self.cfg.spec)
                await self._stage_user_spec(report)
                if not discovery_requested:
                    return self._finalise(report, started)

            if discovery_requested:
                # Stage 1: documentation discovery.
                doc_spec_url = await self._stage_docs(report)

                # Stage 2: JS scraping (fallback unless running aggressively).
                if doc_spec_url is None or self.cfg.aggressive:
                    await self._stage_js(report)

                # Stage 3: fuzzing when the harvest is still thin.
                if self.cfg.enable_fuzzing and (
                    self.cfg.aggressive
                    or len(report.endpoints) < self.cfg.fuzz_threshold
                ):
                    await self._stage_fuzz(report)

        return self._finalise(report, started)

    def _finalise(self, report: DiscoveryReport, started: float) -> DiscoveryReport:
        """Attach errors and telemetry, then log the summary."""
        report.errors.extend(self._errors)
        report.stats.update(
            {
                "duration_seconds": round(time.monotonic() - started, 2),
                "requests_made": self._requests,
                "discovery_errors": len(self._errors),
            }
        )
        logger.info(
            "Discovery finished: %d endpoint(s), %d request(s), %d error(s) in %.2fs",
            len(report.endpoints),
            self._requests,
            len(self._errors),
            report.stats["duration_seconds"],
        )
        return report


# ---------------------------------------------------------------------------
# CLI (thin wrapper so the module drops into the larger Wily CLI later)
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wily-api-discovery",
        description=(
            "Wily API discovery pipeline: user spec -> docs -> JS scraping -> "
            "smart fuzzing. Only scan targets you are authorised to test."
        ),
    )
    parser.add_argument("target", help="Target domain or URL (https:// assumed)")
    parser.add_argument(
        "--spec",
        metavar="PATH_OR_URL",
        help="OpenAPI/Swagger spec to use directly (skips discovery unless --augment)",
    )
    parser.add_argument(
        "--augment",
        action="store_true",
        help="Continue discovery even when --spec is provided",
    )
    parser.add_argument(
        "--aggressive",
        action="store_true",
        help="Run every stage regardless of early hits",
    )
    parser.add_argument("--no-fuzz", action="store_true", help="Disable smart fuzzing")
    parser.add_argument(
        "--deep-fuzz",
        action="store_true",
        help=(
            f"Also sweep the SecLists-derived wordlist "
            f"({len(EXTENDED_FUZZ_ROUTES)} extra routes) - slower, noisier, opt-in"
        ),
    )
    parser.add_argument(
        "--fuzz-threshold",
        type=int,
        default=8,
        metavar="N",
        help="Fuzz when fewer than N endpoints were found (default: 8)",
    )
    parser.add_argument("--concurrency", type=int, default=15, help="Max in-flight requests")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout (s)")
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=0.0,
        metavar="RPS",
        help="Throttle to N requests/second (0 = unlimited)",
    )
    parser.add_argument(
        "--insecure", action="store_true", help="Disable TLS certificate verification"
    )
    parser.add_argument(
        "--include-external-js",
        action="store_true",
        help="Also fetch third-party/CDN JavaScript assets (off by default)",
    )
    parser.add_argument("--max-js", type=int, default=40, help="Max JS assets to crawl")
    parser.add_argument("-o", "--output", metavar="FILE", help="Write JSON report to FILE")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug-level logging")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stderr,
    )

    config = DiscoveryConfig(
        target=args.target,
        spec=args.spec,
        augment=args.augment,
        aggressive=args.aggressive,
        enable_fuzzing=not args.no_fuzz,
        fuzz_threshold=args.fuzz_threshold,
        deep_fuzz=args.deep_fuzz,
        concurrency=max(1, args.concurrency),
        timeout=max(1.0, args.timeout),
        rate_limit=max(0.0, args.rate_limit),
        verify_ssl=not args.insecure,
        include_external_js=args.include_external_js,
        max_js_files=max(1, args.max_js),
    )

    try:
        report = asyncio.run(ApiDiscoveryPipeline(config).run())
    except KeyboardInterrupt:
        return 130

    payload = json.dumps(report.to_json(), indent=2)
    if args.output:
        Path(args.output).write_text(payload + "\n", encoding="utf-8")
        logger.info("Report written to %s", args.output)
    else:
        print(payload)
    return 0 if report.endpoints else 1


if __name__ == "__main__":
    raise SystemExit(main())
