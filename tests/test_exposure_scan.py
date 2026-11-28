"""Exposed config / directory listing / default pages scanner (OWASP A02).

Every probe is covered twice: the true positive (real artefact content) and
the negative that matters in practice - a catch-all origin that answers 200
with its own HTML for every path (soft-404), which must produce nothing.
"""

from dataclasses import dataclass, field

import pytest

from wily.cli.commands import scan_all
from wily.core.scope_manager import ScopeManager
from wily.scanners.exposure_scan import (
    CATEGORY_PREFIX,
    KIND_ACTUATOR,
    KIND_ARCHIVE,
    KIND_DIRLISTING,
    KIND_DOTENV,
    KIND_DS_STORE,
    KIND_GIT,
    KIND_PHPINFO,
    KIND_SERVER_STATUS,
    KIND_SOURCE_BACKUP,
    KIND_SWAGGER,
    MAX_PROBES,
    PROBES,
    ExposureScanner,
    ExposureTarget,
    actuator_property_sources,
    env_keys,
    looks_like_html,
    mask_secrets,
    openapi_version,
    redacted_snippet,
    severity_for,
)
from wily.scanners.http_engine import HttpEngine

ORIGIN = "https://app.example"

# --- realistic bodies for each artefact --------------------------------------

DOTENV_BODY = (
    "# production\n"
    "APP_ENV=production\n"
    "APP_KEY=base64:sup3rs3cr3tkeyvalue==\n"
    "DB_PASSWORD=hunter2hunter2\n"
    "\n"
    "MAIL_FROM=noreply@app.example\n"
)
GIT_CONFIG_BODY = (
    "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
    '[remote "origin"]\n\turl = https://ci-bot:ghp_tok3nvalue@github.com/acme/app.git\n'
)
GIT_HEAD_BODY = "ref: refs/heads/main\n"
DIR_LISTING_BODY = (
    "<html><head><title>Index of /uploads/</title></head><body>"
    "<h1>Index of /uploads/</h1><pre>"
    '<a href="../">../</a>\n<a href="invoice.pdf">invoice.pdf</a>\n'
    "</pre></body></html>"
)
PHPINFO_BODY = (
    "<html><head><title>phpinfo()</title></head><body>"
    "<h1>PHP Version 8.3.35</h1>"
    "<tr><td>Loaded Configuration File</td><td>/etc/php/8.3/fpm/php.ini</td></tr>"
    "<tr><td>Server API</td><td>FPM/FastCGI</td></tr></body></html>"
)
SERVER_STATUS_BODY = (
    "<html><head><title>Apache Status</title></head><body>"
    "<h1>Apache Server Status for app.example</h1>"
    "Server uptime: 12 days 4 hours<br>Total accesses: 918273<br>"
    "<pre>GET /admin/users HTTP/1.1</pre></body></html>"
)
SERVER_INFO_BODY = (
    "<html><body><h1>Apache Server Information</h1>"
    "<a href='#startup'>Server Settings</a><dl><dt>Module Name: mod_status.c</dt></dl>"
    "</body></html>"
)
ACTUATOR_ENV_BODY = (
    '{"activeProfiles":["prod"],"propertySources":['
    '{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"hunter2"}}},'
    '{"name":"applicationConfig: [classpath:/application.yml]",'
    '"properties":{"spring.datasource.password":{"value":"s3cret"}}}]}'
)
OPENAPI_BODY = '{"openapi":"3.0.3","info":{"title":"Internal API","version":"1"},"paths":{}}'
SWAGGER2_YAML_BODY = 'swagger: "2.0"\ninfo:\n  title: Internal API\n'
SWAGGER_UI_BODY = (
    "<!DOCTYPE html><html><head><title>Swagger UI</title>"
    '<link rel="stylesheet" href="./swagger-ui.css"></head><body>'
    '<div id="swagger-ui"></div><script>const ui = SwaggerUIBundle({url: "/openapi.json"});'
    "</script></body></html>"
)
DS_STORE_BODY = "\x00\x00\x00\x01Bud1\x00\x00\x10\x00\x00\x00\x08\x00\x00\x10\x00"
PHP_SOURCE_BODY = "<?php\n$DB_PASSWORD = 'hunter2hunter2';\n$DB_HOST = 'db.internal';\n"

CATCH_ALL_HTML = (
    "<!doctype html><html><head><title>app.example</title></head><body>"
    "<h1>Welcome to app.example</h1><p>Page not found, try the "
    "<a href='/'>home page</a> or our <a href='/help'>help centre</a>.</p>"
    "</body></html>"
)
NOT_FOUND_HTML = "<html><body><h1>404 Not Found</h1></body></html>"


# --- fake HTTP layer --------------------------------------------------------


@dataclass
class _Resp:
    status_code: int = 200
    headers: dict = field(default_factory=dict)
    text: str = ""
    url: str = ""
    set_cookies: list = field(default_factory=list)


class _FakeHttp:
    """Serves a scripted ``path -> _Resp`` map; every other path 404s.

    ``baseline`` (the random-path probe) is answered with ``default``.
    """

    def __init__(self, routes: dict, default: _Resp | None = None, exc=None):
        self.routes = routes
        self.default = default or _Resp(status_code=404, text=NOT_FOUND_HTML)
        self.exc = exc
        self.calls: list[tuple[str, str]] = []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url))
        if self.exc:
            raise self.exc
        path = url[len(ORIGIN):] or "/"
        return self.routes.get(path, self.default)

    def similarity(self, a, b):
        import difflib

        return difflib.SequenceMatcher(None, a, b).ratio()


def _scan(routes, default=None):
    http = _FakeHttp(routes, default=default)
    findings = ExposureScanner(http_engine=http).run(ExposureTarget(origin=ORIGIN))
    return findings, http


def _one(routes, default=None):
    findings, http = _scan(routes, default=default)
    assert len(findings) == 1, [f.category for f in findings]
    return findings[0], http


# --- the probe list stays bounded and read-only ------------------------------


def test_probe_list_is_bounded_and_read_only():
    assert len(PROBES) <= MAX_PROBES
    assert {p.method for p in PROBES} <= {"GET", "HEAD"}
    assert len({p.path for p in PROBES}) == len(PROBES)


def test_scanner_refuses_an_oversized_probe_list():
    with pytest.raises(ValueError, match="not a wordlist"):
        ExposureScanner(http_engine=_FakeHttp({}), probes=PROBES * 3)


def test_clean_origin_makes_one_request_per_probe_plus_baseline():
    findings, http = _scan({})
    assert findings == []
    assert len(http.calls) == len(PROBES) + 1
    assert {m for m, _ in http.calls} <= {"GET", "HEAD"}
    assert http.calls[0][1].startswith(f"{ORIGIN}/wily-exposure-baseline-")


def test_request_error_on_every_probe_yields_nothing():
    http = _FakeHttp({}, exc=RuntimeError("boom"))
    assert ExposureScanner(http_engine=http).run(ExposureTarget(ORIGIN)) == []


# --- pure helpers -----------------------------------------------------------


def test_env_keys_returns_names_only():
    assert env_keys(DOTENV_BODY) == ["APP_ENV", "APP_KEY", "DB_PASSWORD", "MAIL_FROM"]
    assert "hunter2hunter2" not in "".join(env_keys(DOTENV_BODY))


def test_looks_like_html_distinguishes_bodies():
    assert looks_like_html(CATCH_ALL_HTML)
    assert not looks_like_html(DOTENV_BODY)
    assert not looks_like_html(GIT_CONFIG_BODY)


def test_openapi_version_json_and_yaml():
    assert openapi_version(OPENAPI_BODY) == "openapi 3.0.3"
    assert openapi_version(SWAGGER2_YAML_BODY) == "swagger 2.0"
    assert openapi_version(CATCH_ALL_HTML) is None


def test_actuator_property_sources_names_only():
    names = actuator_property_sources(ACTUATOR_ENV_BODY)
    assert names[0] == "systemEnvironment"
    assert "hunter2" not in " ".join(names)


def test_mask_secrets_masks_url_credentials_and_secret_assignments():
    masked = mask_secrets("url = https://ci-bot:ghp_tok3n@github.com/a/b.git DB_PASSWORD=hunter2")
    assert "ghp_tok3n" not in masked and "hunter2" not in masked
    assert "github.com/a/b.git" in masked


def test_redacted_snippet_is_none_for_secret_bodies():
    assert redacted_snippet(KIND_DOTENV, DOTENV_BODY) is None
    assert redacted_snippet(KIND_ACTUATOR, ACTUATOR_ENV_BODY) is None
    assert redacted_snippet(KIND_SOURCE_BACKUP, PHP_SOURCE_BODY) is None
    assert "Index of /uploads/" in redacted_snippet(KIND_DIRLISTING, DIR_LISTING_BODY)


# --- true positives, one per probe kind -------------------------------------


def test_dotenv_confirmed_and_values_never_stored():
    finding, _ = _one({"/.env": _Resp(headers={"Content-Type": "text/plain"}, text=DOTENV_BODY)})
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_DOTENV}"
    assert finding.severity == "critical"
    assert finding.evidence["matched_keys"] == ["APP_ENV", "APP_KEY", "DB_PASSWORD", "MAIL_FROM"]
    assert "redacted_snippet" not in finding.evidence
    blob = repr(finding.to_dict())
    assert "hunter2hunter2" not in blob
    assert "sup3rs3cr3tkeyvalue" not in blob
    assert "rotate" in (finding.remediation or "").lower()


def test_dotenv_backup_copy_is_also_flagged():
    finding, _ = _one({"/.env.bak": _Resp(text=DOTENV_BODY)})
    assert finding.evidence["path"] == "/.env.bak"
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_DOTENV}"


def test_single_line_env_needs_a_recognisable_key():
    assert _scan({"/.env": _Resp(text="FOO=bar\n")})[0] == []
    findings, _ = _scan({"/.env": _Resp(text="DB_PASSWORD=x\n")})
    assert len(findings) == 1


def test_git_config_and_head_each_flagged_with_credentials_masked():
    findings, _ = _scan({
        "/.git/config": _Resp(text=GIT_CONFIG_BODY),
        "/.git/HEAD": _Resp(text=GIT_HEAD_BODY),
    })
    assert [f.category for f in findings] == [f"{CATEGORY_PREFIX}-{KIND_GIT}"] * 2
    assert {f.severity for f in findings} == {"high"}
    config = findings[0]
    assert "[core]" in config.evidence["verification"]
    assert "ghp_tok3nvalue" not in repr(config.to_dict())
    assert "ref:" in findings[1].evidence["verification"]


def test_git_head_accepts_detached_sha():
    finding, _ = _one({"/.git/HEAD": _Resp(text="a" * 39 + "1\n")})
    assert "detached" in finding.evidence["verification"]


def test_directory_listing_confirmed():
    finding, _ = _one({"/uploads/": _Resp(text=DIR_LISTING_BODY)})
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_DIRLISTING}"
    assert finding.severity == "medium"
    assert finding.evidence["url"] == f"{ORIGIN}/uploads/"
    assert "Indexes" in (finding.remediation or "")


def test_directory_listing_needs_a_parent_link():
    body = "<html><body><h1>Index of /uploads/</h1><p>nothing here</p></body></html>"
    assert _scan({"/uploads/": _Resp(text=body)})[0] == []


def test_prose_mentioning_index_of_is_not_a_listing():
    body = "<html><body><p>Our index of /uploads/ is private.</p></body></html>"
    assert _scan({"/uploads/": _Resp(text=body)})[0] == []


def test_phpinfo_confirmed():
    finding, _ = _one({"/phpinfo.php": _Resp(text=PHPINFO_BODY)})
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_PHPINFO}"
    assert finding.severity == "medium"
    assert "phpinfo" in finding.evidence["verification"]


def test_php_version_banner_alone_is_not_phpinfo():
    body = "<html><body><footer>Powered by PHP Version 8.3</footer></body></html>"
    assert _scan({"/phpinfo.php": _Resp(text=body)})[0] == []


def test_server_status_and_server_info_confirmed():
    findings, _ = _scan({
        "/server-status": _Resp(text=SERVER_STATUS_BODY),
        "/server-info": _Resp(text=SERVER_INFO_BODY),
    })
    assert [f.category for f in findings] == [f"{CATEGORY_PREFIX}-{KIND_SERVER_STATUS}"] * 2
    assert {f.severity for f in findings} == {"medium"}
    assert "mod_status" in findings[0].evidence["verification"]
    assert "mod_info" in findings[1].evidence["verification"]


def test_actuator_env_is_high_and_stores_only_source_names():
    finding, _ = _one({
        "/actuator/env": _Resp(headers={"Content-Type": "application/json"},
                               text=ACTUATOR_ENV_BODY),
    })
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_ACTUATOR}"
    assert finding.severity == "high"
    assert finding.evidence["matched_keys"][0] == "systemEnvironment"
    blob = repr(finding.to_dict())
    assert "hunter2" not in blob and "s3cret" not in blob


def test_actuator_heapdump_is_critical_and_head_only():
    finding, http = _one({
        "/actuator/heapdump": _Resp(
            headers={"Content-Type": "application/octet-stream",
                     "Content-Length": "524288000"},
        ),
    })
    assert finding.severity == "critical"
    assert finding.evidence["method"] == "HEAD"
    assert ("HEAD", f"{ORIGIN}/actuator/heapdump") in http.calls
    assert ("GET", f"{ORIGIN}/actuator/heapdump") not in http.calls
    assert finding.evidence["content_length"] == 524288000


def test_small_octet_stream_is_not_a_heapdump():
    routes = {"/actuator/heapdump": _Resp(
        headers={"Content-Type": "application/octet-stream", "Content-Length": "120"},
    )}
    assert _scan(routes)[0] == []


def test_html_actuator_error_page_is_not_an_env_dump():
    assert _scan({"/actuator/env": _Resp(text=CATCH_ALL_HTML)})[0] == []


def test_openapi_json_and_swagger_ui_are_low():
    findings, _ = _scan({
        "/openapi.json": _Resp(headers={"Content-Type": "application/json"}, text=OPENAPI_BODY),
        "/swagger-ui/": _Resp(text=SWAGGER_UI_BODY),
    })
    assert {f.category for f in findings} == {f"{CATEGORY_PREFIX}-{KIND_SWAGGER}"}
    assert {f.severity for f in findings} == {"low"}
    kinds = {f.evidence["path"]: f.evidence["verification"] for f in findings}
    assert "openapi 3.0.3" in kinds["/openapi.json"]
    assert "Swagger UI" in kinds["/swagger-ui/"]


def test_swagger_json_yaml_contract_is_confirmed():
    finding, _ = _one({"/swagger.json": _Resp(text=SWAGGER2_YAML_BODY)})
    assert "swagger 2.0" in finding.evidence["verification"]


def test_ds_store_magic_bytes_confirmed():
    finding, _ = _one({"/.DS_Store": _Resp(
        headers={"Content-Type": "application/octet-stream"}, text=DS_STORE_BODY)})
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_DS_STORE}"
    assert finding.severity == "low"
    assert "Bud1" in finding.evidence["verification"]


def test_ds_store_without_magic_bytes_is_not_flagged():
    assert _scan({"/.DS_Store": _Resp(text="not a ds_store file")})[0] == []


def test_leaked_php_source_is_high_and_body_not_stored():
    finding, _ = _one({"/config.php~": _Resp(text=PHP_SOURCE_BODY)})
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_SOURCE_BACKUP}"
    assert finding.severity == "high"
    assert "<?php" in finding.evidence["verification"]
    assert "redacted_snippet" not in finding.evidence
    assert "hunter2hunter2" not in repr(finding.to_dict())


def test_backup_archive_confirmed_by_head():
    finding, http = _one({"/backup.zip": _Resp(
        headers={"Content-Type": "application/zip", "Content-Length": "40960000"})})
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_ARCHIVE}"
    assert finding.severity == "medium"
    # HEAD-only inference, so a weaker confidence than a parsed body.
    assert finding.confidence < 0.8
    assert ("GET", f"{ORIGIN}/backup.zip") not in http.calls


def test_rendered_html_page_at_backup_zip_is_not_an_archive():
    routes = {"/backup.zip": _Resp(headers={"Content-Type": "text/html"}, text=CATCH_ALL_HTML)}
    assert _scan(routes)[0] == []


# --- severity map -----------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/.env", "critical"),
        ("/actuator/heapdump", "critical"),
        ("/.git/config", "high"),
        ("/actuator/env", "high"),
        ("/config.php~", "high"),
        ("/phpinfo.php", "medium"),
        ("/server-status", "medium"),
        ("/uploads/", "medium"),
        ("/backup.zip", "medium"),
        ("/openapi.json", "low"),
        ("/.DS_Store", "low"),
    ],
)
def test_severity_by_probe(path, expected):
    probe = next(p for p in PROBES if p.path == path)
    assert severity_for(probe) == expected


# --- the soft-404 / catch-all guard -----------------------------------------


def test_catch_all_200_html_for_every_path_yields_nothing():
    """A site that answers 200 + its own HTML for everything, including the
    random baseline path: no probe may become a finding."""
    catch_all = _Resp(status_code=200, headers={"Content-Type": "text/html"}, text=CATCH_ALL_HTML)
    findings, http = _scan({}, default=catch_all)
    assert findings == []
    # The baseline was fetched first and recognised as a catch-all.
    assert http.calls[0][0] == "GET"


def test_soft_404_body_served_at_dotenv_is_discarded():
    """Even a 200 at /.env is dropped when the body is the origin's soft-404."""
    soft = _Resp(status_code=200, text=CATCH_ALL_HTML)
    assert _scan({"/.env": soft}, default=soft)[0] == []


def test_soft_404_guard_suppresses_a_body_that_would_otherwise_verify():
    """The guard's real job: an origin whose catch-all response *passes* a
    content verifier (here a gateway that returns its OpenAPI contract for
    every unknown path) must still produce nothing, because the probe bodies
    are the baseline body."""
    contract = _Resp(status_code=200, headers={"Content-Type": "application/json"},
                     text=OPENAPI_BODY)
    findings, http = _scan({}, default=contract)
    # Without the baseline guard, /swagger.json and /openapi.json would both
    # verify as exposed contracts.
    assert findings == []
    assert ("GET", f"{ORIGIN}/openapi.json") in http.calls


def test_real_dotenv_still_found_on_a_catch_all_origin():
    """The guard must not blind the scanner: a genuine .env on a catch-all
    origin is still reported, because its body is nothing like the baseline."""
    catch_all = _Resp(status_code=200, text=CATCH_ALL_HTML)
    finding, _ = _one({"/.env": _Resp(text=DOTENV_BODY)}, default=catch_all)
    assert finding.category == f"{CATEGORY_PREFIX}-{KIND_DOTENV}"
    ev = finding.evidence["baseline"]
    assert ev["catch_all_200"] is True
    assert ev["similarity_to_baseline"] < 0.9


def test_non_2xx_responses_are_never_findings():
    """A 403/401/404 that still carries the artefact's body is not exposure."""
    routes = {
        "/.env": _Resp(status_code=403, text=DOTENV_BODY),
        "/.git/config": _Resp(status_code=404, text=GIT_CONFIG_BODY),
        "/server-status": _Resp(status_code=401, text=SERVER_STATUS_BODY),
    }
    assert _scan(routes)[0] == []


def test_baseline_failure_does_not_stop_the_probes():
    """When the baseline request itself fails there is nothing to compare
    against, and content verification alone must still work."""

    class _BaselineFails(_FakeHttp):
        def request(self, method, url, headers=None, body=None):
            if "wily-exposure-baseline-" in url:
                raise RuntimeError("baseline refused")
            return super().request(method, url, headers, body)

    http = _BaselineFails({"/.git/HEAD": _Resp(text=GIT_HEAD_BODY)})
    findings = ExposureScanner(http_engine=http).run(ExposureTarget(ORIGIN))
    assert len(findings) == 1
    assert findings[0].evidence["baseline"]["error"] == "baseline refused"


def test_evidence_shape_is_complete():
    finding, _ = _one({"/.git/HEAD": _Resp(headers={"Content-Type": "text/plain",
                                                    "Content-Length": "23"},
                                           text=GIT_HEAD_BODY)})
    ev = finding.evidence
    assert ev["kind"] == KIND_GIT
    assert ev["method"] == "GET"
    assert ev["status_code"] == 200
    assert ev["content_type"] == "text/plain"
    assert ev["probes_attempted"] == len(PROBES)
    assert "exposed" in ev and "redaction_note" in ev
    assert finding.discovery_source == "scanner"
    assert finding.asset == f"{ORIGIN}/.git/HEAD"


def test_many_exposures_emit_one_finding_each():
    findings, _ = _scan({
        "/.env": _Resp(text=DOTENV_BODY),
        "/.git/config": _Resp(text=GIT_CONFIG_BODY),
        "/phpinfo.php": _Resp(text=PHPINFO_BODY),
        "/uploads/": _Resp(text=DIR_LISTING_BODY),
    })
    assert len(findings) == 4
    assert len({f.asset for f in findings}) == 4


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
    return [t for n, t in captured if n == "exposure_scan"]


@pytest.mark.asyncio
async def test_exposure_scan_runs_per_host_by_default(monkeypatch):
    targets = await _run_wiring(monkeypatch, [], "example.com")
    assert [t.origin for t in targets] == ["https://example.com"]


@pytest.mark.asyncio
async def test_exposure_scan_respects_discovered_port(monkeypatch):
    targets = await _run_wiring(monkeypatch, ["https://example.com:8443/api/v1"], "example.com")
    assert [t.origin for t in targets] == ["https://example.com:8443"]


@pytest.mark.asyncio
async def test_exposure_scan_runs_for_allow_local_targets(monkeypatch):
    targets = await _run_wiring(
        monkeypatch, ["http://127.0.0.1:8088/"], "127.0.0.1", allow_local=True
    )
    assert [t.origin for t in targets] == ["http://127.0.0.1:8088"]
