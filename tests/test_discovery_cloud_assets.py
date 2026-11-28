"""Discovery surfaces off-endpoint assets the target references - object-storage
bucket URLs across all five supported providers (AWS S3, Google Cloud Storage,
Azure Blob, DigitalOcean Spaces, Alibaba Cloud OSS) and the target's own JS
bundles - so the cloud and secret / IAM-clue scanners run automatically on a
plain ``wily scan <domain>`` instead of only with ``--scope-bucket`` or a
traffic import. Each hit is tagged with its provider so the orchestrator can
route it to the matching deep check.

All offline: the reference regexes and ``_mine_text`` are pure, and
``_stage_js`` is exercised with a scripted ``_fetch_text`` (no network).
"""

import pytest

from wily.core.cloud_refs import parse_cloud_ref
from wily.core.scope_manager import ScopeManager, extract_bucket_name
from wily.recon.api_discovery import (
    ALIBABA_OSS_REFERENCE_RE,
    AZURE_BLOB_REFERENCE_RE,
    DO_SPACES_REFERENCE_RE,
    GCS_REFERENCE_RE,
    S3_REFERENCE_RE,
    ApiDiscoveryPipeline,
    DiscoveryConfig,
    DiscoveryReport,
)

HOST = "example.com"
TARGET = f"https://{HOST}"


def _pipeline():
    return ApiDiscoveryPipeline(DiscoveryConfig(target=TARGET, scope=ScopeManager(HOST)))


# -------------------------------------------------------------- the S3 regex


def test_s3_reference_regex_matches_the_three_forms_only():
    blob = (
        'a="https://assets-prod.s3.amazonaws.com/app/config.json";'
        'b="https://s3.eu-west-1.amazonaws.com/logs-bucket/key.txt";'
        "c='s3://backups-123/db.sql';"
        # NOT object storage - a non-S3 amazonaws host must be ignored:
        'd="https://api-xyz.execute-api.us-east-1.amazonaws.com/prod/orders";'
    )
    found = set(S3_REFERENCE_RE.findall(blob))
    # every match is parseable by the scanner's own bucket extractor
    buckets = {extract_bucket_name(r) for r in found}
    assert buckets == {"assets-prod", "logs-bucket", "backups-123"}
    assert not any("execute-api" in r for r in found)


# -------------------------------------------------------------- serialization


def test_to_json_includes_cloud_and_js_assets():
    r = DiscoveryReport(target=TARGET)
    r.cloud_assets.add("s3://b1/x")
    r.js_assets.add(f"{TARGET}/app.js")
    payload = r.to_json()
    assert payload["cloud_assets"] == ["s3://b1/x"]
    assert payload["js_assets"] == [f"{TARGET}/app.js"]


# ------------------------------------------------------------ _mine_text (pure)


def test_mine_text_collects_s3_refs_without_making_them_endpoints():
    p = _pipeline()
    report = DiscoveryReport(target=TARGET)
    text = 'fetch("/api/users"); var u="https://data-bkt.s3.amazonaws.com/f.json";'
    p._mine_text(text, TARGET, report, lambda raw, base: None, scan_chunks=False)

    # the bucket URL is collected as a cloud asset ...
    assert "https://data-bkt.s3.amazonaws.com/f.json" in report.cloud_assets
    # ... but an off-site bucket host is never recorded as an HTTP endpoint ...
    assert not any("amazonaws" in u for u in report.endpoints)
    # ... while the real same-site API path still becomes an endpoint.
    assert any(u.endswith("/api/users") for u in report.endpoints)


def test_mine_text_ignores_non_s3_amazonaws_hosts():
    p = _pipeline()
    report = DiscoveryReport(target=TARGET)
    text = 'x="https://abc.execute-api.us-east-1.amazonaws.com/prod/orders";'
    p._mine_text(text, TARGET, report, lambda raw, base: None, scan_chunks=False)
    assert report.cloud_assets == set()


# ------------------------------------------------------- _stage_js (end to end)


@pytest.mark.asyncio
async def test_stage_js_records_js_bundle_urls_and_their_s3_refs():
    p = _pipeline()
    report = DiscoveryReport(target=TARGET)

    homepage = '<html><head><script src="/static/app.js"></script></head></html>'
    bundle = 'fetch("/api/v1/me"); var b="https://leak-bkt.s3.amazonaws.com/secret.json";'

    async def fake_fetch(url):
        if url.rstrip("/") == TARGET:
            return homepage
        if url.endswith("/static/app.js"):
            return bundle
        return None

    p._fetch_text = fake_fetch
    await p._stage_js(report)

    # the JS bundle URL itself is kept (for secret/IAM scanning) ...
    assert any(u.endswith("/static/app.js") for u in report.js_assets)
    # ... and the S3 reference hidden inside the bundle was collected too.
    assert any("leak-bkt.s3.amazonaws.com" in c for c in report.cloud_assets)


# ------------------------------------------- the non-AWS provider regexes


def test_gcs_reference_regex_matches_all_three_forms():
    blob = (
        'a="https://storage.googleapis.com/pub-bkt/app/config.json";'
        'b="https://cdn-bkt.storage.googleapis.com/logo.png";'
        "c='gs://backups-123/db.sql';"
        # NOT GCS - another googleapis service must be ignored:
        'd="https://sheets.googleapis.com/v4/spreadsheets/abc";'
    )
    found = set(GCS_REFERENCE_RE.findall(blob))
    buckets = {parse_cloud_ref(r).bucket for r in found}
    assert buckets == {"pub-bkt", "cdn-bkt", "backups-123"}
    assert not any("sheets.googleapis.com" in r for r in found)


def test_azure_blob_reference_regex_requires_a_container():
    blob = (
        'a="https://acct1.blob.core.windows.net/backup/db.bak";'
        # An account root has no container to scan, so it is not a hit:
        'b="https://acct2.blob.core.windows.net/";'
        # A different Azure storage service must be ignored:
        'c="https://acct3.file.core.windows.net/share/x";'
    )
    found = set(AZURE_BLOB_REFERENCE_RE.findall(blob))
    assert found == {"https://acct1.blob.core.windows.net/backup/db.bak"}
    ref = parse_cloud_ref(found.pop())
    assert (ref.account, ref.bucket) == ("acct1", "backup")


def test_do_spaces_reference_regex_matches_origin_cdn_and_path_forms():
    blob = (
        'a="https://spacey.nyc3.digitaloceanspaces.com/k.zip";'
        'b="https://spacey.ams3.cdn.digitaloceanspaces.com/img.png";'
        'c="https://fra1.digitaloceanspaces.com/other-space/f.txt";'
    )
    found = set(DO_SPACES_REFERENCE_RE.findall(blob))
    parsed = {(parse_cloud_ref(r).bucket, parse_cloud_ref(r).region) for r in found}
    assert parsed == {("spacey", "nyc3"), ("spacey", "ams3"), ("other-space", "fra1")}


def test_alibaba_oss_reference_regex_matches_uri_and_host_forms():
    blob = (
        'a="https://ossb.oss-cn-hangzhou.aliyuncs.com/k";'
        'b="https://oss-eu-central-1.aliyuncs.com/other-bkt/f.txt";'
        "c='oss://plain-bkt/x';"
        # Another aliyuncs service must be ignored:
        'd="https://foo.mns.cn-hangzhou.aliyuncs.com/queues";'
    )
    found = set(ALIBABA_OSS_REFERENCE_RE.findall(blob))
    buckets = {parse_cloud_ref(r).bucket for r in found}
    assert buckets == {"ossb", "other-bkt", "plain-bkt"}
    assert not any("mns" in r for r in found)


# ------------------------------------------ _mine_text across all providers


def test_mine_text_collects_every_provider_and_tags_it():
    p = _pipeline()
    report = DiscoveryReport(target=TARGET)
    text = (
        'fetch("/api/users");'
        'var a="https://data-bkt.s3.amazonaws.com/f.json";'
        'var b="https://storage.googleapis.com/gcs-bkt/f.json";'
        'var c="https://acct1.blob.core.windows.net/backup/db.bak";'
        'var d="https://spacey.nyc3.digitaloceanspaces.com/k.zip";'
        'var e="https://ossb.oss-cn-hangzhou.aliyuncs.com/k";'
    )
    p._mine_text(text, TARGET, report, lambda raw, base: None, scan_chunks=False)

    # Every provider's reference is collected ...
    assert len(report.cloud_assets) == 5
    # ... and each one carries the provider that matched it.
    assert set(report.cloud_asset_providers.values()) == {
        "aws",
        "gcp",
        "azure",
        "digitalocean",
        "alibaba",
    }
    # ... none of the off-site storage hosts became an HTTP endpoint ...
    for host in (
        "amazonaws",
        "googleapis",
        "windows.net",
        "digitaloceanspaces",
        "aliyuncs",
    ):
        assert not any(host in u for u in report.endpoints)
    # ... while the real same-site API path still did.
    assert any(u.endswith("/api/users") for u in report.endpoints)


def test_cloud_asset_budget_is_shared_across_providers():
    # The cap that stopped a hostile page probing an unbounded list of AWS
    # buckets still applies now that five providers are scraped.
    cfg = DiscoveryConfig(target=TARGET, scope=ScopeManager(HOST), max_js_files=2)
    p = ApiDiscoveryPipeline(cfg)
    report = DiscoveryReport(target=TARGET)
    text = " ".join(
        f'u{i}="https://bkt{i}.storage.googleapis.com/f.json";' for i in range(10)
    )
    p._mine_text(text, TARGET, report, lambda raw, base: None, scan_chunks=False)
    assert len(report.cloud_assets) == 2


def test_to_json_includes_the_provider_map():
    r = DiscoveryReport(target=TARGET)
    r.cloud_assets.add("gs://b1/x")
    r.cloud_asset_providers["gs://b1/x"] = "gcp"
    payload = r.to_json()
    assert payload["cloud_assets"] == ["gs://b1/x"]
    assert payload["cloud_asset_providers"] == {"gs://b1/x": "gcp"}
