"""The orchestrator's multi-cloud deep-storage pass (_run_cloud_bucket_scanners).

Makes sure the references discovery scrapes out of HTML/JS actually reach the
deep checks on a plain ``wily scan <domain>`` - the same way AWS S3 references
already do - and that the pass stays read-only, deduplicated, scope-aware and
AWS-free (AWS keeps going through the dedicated ``s3_bucket`` scanner).

Fully offline: the per-host engine factory is replaced with one that hands back
a scripted fake engine, so nothing touches the network.
"""

import asyncio
from dataclasses import dataclass, field

import wily.cli.commands.scan_all as scan_all
from wily.core.scope_manager import ScopeManager

_GCS_LIST = '<?xml version="1.0"?><ListBucketResult><Name>gcs-bkt</Name></ListBucketResult>'
_AZURE_LIST = (
    '<?xml version="1.0"?><EnumerationResults><Blobs><Blob><Name>db.bak</Name>'
    "</Blob></Blobs></EnumerationResults>"
)
_S3_LIST = '<?xml version="1.0"?><ListBucketResult><Name>spacey</Name></ListBucketResult>'


@dataclass
class _Resp:
    status_code: int
    text: str = ""
    headers: dict = field(default_factory=dict)


class _FakeEngine:
    """One scripted engine shared by every host; records what was requested."""

    def __init__(self, routes, calls):
        self.routes = routes
        self.calls = calls

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url))
        for pattern, resp in self.routes.items():
            if pattern in url:
                return resp
        return _Resp(403, "<Error><Code>AccessDenied</Code></Error>")


def _run(refs, routes, scope=None):
    findings: list = []
    scanned: set = set()
    stash: dict = {}
    calls: list = []
    hosts: list = []

    def fake_factory(allow_local, rate_limiter, timeout=10.0):
        def factory(host):
            hosts.append(host)
            return _FakeEngine(routes, calls)

        return factory

    original = scan_all._provider_engine_factory
    scan_all._provider_engine_factory = fake_factory
    try:
        asyncio.run(
            scan_all._run_cloud_bucket_scanners(
                all_findings=findings,
                scanned=scanned,
                cloud_scan_targets=stash,
                refs=tuple(refs),
                scope=scope,
                allow_local=False,
                rate_limiter=None,
            )
        )
    finally:
        scan_all._provider_engine_factory = original
    return findings, scanned, stash, calls, hosts


def test_discovered_gcs_reference_reaches_the_deep_checks():
    findings, scanned, stash, calls, hosts = _run(
        ["https://gcs-bkt.storage.googleapis.com/f.json"],
        {"storage.googleapis.com/gcs-bkt": _Resp(200, _GCS_LIST)},
    )
    # The reference carried an object key, so the object tier fires too.
    assert {f.category for f in findings} == {
        "gcs-bucket-public-listing",
        "gcs-bucket-public-object",
    }
    assert ("cloud_bucket", "gs://gcs-bkt") in scanned
    # Stashed for the (opt-in) write-permission follow-up, keyed by the asset.
    assert "gs://gcs-bkt" in stash
    assert all(m == "GET" for m, _ in calls)
    assert hosts == ["storage.googleapis.com"]


def test_discovered_azure_and_spaces_references_both_route():
    routes = {
        "/backup?restype=container&comp=list": _Resp(200, _AZURE_LIST),
        "spacey.nyc3.digitaloceanspaces.com/?acl": _Resp(403, "AccessDenied"),
        "spacey.nyc3.digitaloceanspaces.com/": _Resp(200, _S3_LIST),
    }
    findings, _scanned, _stash, calls, hosts = _run(
        [
            "https://acct1.blob.core.windows.net/backup/db.bak",
            "https://spacey.nyc3.digitaloceanspaces.com/k.zip",
        ],
        routes,
    )
    cats = {f.category for f in findings}
    assert "azure-blob-public-listing" in cats
    assert "do-spaces-bucket-public-listing" in cats
    # Each provider got its own scope-limited engine host.
    assert set(hosts) == {
        "acct1.blob.core.windows.net",
        "spacey.nyc3.digitaloceanspaces.com",
    }
    assert all(m == "GET" for m, _ in calls)


def test_aws_references_are_left_to_the_s3_scanner():
    findings, scanned, _stash, calls, _hosts = _run(
        ["https://data-bkt.s3.amazonaws.com/f.json", "s3://other-bkt/x"],
        {"amazonaws.com": _Resp(200, _S3_LIST)},
    )
    # Not double-scanned here - and no request was sent to AWS at all.
    assert findings == []
    assert scanned == set()
    assert calls == []


def test_the_same_bucket_is_only_scanned_once():
    # Two different URLs for one bucket (an object link and the bucket root).
    findings, _scanned, _stash, calls, _hosts = _run(
        [
            "https://storage.googleapis.com/gcs-bkt/a.json",
            "https://gcs-bkt.storage.googleapis.com/b.json",
            "gs://gcs-bkt",
        ],
        {"storage.googleapis.com/gcs-bkt": _Resp(200, _GCS_LIST)},
    )
    assert "gcs-bucket-public-listing" in {f.category for f in findings}
    # The listing GET fired once, not three times.
    listing_calls = [u for _m, u in calls if u.endswith("/gcs-bkt")]
    assert len(listing_calls) == 1


def test_an_out_of_scope_bucket_is_skipped():
    scope = ScopeManager("example.com", s3_buckets=("allowed-*",))
    findings, scanned, _stash, calls, _hosts = _run(
        ["gs://gcs-bkt/f.json"],
        {"storage.googleapis.com/gcs-bkt": _Resp(200, _GCS_LIST)},
        scope=scope,
    )
    assert findings == []
    assert scanned == set()
    assert calls == []


def test_the_write_inference_never_runs_on_an_automatic_pass():
    # A GCS bucket whose IAM policy grants a write role to allUsers: the public
    # IAM finding is reported, the critical write finding is NOT, because the
    # automatic pass always builds the scanner with confirm_writes=False.
    iam = (
        '{"bindings":[{"role":"roles/storage.objectAdmin",'
        '"members":["allUsers"]}]}'
    )
    findings, _scanned, _stash, _calls, _hosts = _run(
        ["gs://gcs-bkt"],
        {
            "/storage/v1/b/gcs-bkt/iam": _Resp(200, iam),
            "storage.googleapis.com/gcs-bkt": _Resp(200, _GCS_LIST),
        },
    )
    cats = {f.category for f in findings}
    assert "gcs-bucket-public-iam" in cats
    assert "gcs-bucket-public-writable" not in cats
