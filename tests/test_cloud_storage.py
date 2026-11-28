"""Phase: multi-cloud storage scanners (scanners/cloud_storage.py).

A scripted fake HTTP engine (keyed on request URL) drives every provider
offline - there is no real multi-cloud estate in the lab, so each provider's
responses are replayed from recorded shapes.

Two layers are covered:
  * ``CloudStorageScanner`` - shallow existence/openness enumeration across
    AWS / Azure / GCP.
  * ``CloudBucketScanner`` - the deep, read-only analysis of one concrete
    reference: GCS listing / object / IAM, Azure container listing / blob /
    ACL, and DigitalOcean Spaces + Alibaba OSS through the reused S3 logic.

Asserts detection-only (GET only on every path), the severity tiers, the
AllUsers-vs-AuthenticatedUsers differentiation, secret masking in evidence,
and that the critical write inference is unreachable without the default-off
``confirm_writes`` gate.
"""

import json
from dataclasses import dataclass, field

import pytest

from wily.core.scope_manager import ScopeManager
from wily.scanners.base import ScannerConfirmationError
from wily.scanners.cloud_storage import (
    CloudBucketScanner,
    CloudBucketTarget,
    CloudStorageScanner,
    CloudStorageTarget,
)

_AZURE_LIST = '<?xml version="1.0"?><EnumerationResults><Blobs><Blob><Name>x</Name></Blob></Blobs></EnumerationResults>'


@dataclass
class _Resp:
    status_code: int
    text: str = ""
    headers: dict = field(default_factory=dict)


class _FakeHttp:
    def __init__(self, routes, default=None):
        self.routes = routes
        self.default = default or _Resp(404, "<Error><Code>NoSuchKey</Code></Error>")
        self.calls = []

    def request(self, method, url, headers=None, body=None):
        self.calls.append((method, url))
        for pattern, resp in self.routes.items():
            if pattern in url:
                return resp
        return self.default


def _scanner(http):
    return CloudStorageScanner(http_engine=http)


def test_open_s3_bucket_detected():
    http = _FakeHttp({"victim.s3.amazonaws.com/": _Resp(200, "<ListBucketResult/>")})
    findings = _scanner(http).run(CloudStorageTarget(name="victim", providers=("aws",)))
    assert any(f.category == "cloud-storage-s3-open" for f in findings)
    assert all(m == "GET" for m, _ in http.calls)


def test_protected_s3_bucket_detected_as_low():
    http = _FakeHttp({"victim.s3.amazonaws.com/": _Resp(403, "<Error><Code>AccessDenied</Code></Error>")})
    findings = _scanner(http).run(CloudStorageTarget(name="victim", providers=("aws",)))
    f = next(f for f in findings if f.category == "cloud-storage-s3-protected")
    assert f.severity == "low"
    assert f.evidence["access"] == "protected"


def test_nonexistent_s3_bucket_yields_nothing():
    http = _FakeHttp({}, default=_Resp(404, "<Error><Code>NoSuchBucket</Code></Error>"))
    findings = _scanner(http).run(CloudStorageTarget(name="victim", providers=("aws",)))
    assert findings == []


def test_open_gcp_bucket_detected():
    http = _FakeHttp({"storage.googleapis.com/victim": _Resp(200, "<ListBucketResult/>")})
    findings = _scanner(http).run(CloudStorageTarget(name="victim", providers=("gcp",)))
    assert any(f.category == "cloud-storage-gcp-bucket-open" for f in findings)


def test_protected_gcp_bucket_detected():
    http = _FakeHttp({"storage.googleapis.com/victim": _Resp(403, "AccessDenied")})
    findings = _scanner(http).run(CloudStorageTarget(name="victim", providers=("gcp",)))
    assert any(f.category == "cloud-storage-gcp-bucket-protected" for f in findings)


def test_azure_open_container_detected():
    http = _FakeHttp({
        # account root exists (auth-required = exists), container 'backup' is open
        "victim.blob.core.windows.net/backup/?restype=container&comp=list": _Resp(200, _AZURE_LIST),
        "victim.blob.core.windows.net/": _Resp(
            400, "Value for one of the query parameters specified in the request URI is invalid"
        ),
    })
    findings = _scanner(http).run(
        CloudStorageTarget(name="victim", providers=("azure",), azure_containers=("backup",))
    )
    cats = {f.category for f in findings}
    assert "cloud-storage-azure-account" in cats
    assert "cloud-storage-azure-blob-open" in cats
    blob = next(f for f in findings if f.category == "cloud-storage-azure-blob-open")
    assert blob.evidence["container"] == "backup"


def test_azure_disabled_account_not_reported():
    http = _FakeHttp({
        "victim.blob.core.windows.net/": _Resp(409, "The specified account is disabled"),
    })
    findings = _scanner(http).run(CloudStorageTarget(name="victim", providers=("azure",)))
    assert findings == []


def test_azure_name_with_separators_is_reduced():
    # "ac-me" -> azure account "acme"; the probe must hit the reduced host.
    http = _FakeHttp({
        "acme.blob.core.windows.net/": _Resp(401, "Server failed to authenticate the request"),
    })
    findings = _scanner(http).run(CloudStorageTarget(name="ac-me", providers=("azure",)))
    assert any(f.category == "cloud-storage-azure-account" for f in findings)
    assert all("acme.blob.core.windows.net" in url for _, url in http.calls)


# ===========================================================================
# Deep multi-cloud analysis (CloudBucketScanner): GCS / Azure / Spaces / OSS
# ===========================================================================

_GCS_LIST = (
    '<?xml version="1.0"?><ListBucketResult><Name>pub-bkt</Name>'
    "<Contents><Key>db.sql</Key></Contents></ListBucketResult>"
)
_GCS_DENIED = (
    '<?xml version="1.0"?><Error><Code>AccessDenied</Code>'
    "<Message>Anonymous caller does not have storage.objects.list access.</Message></Error>"
)
_GCS_IAM_READ_ONLY = json.dumps(
    {
        "kind": "storage#policy",
        "bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}],
    }
)
_GCS_IAM_WRITABLE = json.dumps(
    {
        "kind": "storage#policy",
        "bindings": [
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
            {"role": "roles/storage.objectAdmin", "members": ["allAuthenticatedUsers"]},
        ],
    }
)

_AZURE_CONTAINER_LIST = (
    '<?xml version="1.0"?><EnumerationResults ContainerName="backup">'
    "<Blobs><Blob><Name>db.bak</Name></Blob></Blobs></EnumerationResults>"
)
_AZURE_ACL_READ_ONLY = (
    '<?xml version="1.0"?><SignedIdentifiers><SignedIdentifier><Id>ro</Id>'
    "<AccessPolicy><Permission>rl</Permission></AccessPolicy>"
    "</SignedIdentifier></SignedIdentifiers>"
)
_AZURE_ACL_WRITABLE = (
    '<?xml version="1.0"?><SignedIdentifiers><SignedIdentifier><Id>rw</Id>'
    "<AccessPolicy><Permission>racwdl</Permission></AccessPolicy>"
    "</SignedIdentifier></SignedIdentifiers>"
)

# DigitalOcean Spaces speaks the S3 API, so the bodies are S3 bodies.
_S3_LIST = '<?xml version="1.0"?><ListBucketResult><Name>spacey</Name></ListBucketResult>'
_ALL_USERS_ACL = (
    '<?xml version="1.0"?><AccessControlPolicy><AccessControlList><Grant>'
    '<Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>'
    "<Permission>READ</Permission></Grant>"
    "</AccessControlList></AccessControlPolicy>"
)
_ALL_USERS_WRITE_ACL = (
    '<?xml version="1.0"?><AccessControlPolicy><AccessControlList><Grant>'
    '<Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>'
    "<Permission>WRITE</Permission></Grant>"
    "</AccessControlList></AccessControlPolicy>"
)
_AUTH_USERS_ACL = (
    '<?xml version="1.0"?><AccessControlPolicy><AccessControlList><Grant>'
    '<Grantee><URI>http://acs.amazonaws.com/groups/global/AuthenticatedUsers</URI></Grantee>'
    "<Permission>READ</Permission></Grant>"
    "</AccessControlList></AccessControlPolicy>"
)
# Alibaba OSS reports a canned ACL instead of grantee URIs.
_OSS_PUBLIC_RW_ACL = (
    '<?xml version="1.0"?><AccessControlPolicy><AccessControlList>'
    "<Grant>public-read-write</Grant></AccessControlList></AccessControlPolicy>"
)


def _deep(http, confirm_writes=False):
    return CloudBucketScanner(http_engine=http, confirm_writes=confirm_writes)


def _target(ref, **kw):
    target = CloudBucketTarget.from_reference(ref, **kw)
    assert target is not None, f"{ref} was not recognised as a cloud reference"
    return target


def _cats(findings):
    return {f.category for f in findings}


# ------------------------------------------------------------------ GCS deep


def test_gcs_open_bucket_listing_is_high():
    http = _FakeHttp({"storage.googleapis.com/pub-bkt": _Resp(200, _GCS_LIST)})
    findings = _deep(http).run(_target("gs://pub-bkt"))
    listing = next(f for f in findings if f.category == "gcs-bucket-public-listing")
    assert listing.severity == "high"
    assert listing.asset == "gs://pub-bkt"
    assert listing.evidence["provider"] == "gcp"
    assert all(m == "GET" for m, _ in http.calls)


def test_gcs_protected_bucket_yields_nothing():
    http = _FakeHttp({}, default=_Resp(403, _GCS_DENIED))
    assert _deep(http).run(_target("gs://locked-bkt")) == []


def test_gcs_public_object_read_is_medium_not_high():
    # A referenced asset may be deliberately public, so the object tier sits a
    # notch below the listing tier.
    http = _FakeHttp(
        {
            "storage.googleapis.com/pub-bkt/x.json": _Resp(200, "{}"),
            "storage.googleapis.com/pub-bkt": _Resp(403, _GCS_DENIED),
        }
    )
    findings = _deep(http).run(_target("https://storage.googleapis.com/pub-bkt/x.json"))
    obj = next(f for f in findings if f.category == "gcs-bucket-public-object")
    assert obj.severity == "medium"
    assert obj.asset == "gs://pub-bkt/x.json"


def test_gcs_anonymous_iam_read_is_medium_and_names_the_public_member():
    http = _FakeHttp(
        {
            "/storage/v1/b/pub-bkt/iam": _Resp(200, _GCS_IAM_READ_ONLY),
            "storage.googleapis.com/pub-bkt": _Resp(403, _GCS_DENIED),
        }
    )
    findings = _deep(http).run(_target("gs://pub-bkt"))
    iam = next(f for f in findings if f.category == "gcs-bucket-public-iam")
    assert iam.severity == "medium"
    assert iam.evidence["grants_all_users"] is True
    assert iam.evidence["grants_authenticated_users"] is False
    assert iam.evidence["public_roles"] == ["roles/storage.objectViewer"]
    # Read-only roles must not produce the critical write finding.
    assert "gcs-bucket-public-writable" not in _cats(findings)


def test_gcs_write_role_is_critical_only_with_the_confirm_flag():
    routes = {
        "/storage/v1/b/pub-bkt/iam": _Resp(200, _GCS_IAM_WRITABLE),
        "storage.googleapis.com/pub-bkt": _Resp(403, _GCS_DENIED),
    }
    # Default (read-only) run: the public IAM policy is reported, the
    # write inference is not.
    default_findings = _deep(_FakeHttp(dict(routes))).run(_target("gs://pub-bkt"))
    assert "gcs-bucket-public-iam" in _cats(default_findings)
    assert "gcs-bucket-public-writable" not in _cats(default_findings)

    # Opted in: the same read-derived evidence now yields the critical finding.
    http = _FakeHttp(dict(routes))
    opted = _deep(http, confirm_writes=True).run(_target("gs://pub-bkt"))
    writable = next(f for f in opted if f.category == "gcs-bucket-public-writable")
    assert writable.severity == "critical"
    assert writable.evidence["inferred_write_roles"] == ["roles/storage.objectAdmin"]
    # Still read-only: no PUT/DELETE was sent to confirm it.
    assert all(m == "GET" for m, _ in http.calls)


# ---------------------------------------------------------------- Azure deep


def test_azure_public_container_listing_is_high():
    http = _FakeHttp(
        {
            "/backup?restype=container&comp=list": _Resp(200, _AZURE_CONTAINER_LIST),
        }
    )
    findings = _deep(http).run(_target("https://acct1.blob.core.windows.net/backup/db.bak"))
    listing = next(f for f in findings if f.category == "azure-blob-public-listing")
    assert listing.severity == "high"
    assert listing.asset == "azure://acct1/backup"
    assert listing.evidence["account"] == "acct1"
    assert listing.evidence["container"] == "backup"
    assert all(m == "GET" for m, _ in http.calls)


def test_azure_public_blob_read_is_medium():
    http = _FakeHttp({"/backup/db.bak": _Resp(200, "binary")})
    findings = _deep(http).run(_target("https://acct1.blob.core.windows.net/backup/db.bak"))
    blob = next(f for f in findings if f.category == "azure-blob-public-object")
    assert blob.severity == "medium"
    assert blob.asset == "azure://acct1/backup/db.bak"


def test_azure_anonymous_container_acl_is_medium_and_records_the_access_level():
    http = _FakeHttp(
        {
            "/backup?restype=container&comp=acl": _Resp(
                200, _AZURE_ACL_READ_ONLY, {"x-ms-blob-public-access": "container"}
            ),
        }
    )
    findings = _deep(http).run(_target("https://acct1.blob.core.windows.net/backup"))
    acl = next(f for f in findings if f.category == "azure-blob-public-acl")
    assert acl.severity == "medium"
    assert acl.evidence["public_access_level"] == "container"
    assert acl.evidence["stored_access_policies"] == 1
    assert "azure-blob-public-writable" not in _cats(findings)


def test_azure_write_granting_policy_is_critical_only_with_the_confirm_flag():
    routes = {
        "/backup?restype=container&comp=acl": _Resp(
            200, _AZURE_ACL_WRITABLE, {"x-ms-blob-public-access": "container"}
        ),
    }
    ref = "https://acct1.blob.core.windows.net/backup"
    default_findings = _deep(_FakeHttp(dict(routes))).run(_target(ref))
    assert "azure-blob-public-acl" in _cats(default_findings)
    assert "azure-blob-public-writable" not in _cats(default_findings)

    http = _FakeHttp(dict(routes))
    opted = _deep(http, confirm_writes=True).run(_target(ref))
    writable = next(f for f in opted if f.category == "azure-blob-public-writable")
    assert writable.severity == "critical"
    # "racwdl" -> add, create, delete, write (r and l are reads).
    assert writable.evidence["inferred_write_permissions"] == [
        "add",
        "create",
        "delete",
        "write",
    ]
    assert all(m == "GET" for m, _ in http.calls)


# -------------------------------------------- DigitalOcean Spaces (S3 reuse)


def test_do_spaces_anonymous_listing_reuses_the_s3_logic():
    http = _FakeHttp(
        {
            "spacey.nyc3.digitaloceanspaces.com/?acl": _Resp(403, "AccessDenied"),
            "spacey.nyc3.digitaloceanspaces.com/": _Resp(200, _S3_LIST),
        }
    )
    findings = _deep(http).run(
        _target("https://spacey.nyc3.digitaloceanspaces.com/k.zip")
    )
    listing = next(f for f in findings if f.category == "do-spaces-bucket-public-listing")
    assert listing.severity == "high"
    assert listing.asset == "do-spaces://spacey"
    assert listing.evidence["endpoint_host"] == "spacey.nyc3.digitaloceanspaces.com"
    assert listing.evidence["region"] == "nyc3"
    # Every request went to the Space's own host, never to amazonaws.com.
    assert all("digitaloceanspaces.com" in url for _m, url in http.calls)
    assert all(m == "GET" for m, _ in http.calls)


def test_do_spaces_acl_differentiates_all_users_from_authenticated_users():
    def _run(acl_body):
        http = _FakeHttp(
            {
                "spacey.nyc3.digitaloceanspaces.com/?acl": _Resp(200, acl_body),
                "spacey.nyc3.digitaloceanspaces.com/": _Resp(403, "AccessDenied"),
            }
        )
        findings = _deep(http).run(
            _target("https://spacey.nyc3.digitaloceanspaces.com/")
        )
        return next(f for f in findings if f.category == "do-spaces-bucket-public-acl")

    world = _run(_ALL_USERS_ACL)
    assert world.severity == "medium"
    assert world.evidence["grants_all_users"] is True
    assert world.evidence["grants_authenticated_users"] is False

    authed = _run(_AUTH_USERS_ACL)
    assert authed.evidence["grants_all_users"] is False
    assert authed.evidence["grants_authenticated_users"] is True


def test_do_spaces_write_grant_is_critical_only_with_the_confirm_flag():
    routes = {
        "spacey.nyc3.digitaloceanspaces.com/?acl": _Resp(200, _ALL_USERS_WRITE_ACL),
        "spacey.nyc3.digitaloceanspaces.com/": _Resp(403, "AccessDenied"),
    }
    ref = "https://spacey.nyc3.digitaloceanspaces.com/"
    default_findings = _deep(_FakeHttp(dict(routes))).run(_target(ref))
    assert "do-spaces-bucket-public-acl" in _cats(default_findings)
    assert "do-spaces-bucket-public-writable" not in _cats(default_findings)

    http = _FakeHttp(dict(routes))
    opted = _deep(http, confirm_writes=True).run(_target(ref))
    writable = next(
        f for f in opted if f.category == "do-spaces-bucket-public-writable"
    )
    assert writable.severity == "critical"
    assert "WRITE" in writable.evidence["inferred_write_grant"]
    assert all(m == "GET" for m, _ in http.calls)


# ----------------------------------------------- Alibaba Cloud OSS (S3 reuse)


def test_alibaba_oss_anonymous_listing_reuses_the_s3_logic():
    http = _FakeHttp(
        {
            "ossb.oss-cn-hangzhou.aliyuncs.com/?acl": _Resp(403, "AccessDenied"),
            "ossb.oss-cn-hangzhou.aliyuncs.com/": _Resp(200, _S3_LIST),
        }
    )
    findings = _deep(http).run(_target("https://ossb.oss-cn-hangzhou.aliyuncs.com/k"))
    listing = next(f for f in findings if f.category == "oss-bucket-public-listing")
    assert listing.severity == "high"
    assert listing.asset == "oss://ossb"
    assert listing.evidence["region"] == "cn-hangzhou"


def test_alibaba_oss_canned_public_read_write_acl_is_recognised():
    routes = {
        "ossb.oss-cn-hangzhou.aliyuncs.com/?acl": _Resp(200, _OSS_PUBLIC_RW_ACL),
        "ossb.oss-cn-hangzhou.aliyuncs.com/": _Resp(403, "AccessDenied"),
    }
    ref = "https://ossb.oss-cn-hangzhou.aliyuncs.com/"
    # OSS has no AllUsers grantee URI - the canned <Grant> element is the
    # public grant, and it must still be read as one.
    default_findings = _deep(_FakeHttp(dict(routes))).run(_target(ref))
    acl = next(f for f in default_findings if f.category == "oss-bucket-public-acl")
    assert acl.evidence["grants_canned_public_read"] is True
    assert acl.evidence["grants_all_users"] is False
    assert "oss-bucket-public-writable" not in _cats(default_findings)

    opted = _deep(_FakeHttp(dict(routes)), confirm_writes=True).run(_target(ref))
    writable = next(f for f in opted if f.category == "oss-bucket-public-writable")
    assert writable.severity == "critical"
    assert writable.evidence["inferred_write_grant"] == ["public-read-write"]


def test_oss_uri_without_a_region_is_skipped_rather_than_guessed():
    http = _FakeHttp({})
    assert _deep(http).run(_target("oss://ossb/x")) == []
    assert http.calls == []


# ---------------------------------------------------- the write gate + safety


def test_requesting_the_write_inference_without_the_flag_raises_before_any_request():
    http = _FakeHttp({})
    target = _target("gs://pub-bkt", check_writes=True)
    with pytest.raises(ScannerConfirmationError):
        _deep(http, confirm_writes=False).run(target)
    # The gate is evaluated before any I/O, so nothing was probed.
    assert http.calls == []


def test_requesting_the_write_inference_with_the_flag_is_allowed():
    http = _FakeHttp(
        {
            "/storage/v1/b/pub-bkt/iam": _Resp(200, _GCS_IAM_WRITABLE),
            "storage.googleapis.com/pub-bkt": _Resp(403, _GCS_DENIED),
        }
    )
    findings = _deep(http, confirm_writes=True).run(
        _target("gs://pub-bkt", check_writes=True)
    )
    assert "gcs-bucket-public-writable" in _cats(findings)


def test_aws_references_are_not_handled_here():
    # AWS keeps going through the deep s3_bucket scanner; this scanner must
    # refuse to build a target for it rather than double-scanning.
    assert CloudBucketTarget.from_reference("s3://bkt/key") is None
    assert CloudBucketTarget.from_reference("https://example.com/x.png") is None


def test_evidence_snippets_are_secret_masked():
    leaky = (
        '<?xml version="1.0"?><ListBucketResult><Name>pub-bkt</Name>'
        "<Contents><Key>env</Key></Contents>"
        "aws_secret_access_key=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"
        "</ListBucketResult>"
    )
    http = _FakeHttp({"storage.googleapis.com/pub-bkt": _Resp(200, leaky)})
    findings = _deep(http).run(_target("gs://pub-bkt"))
    snippet = findings[0].evidence["response_snippet"]
    assert "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY" not in snippet
    assert "<redacted>" in snippet


def test_bucket_scope_is_respected_when_configured():
    # With a bucket scope configured, a bucket outside it is never probed.
    scope = ScopeManager("example.com", s3_buckets=("allowed-*",))
    http = _FakeHttp({"storage.googleapis.com": _Resp(200, _GCS_LIST)})
    scanner = CloudBucketScanner(scope_manager=scope, http_engine=http)
    assert scanner.run(_target("gs://pub-bkt")) == []
    assert http.calls == []
    # An in-scope bucket still gets the deep checks.
    assert "gcs-bucket-public-listing" in _cats(scanner.run(_target("gs://allowed-bkt")))
