"""Multi-cloud storage scanners (AWS S3 / GCS / Azure Blob / DO Spaces / OSS).

Two scanners live here:

:class:`CloudStorageScanner` - *enumeration*. Given a candidate name from
``recon/cloud_enum.py`` it probes each provider's storage endpoint to decide
whether the bucket/account exists and is publicly open. Breadth, not depth.

:class:`CloudBucketScanner` - *deep analysis of one concrete reference*, the
non-AWS counterpart of the dedicated ``s3_bucket`` scanner:

* **GCS** - anonymous bucket listing (XML API ``ListBucketResult``),
  anonymous object read, and an anonymously-readable IAM policy, with
  ``allUsers`` differentiated from ``allAuthenticatedUsers``.
* **Azure Blob** - anonymous container listing
  (``?restype=container&comp=list``), anonymous blob read, and an
  anonymously-readable container ACL.
* **DigitalOcean Spaces / Alibaba OSS** - these speak the S3 REST API, so the
  listing/ACL/write-inference logic is **reused** from
  :class:`wily.scanners.s3_bucket.S3BucketScanner` with the endpoint host and
  the finding naming parameterized. No XML parsing is duplicated here.

Safety: every request is a GET. Write/delete capability is never exercised -
it is only *inferred* from a readable IAM policy / ACL, and that inference is
gated behind the same default-off confirmation the S3 scanner uses
(``confirm_writes`` / ``--confirm-s3-writes``). Asking for it without the flag
raises :class:`ScannerConfirmationError` rather than silently running, so the
critical-severity path can never be reached on an automatic scan. Evidence
snippets are passed through the shared secret masker before being stored.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from wily.core.cloud_refs import (
    PROVIDER_ALIBABA_OSS,
    PROVIDER_AZURE,
    PROVIDER_DO_SPACES,
    PROVIDER_GCP,
    S3_COMPATIBLE_PROVIDERS,
    CloudRef,
    parse_cloud_ref,
)
from wily.scanners.base import BaseScanner, Finding, ScannerConfirmationError
from wily.scanners.exposure_scan import mask_markup_snippet

# Default Azure blob container names to try on a resolving account. Small and
# high-signal; the orchestrator can pass a larger list.
DEFAULT_AZURE_CONTAINERS: tuple[str, ...] = (
    "backup", "backups", "data", "files", "public", "assets", "static",
    "media", "images", "uploads", "documents", "logs", "web", "$web", "temp",
)

_LIST_RESULT_MARKERS = ("<ListBucketResult", "<EnumerationResults")

# Azure account-existence reason markers (from the response, case-insensitive).
_AZURE_PROTECTED_MARKERS = ("server failed to authenticate the request",)
_AZURE_DISABLED_MARKERS = ("the specified account is disabled",)


EngineFactory = Callable[[str], "object"]


@dataclass
class CloudStorageTarget:
    name: str
    providers: tuple[str, ...] = ("aws", "azure", "gcp")
    azure_containers: tuple[str, ...] = DEFAULT_AZURE_CONTAINERS
    # An Azure-safe reduction of ``name`` (set by the orchestrator); when None
    # the scanner computes it itself.
    azure_account: str | None = None


class _PerHostEngineMixin:
    """Per-provider-host HTTP access, shared by both scanners in this module.

    Either an ``engine_factory(host) -> HttpEngine`` (what the orchestrator
    passes, so every provider host gets its own ScopeManager) or a single
    ``http_engine`` used for every host (what tests pass). One of them must be
    set to do any I/O; with neither, every request is a no-op returning None.
    """

    _factory: EngineFactory | None = None
    _http = None

    def _engine_for(self, host: str):
        if self._http is not None:
            return self._http
        if self._factory is not None:
            return self._factory(host)
        return None

    @staticmethod
    def _get(engine, url: str):
        """One read-only GET; a transport/scope failure is not a finding."""
        if engine is None:
            return None
        try:
            return engine.request(method="GET", url=url, headers={})
        except Exception:
            return None


class CloudStorageScanner(_PerHostEngineMixin, BaseScanner):
    name = "cloud_storage_enum"
    requires_tenant_pair = False
    requires_owned_infra = False

    def __init__(
        self,
        engine_factory: EngineFactory | None = None,
        http_engine=None,
    ) -> None:
        self._factory = engine_factory
        self._http = http_engine

    # -- AWS ---------------------------------------------------------------

    def _check_aws(self, name: str) -> list[Finding]:
        from wily.scanners.s3_bucket import s3_base_url, s3_host_for

        host = s3_host_for(name)
        base = s3_base_url(name)
        resp = self._get(self._engine_for(host), base if base.endswith("/") else base + "/")
        if resp is None:
            return []
        status = resp.status_code
        if status not in (200, 403):
            return []  # 404 / other -> does not exist
        access = "open" if status == 200 else "protected"
        severity = "high" if access == "open" else "low"
        return [
            Finding(
                asset=f"s3://{name}",
                category=f"cloud-storage-s3-{access}",
                severity=severity,
                confidence=0.9 if access == "open" else 0.7,
                discovery_source="scanner",
                evidence={
                    "provider": "aws",
                    "bucket": name,
                    "endpoint": base,
                    "status": status,
                    "access": access,
                    "discovered_via": "cloud_enum_mutation",
                    "note": (
                        "Bucket exists; the s3_bucket scanner performs the deep "
                        "ACL/listing/write analysis."
                    ),
                },
                remediation=(
                    "Confirm this bucket belongs to you; if public, enable S3 "
                    "Block Public Access and remove AllUsers grants."
                ),
            )
        ]

    # -- GCP ---------------------------------------------------------------

    def _check_gcp(self, name: str) -> list[Finding]:
        host = "storage.googleapis.com"
        resp = self._get(self._engine_for(host), f"https://{host}/{name}")
        if resp is None:
            return []
        status = resp.status_code
        if status not in (200, 403):
            return []
        access = "open" if status == 200 else "protected"
        severity = "high" if access == "open" else "low"
        return [
            Finding(
                asset=f"gs://{name}",
                category=f"cloud-storage-gcp-bucket-{access}",
                severity=severity,
                confidence=0.9 if access == "open" else 0.7,
                discovery_source="scanner",
                evidence={
                    "provider": "gcp",
                    "bucket": name,
                    "endpoint": f"https://{host}/{name}",
                    "status": status,
                    "access": access,
                    "discovered_via": "cloud_enum_mutation",
                },
                remediation=(
                    "If this GCS bucket is yours and not meant to be public, "
                    "remove the allUsers/allAuthenticatedUsers IAM bindings and "
                    "enable uniform bucket-level access with public access "
                    "prevention."
                ),
            )
        ]

    # -- Azure -------------------------------------------------------------

    def _check_azure(self, target: CloudStorageTarget) -> list[Finding]:
        from wily.recon.cloud_enum import azure_account_name

        account = target.azure_account or azure_account_name(target.name)
        if not account:
            return []
        host = f"{account}.blob.core.windows.net"
        engine = self._engine_for(host)
        # Account existence: the HttpEngine's DNS-safety step means a
        # non-existent account raises (returns None here) instead of connecting.
        acct_resp = self._get(engine, f"https://{host}/")
        if acct_resp is None:
            return []

        reason = (
            f"{getattr(acct_resp, 'text', '') or ''} "
            f"{' '.join(str(v) for v in getattr(acct_resp, 'headers', {}).values())}"
        ).lower()
        status = acct_resp.status_code

        # 404 with nothing else -> treat as non-existent.
        if status == 404 and not any(
            m in reason for m in _AZURE_PROTECTED_MARKERS + _AZURE_DISABLED_MARKERS
        ):
            return []
        if any(m in reason for m in _AZURE_DISABLED_MARKERS):
            return []  # disabled account - not actionable

        findings: list[Finding] = [
            Finding(
                asset=f"azure://{account}",
                category="cloud-storage-azure-account",
                severity="low",
                confidence=0.7,
                discovery_source="scanner",
                evidence={
                    "provider": "azure",
                    "account": account,
                    "endpoint": f"https://{host}/",
                    "status": status,
                    "access": "protected",
                    "discovered_via": "cloud_enum_mutation",
                    "note": "Storage account exists (DNS-resolving); probing containers.",
                },
                remediation=(
                    "Confirm this storage account is yours; review container "
                    "public-access settings and disable anonymous blob access "
                    "at the account level unless required."
                ),
            )
        ]

        # Open container brute: only a 200 with a listing body is public.
        for container in target.azure_containers:
            curl = f"https://{host}/{container}/?restype=container&comp=list"
            cresp = self._get(engine, curl)
            if cresp is None or cresp.status_code != 200:
                continue
            body = getattr(cresp, "text", "") or ""
            if not any(marker in body for marker in _LIST_RESULT_MARKERS):
                continue
            findings.append(
                Finding(
                    asset=f"azure://{account}/{container}",
                    category="cloud-storage-azure-blob-open",
                    severity="high",
                    confidence=0.9,
                    discovery_source="scanner",
                    evidence={
                        "provider": "azure",
                        "account": account,
                        "container": container,
                        "endpoint": curl,
                        "status": cresp.status_code,
                        "access": "open",
                        "discovered_via": "cloud_enum_mutation",
                    },
                    remediation=(
                        "This blob container allows anonymous public listing. "
                        "Set the container's public access level to Private and "
                        "enable 'Allow Blob public access = Disabled' on the "
                        "storage account."
                    ),
                )
            )
        return findings

    # -- entrypoint --------------------------------------------------------

    def run(self, target: CloudStorageTarget) -> list[Finding]:
        findings: list[Finding] = []
        if "aws" in target.providers:
            findings += self._check_aws(target.name)
        if "gcp" in target.providers:
            findings += self._check_gcp(target.name)
        if "azure" in target.providers:
            findings += self._check_azure(target)
        return findings


# ---------------------------------------------------------------------------
# Deep analysis of one concrete, non-AWS storage reference
# ---------------------------------------------------------------------------

# How much of a listing / policy / ACL body is kept as evidence (matches the
# S3 scanner's own budget).
_EVIDENCE_SNIPPET_LEN = 400

_GCS_LIST_RESULT_RE = re.compile(r"<ListBucketResult", re.IGNORECASE)
_AZURE_LIST_RESULT_RE = re.compile(r"<EnumerationResults", re.IGNORECASE)
_AZURE_ACL_RESULT_RE = re.compile(r"<SignedIdentifiers", re.IGNORECASE)
# A stored access policy's permission string; w/c/a grant writes, d deletes.
_AZURE_PERMISSION_RE = re.compile(r"<Permission>\s*([a-z]+)\s*</Permission>", re.IGNORECASE)
_AZURE_WRITE_PERMISSION_LETTERS = {"w": "write", "c": "create", "a": "add", "d": "delete"}

# GCS IAM members that mean "anyone" / "any Google account".
_GCS_ALL_USERS = "allUsers"
_GCS_AUTH_USERS = "allAuthenticatedUsers"
# IAM roles that let the grantee create, overwrite or delete objects. Matched
# case-insensitively against the role string in a public binding.
_GCS_WRITE_ROLES = (
    "roles/storage.objectCreator",
    "roles/storage.objectAdmin",
    "roles/storage.objectUser",
    "roles/storage.admin",
    "roles/storage.legacyBucketWriter",
    "roles/storage.legacyObjectOwner",
    "roles/storage.legacyBucketOwner",
    "roles/owner",
    "roles/editor",
)

_WRITE_GATE_MESSAGE = (
    "The storage write/write-ACP inference is opt-in: pass --confirm-s3-writes "
    "(confirm_writes=True) to enable it. It is never reachable on an automatic "
    "scan. No mutating request is sent even when enabled - writability is only "
    "inferred from an anonymously readable IAM policy / ACL."
)


@dataclass
class CloudBucketTarget:
    """One parsed, non-AWS object-storage reference to analyse deeply.

    ``check_writes`` is the caller *asking* for the write/write-ACP inference.
    It is honoured only when the scanner was built with ``confirm_writes=True``;
    otherwise :meth:`CloudBucketScanner.run` raises
    :class:`ScannerConfirmationError` instead of quietly running a
    critical-severity check nobody authorised.
    """

    ref: CloudRef
    check_writes: bool = False
    # Extra container names to try when an Azure reference names an account but
    # the container is unknown; normally the reference carries one.
    azure_containers: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_reference(
        cls, value: str, *, check_writes: bool = False
    ) -> CloudBucketTarget | None:
        """Build a target from a raw reference, or None if it is not a
        recognised non-AWS storage reference (AWS goes to ``s3_bucket``)."""
        ref = parse_cloud_ref(value)
        if ref is None or ref.provider not in (
            PROVIDER_GCP,
            PROVIDER_AZURE,
            PROVIDER_DO_SPACES,
            PROVIDER_ALIBABA_OSS,
        ):
            return None
        return cls(ref=ref, check_writes=check_writes)


class CloudBucketScanner(_PerHostEngineMixin, BaseScanner):
    """Deep, read-only analysis of a single GCS / Azure / Spaces / OSS bucket.

    DigitalOcean Spaces and Alibaba OSS are delegated to
    :class:`~wily.scanners.s3_bucket.S3BucketScanner` with a parameterized
    endpoint, so their listing, object-read, ACL and write-inference checks are
    literally the S3 ones - same XML parsing, same severity tiers, same
    ``confirm_writes`` gate.
    """

    name = "cloud_bucket"
    requires_tenant_pair = False
    # Read-only GETs against public provider endpoints; the write inference is
    # additionally gated by confirm_writes.
    requires_owned_infra = False

    def __init__(
        self,
        scope_manager=None,
        http_engine=None,
        engine_factory: EngineFactory | None = None,
        confirm_writes: bool = False,
    ) -> None:
        self.scope = scope_manager
        self._http = http_engine
        self._factory = engine_factory
        self._confirm_writes = confirm_writes

    @staticmethod
    def _snippet(body: str) -> str:
        """A length-capped, secret-masked snippet for the evidence dict."""
        return mask_markup_snippet(body, _EVIDENCE_SNIPPET_LEN)

    def run(self, target: CloudBucketTarget) -> list[Finding]:
        ref = target.ref
        # The one gate on the critical-severity write inference. Checked before
        # any request so an unauthorised request for it never reaches the
        # network at all.
        if target.check_writes and not self._confirm_writes:
            raise ScannerConfirmationError(_WRITE_GATE_MESSAGE)

        # Respect an explicitly configured bucket scope, exactly as the S3
        # scanner does: with no bucket scope set, read checks run.
        if (
            self.scope is not None
            and getattr(self.scope, "has_bucket_scope", False)
            and not self.scope.is_bucket_in_scope(ref.bucket)
        ):
            return []

        if ref.provider in S3_COMPATIBLE_PROVIDERS:
            return self._run_s3_compatible(ref)
        if ref.provider == PROVIDER_GCP:
            return self._deep_gcs(ref)
        if ref.provider == PROVIDER_AZURE:
            return self._deep_azure(ref, target.azure_containers)
        return []

    # -- S3-API-compatible providers (DO Spaces / Alibaba OSS) -------------

    def _run_s3_compatible(self, ref: CloudRef) -> list[Finding]:
        """Reuse the S3 scanner against ``ref``'s own endpoint host."""
        from wily.scanners.s3_bucket import S3BucketScanner, S3BucketTarget

        if not ref.endpoint_host:
            # An ``oss://bucket`` URI carries no region, so there is no host to
            # address the bucket on; guessing a region is not something a
            # scanner should do on a third party's behalf.
            return []
        engine = self._engine_for(ref.endpoint_host)
        if engine is None:
            return []
        s3_target = S3BucketTarget(
            bucket=ref.bucket,
            sample_object_key=ref.object_key,
            provider=ref.provider,
            endpoint_host=ref.endpoint_host,
        )
        scanner = S3BucketScanner(
            scope_manager=self.scope,
            http_engine=engine,
            confirm_writes=self._confirm_writes,
        )
        findings = scanner.run(s3_target)
        for f in findings:
            f.evidence.setdefault("endpoint_host", ref.endpoint_host)
            if ref.region:
                f.evidence.setdefault("region", ref.region)
        return findings

    # -- Google Cloud Storage ---------------------------------------------

    def _deep_gcs(self, ref: CloudRef) -> list[Finding]:
        host = ref.endpoint_host or "storage.googleapis.com"
        engine = self._engine_for(host)
        if engine is None:
            return []
        base = f"https://{host}/{ref.bucket}"
        findings: list[Finding] = []

        # --- Anonymous bucket listing (XML API) -> high --------------------
        list_resp = self._get(engine, base)
        body = (getattr(list_resp, "text", "") or "") if list_resp is not None else ""
        if (
            list_resp is not None
            and list_resp.status_code == 200
            and _GCS_LIST_RESULT_RE.search(body)
        ):
            findings.append(
                Finding(
                    asset=ref.asset,
                    category=f"{ref.category_prefix}-public-listing",
                    severity="high",
                    confidence=0.9,
                    discovery_source="scanner",
                    evidence={
                        "provider": PROVIDER_GCP,
                        "bucket": ref.bucket,
                        "endpoint": base,
                        "check": "anonymous_list",
                        "status": list_resp.status_code,
                        "response_snippet": self._snippet(body),
                    },
                    remediation=(
                        "Anonymous listing exposes every object name in this GCS "
                        "bucket. Remove the allUsers/allAuthenticatedUsers IAM "
                        "bindings, turn on uniform bucket-level access and enable "
                        "public access prevention on the bucket."
                    ),
                )
            )

        # --- Anonymous object read -> medium ------------------------------
        if ref.object_key:
            obj_url = f"{base}/{ref.object_key.lstrip('/')}"
            obj_resp = self._get(engine, obj_url)
            if obj_resp is not None and obj_resp.status_code == 200:
                findings.append(
                    Finding(
                        asset=f"{ref.asset}/{ref.object_key.lstrip('/')}",
                        category=f"{ref.category_prefix}-public-object",
                        severity="medium",
                        confidence=0.7,
                        discovery_source="scanner",
                        evidence={
                            "provider": PROVIDER_GCP,
                            "bucket": ref.bucket,
                            "object_key": ref.object_key,
                            "endpoint": obj_url,
                            "check": "anonymous_object_read",
                            "status": obj_resp.status_code,
                            "note": (
                                "The object is readable without credentials. "
                                "Severity is medium rather than high because a "
                                "referenced asset may be intentionally public - "
                                "confirm whether this object should be."
                            ),
                        },
                        remediation=(
                            "If this object is not meant to be world-readable, "
                            "remove the public IAM binding / object ACL and serve "
                            "it through a signed URL or an authenticated backend."
                        ),
                    )
                )

        # --- Anonymously readable IAM policy -> medium (+ gated write) -----
        iam_url = f"https://{host}/storage/v1/b/{ref.bucket}/iam"
        iam_resp = self._get(engine, iam_url)
        if iam_resp is None or iam_resp.status_code != 200:
            return findings
        iam_body = getattr(iam_resp, "text", "") or ""
        public_roles, write_roles = _gcs_public_bindings(iam_body)
        if not public_roles:
            return findings

        findings.append(
            Finding(
                asset=ref.asset,
                category=f"{ref.category_prefix}-public-iam",
                severity="medium",
                confidence=0.8,
                discovery_source="scanner",
                evidence={
                    "provider": PROVIDER_GCP,
                    "bucket": ref.bucket,
                    "endpoint": iam_url,
                    "check": "anonymous_iam_read",
                    "status": iam_resp.status_code,
                    "grants_all_users": any(m == _GCS_ALL_USERS for _r, m in public_roles),
                    "grants_authenticated_users": any(
                        m == _GCS_AUTH_USERS for _r, m in public_roles
                    ),
                    "public_roles": sorted({r for r, _m in public_roles}),
                    "response_snippet": self._snippet(iam_body),
                },
                remediation=(
                    "The bucket's IAM policy is readable without credentials and "
                    "grants a public member. Remove the allUsers / "
                    "allAuthenticatedUsers bindings and enable public access "
                    "prevention; do not rely on the policy being secret."
                ),
            )
        )

        # Write capability: inferred from the public bindings only - no mutating
        # request is ever sent, and reporting it is opt-in.
        if self._confirm_writes and write_roles:
            findings.append(
                Finding(
                    asset=ref.asset,
                    category=f"{ref.category_prefix}-public-writable",
                    severity="critical",
                    confidence=0.75,
                    discovery_source="scanner",
                    evidence={
                        "provider": PROVIDER_GCP,
                        "bucket": ref.bucket,
                        "check": "write_permission_inferred_from_iam",
                        "inferred_write_roles": sorted(write_roles),
                        "note": (
                            "Writability inferred from a write-capable IAM role "
                            "bound to allUsers/allAuthenticatedUsers. NO upload "
                            "or delete was sent - this is a read-derived "
                            "permission check only."
                        ),
                        "response_snippet": self._snippet(iam_body),
                    },
                    remediation=(
                        "A public member holds a write-capable role: anyone can "
                        "upload, overwrite or delete objects (defacement / "
                        "malware hosting / data destruction). Remove the binding "
                        "immediately and enable public access prevention."
                    ),
                )
            )
        return findings

    # -- Azure Blob Storage ------------------------------------------------

    def _deep_azure(
        self, ref: CloudRef, extra_containers: tuple[str, ...] = ()
    ) -> list[Finding]:
        account = ref.account
        host = ref.endpoint_host or (f"{account}.blob.core.windows.net" if account else "")
        if not account or not host:
            return []
        engine = self._engine_for(host)
        if engine is None:
            return []
        containers = (ref.bucket, *(c for c in extra_containers if c != ref.bucket))
        findings: list[Finding] = []
        for container in containers:
            findings += self._deep_azure_container(engine, ref, host, account, container)
        return findings

    def _deep_azure_container(
        self, engine, ref: CloudRef, host: str, account: str, container: str
    ) -> list[Finding]:
        asset = f"azure://{account}/{container}"
        cat = ref.category_prefix
        findings: list[Finding] = []

        # --- Anonymous container listing -> high ---------------------------
        list_url = f"https://{host}/{container}?restype=container&comp=list"
        list_resp = self._get(engine, list_url)
        body = (getattr(list_resp, "text", "") or "") if list_resp is not None else ""
        if (
            list_resp is not None
            and list_resp.status_code == 200
            and _AZURE_LIST_RESULT_RE.search(body)
        ):
            findings.append(
                Finding(
                    asset=asset,
                    category=f"{cat}-public-listing",
                    severity="high",
                    confidence=0.9,
                    discovery_source="scanner",
                    evidence={
                        "provider": PROVIDER_AZURE,
                        "account": account,
                        "container": container,
                        "endpoint": list_url,
                        "check": "anonymous_container_list",
                        "status": list_resp.status_code,
                        "response_snippet": self._snippet(body),
                    },
                    remediation=(
                        "This blob container allows anonymous listing, exposing "
                        "every blob name. Set the container's public access level "
                        "to Private and set 'Allow Blob anonymous access = "
                        "Disabled' on the storage account."
                    ),
                )
            )

        # --- Anonymous blob read -> medium --------------------------------
        if ref.object_key and container == ref.bucket:
            blob_url = f"https://{host}/{container}/{ref.object_key.lstrip('/')}"
            blob_resp = self._get(engine, blob_url)
            if blob_resp is not None and blob_resp.status_code == 200:
                findings.append(
                    Finding(
                        asset=f"{asset}/{ref.object_key.lstrip('/')}",
                        category=f"{cat}-public-object",
                        severity="medium",
                        confidence=0.7,
                        discovery_source="scanner",
                        evidence={
                            "provider": PROVIDER_AZURE,
                            "account": account,
                            "container": container,
                            "blob": ref.object_key,
                            "endpoint": blob_url,
                            "check": "anonymous_blob_read",
                            "status": blob_resp.status_code,
                            "note": (
                                "The blob is readable without credentials or a "
                                "SAS token. Severity is medium rather than high "
                                "because a referenced asset may be intentionally "
                                "public - confirm whether this blob should be."
                            ),
                        },
                        remediation=(
                            "If this blob is not meant to be world-readable, set "
                            "the container's public access level to Private and "
                            "hand out time-limited SAS URLs instead."
                        ),
                    )
                )

        # --- Anonymously readable container ACL -> medium (+ gated write) --
        acl_url = f"https://{host}/{container}?restype=container&comp=acl"
        acl_resp = self._get(engine, acl_url)
        if acl_resp is None or acl_resp.status_code != 200:
            return findings
        acl_body = getattr(acl_resp, "text", "") or ""
        if not _AZURE_ACL_RESULT_RE.search(acl_body):
            return findings
        public_access = _azure_public_access_level(acl_resp)
        findings.append(
            Finding(
                asset=asset,
                category=f"{cat}-public-acl",
                severity="medium",
                confidence=0.8,
                discovery_source="scanner",
                evidence={
                    "provider": PROVIDER_AZURE,
                    "account": account,
                    "container": container,
                    "endpoint": acl_url,
                    "check": "anonymous_acl_read",
                    "status": acl_resp.status_code,
                    "public_access_level": public_access,
                    "stored_access_policies": acl_body.lower().count("<signedidentifier>"),
                    "response_snippet": self._snippet(acl_body),
                },
                remediation=(
                    "The container's access policy is readable without "
                    "credentials, which leaks its stored access policies and "
                    "public-access level. Require authorization for the ACL "
                    "operation (never expose it anonymously) and set the "
                    "container to Private."
                ),
            )
        )

        if self._confirm_writes:
            write_perms = _azure_policy_write_permissions(acl_body)
            if write_perms:
                findings.append(
                    Finding(
                        asset=asset,
                        category=f"{cat}-public-writable",
                        severity="critical",
                        confidence=0.7,
                        discovery_source="scanner",
                        evidence={
                            "provider": PROVIDER_AZURE,
                            "account": account,
                            "container": container,
                            "check": "write_permission_inferred_from_acl",
                            "inferred_write_permissions": sorted(write_perms),
                            "public_access_level": public_access,
                            "note": (
                                "The anonymously readable container ACL exposes a "
                                "stored access policy granting write/create/add/"
                                "delete. Anyone who reads this ACL learns a policy "
                                "id that can be combined with a SAS to mutate the "
                                "container. NO upload or delete was sent - this is "
                                "a read-derived permission check only."
                            ),
                            "response_snippet": self._snippet(acl_body),
                        },
                        remediation=(
                            "Remove the write-granting stored access policy (or "
                            "stop exposing the ACL anonymously): a leaked policy "
                            "id plus a SAS lets an attacker upload, overwrite or "
                            "delete blobs. Set the container to Private and "
                            "rotate the policy."
                        ),
                    )
                )
        return findings


# -- pure parsing helpers (unit-testable, no I/O) ------------------------------


def _gcs_public_bindings(iam_body: str) -> tuple[list[tuple[str, str]], set[str]]:
    """Public IAM bindings in a GCS policy, and which of them can write.

    Returns ``(public_roles, write_roles)`` where ``public_roles`` is a list of
    ``(role, member)`` pairs whose member is ``allUsers`` /
    ``allAuthenticatedUsers``, and ``write_roles`` is the subset of those roles
    that permit creating, overwriting or deleting objects. Never sends a
    request; a body that is not a JSON policy yields empty results.
    """
    try:
        policy = json.loads(iam_body or "")
    except (ValueError, TypeError):
        return [], set()
    if not isinstance(policy, dict):
        return [], set()
    public: list[tuple[str, str]] = []
    writable: set[str] = set()
    write_roles_lower = {r.lower() for r in _GCS_WRITE_ROLES}
    for binding in policy.get("bindings") or []:
        if not isinstance(binding, dict):
            continue
        role = str(binding.get("role") or "")
        members = binding.get("members") or []
        if not isinstance(members, list):
            continue
        for member in members:
            if member in (_GCS_ALL_USERS, _GCS_AUTH_USERS):
                public.append((role, member))
                if role.lower() in write_roles_lower:
                    writable.add(role)
    return public, writable


def _azure_public_access_level(response) -> str | None:
    """The container's anonymous-access level from the response headers
    (``container`` / ``blob``), or None when the header is absent."""
    headers = getattr(response, "headers", None) or {}
    for key, value in headers.items():
        if str(key).lower() == "x-ms-blob-public-access":
            return str(value) or None
    return None


def _azure_policy_write_permissions(acl_body: str) -> set[str]:
    """Write-type permissions granted by the container's stored access
    policies, decoded from the ``<Permission>`` letters (w/c/a/d). Never sends
    a request."""
    granted: set[str] = set()
    for match in _AZURE_PERMISSION_RE.finditer(acl_body or ""):
        for letter in match.group(1).lower():
            name = _AZURE_WRITE_PERMISSION_LETTERS.get(letter)
            if name:
                granted.add(name)
    return granted
