"""Multi-cloud object-storage reference parsing (pure, no I/O).

``extract_bucket_name`` in :mod:`wily.core.scope_manager` understands AWS S3
references only. This module is its multi-cloud sibling: it recognises the
reference forms the other four providers Wily scans use, and normalises each
one into a :class:`CloudRef` carrying the provider, the bucket/container name,
the endpoint host to address it on, and any object key that came with the
reference.

Recognised forms
----------------
AWS S3 (delegated to ``extract_bucket_name``)
    ``s3://bucket/key``, ``bucket.s3[.-region].amazonaws.com``,
    ``s3[.-region].amazonaws.com/bucket``
Google Cloud Storage
    ``gs://bucket/key``, ``storage.googleapis.com/bucket/key``,
    ``bucket.storage.googleapis.com/key``
Azure Blob Storage
    ``account.blob.core.windows.net/container/blob``
DigitalOcean Spaces (S3-API compatible)
    ``bucket.region.digitaloceanspaces.com/key`` (and the ``.cdn.`` edge host),
    ``region.digitaloceanspaces.com/bucket/key``
Alibaba Cloud OSS (S3-API compatible)
    ``oss://bucket/key``, ``bucket.oss-region[-internal].aliyuncs.com/key``,
    ``oss-region.aliyuncs.com/bucket/key``

Nothing here touches the network: these are string helpers shared by discovery
(to tag a scraped reference with its provider) and by the cloud scanners (to
decide which deep check to run and against which host).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from wily.core.scope_manager import extract_bucket_name

__all__ = [
    "PROVIDER_ALIBABA_OSS",
    "PROVIDER_AWS",
    "PROVIDER_AZURE",
    "PROVIDER_DO_SPACES",
    "PROVIDER_GCP",
    "PUBLIC_BUCKET_CATEGORY_PREFIXES",
    "S3_COMPATIBLE_PROVIDERS",
    "CloudRef",
    "asset_scheme_for",
    "category_prefix_for",
    "cloud_provider_for",
    "parse_cloud_ref",
]

PROVIDER_AWS = "aws"
PROVIDER_GCP = "gcp"
PROVIDER_AZURE = "azure"
PROVIDER_DO_SPACES = "digitalocean"
PROVIDER_ALIBABA_OSS = "alibaba"

# Providers that speak the S3 REST API (same ListBucketResult / ?acl surface),
# so the deep S3 listing/ACL logic serves them with only the host swapped.
S3_COMPATIBLE_PROVIDERS = frozenset({PROVIDER_DO_SPACES, PROVIDER_ALIBABA_OSS})

_GCS_HOST = "storage.googleapis.com"
_AZURE_BLOB_SUFFIX = ".blob.core.windows.net"
_DO_SPACES_SUFFIX = ".digitaloceanspaces.com"
_ALIBABA_SUFFIX = ".aliyuncs.com"

# A bucket / container label: lowercase, 3-63 chars, no leading/trailing dash.
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.\-_]{1,61}[a-z0-9]$")

# The asset-URI scheme each provider's findings are keyed on.
_ASSET_SCHEME = {
    PROVIDER_AWS: "s3",
    PROVIDER_GCP: "gs",
    PROVIDER_AZURE: "azure",
    PROVIDER_DO_SPACES: "do-spaces",
    PROVIDER_ALIBABA_OSS: "oss",
}

# Finding-category prefix per provider. Every deep storage finding is named
# ``<prefix>-public-<what>`` (listing / object / acl / writable), so the five
# providers stay recognisable at a glance and share one severity vocabulary.
# ``s3-bucket`` is unchanged from before multi-cloud support, so existing AWS
# categories, triggers and reports keep working.
_CATEGORY_PREFIX = {
    PROVIDER_AWS: "s3-bucket",
    PROVIDER_GCP: "gcs-bucket",
    PROVIDER_AZURE: "azure-blob",
    PROVIDER_DO_SPACES: "do-spaces-bucket",
    PROVIDER_ALIBABA_OSS: "oss-bucket",
}

# What a "this storage is publicly exposed" finding looks like for any provider;
# the risk-trigger layer uses this to offer the write/permission follow-up on
# every provider instead of AWS alone.
PUBLIC_BUCKET_CATEGORY_PREFIXES: tuple[str, ...] = tuple(
    f"{prefix}-public" for prefix in sorted(_CATEGORY_PREFIX.values())
)


def asset_scheme_for(provider: str) -> str:
    """URI scheme used in finding assets for ``provider`` (``s3``, ``gs``...)."""
    return _ASSET_SCHEME.get(provider, provider)


def category_prefix_for(provider: str) -> str:
    """Finding-category prefix for ``provider`` (``s3-bucket``, ``gcs-bucket``...)."""
    return _CATEGORY_PREFIX.get(provider, f"{provider}-bucket")


@dataclass(frozen=True)
class CloudRef:
    """A normalised object-storage reference.

    ``bucket`` is the bucket name (the *container* name on Azure).
    ``endpoint_host`` is the host the deep scanner must address the bucket on -
    virtual-hosted where the provider requires it, path-style otherwise - and
    is ``None`` only for AWS, whose host is derived per-region by
    ``s3_host_for``.
    """

    provider: str
    bucket: str
    object_key: str | None = None
    region: str | None = None
    account: str | None = None  # Azure storage account owning the container
    endpoint_host: str | None = None

    @property
    def asset(self) -> str:
        """Stable finding asset id, e.g. ``gs://bkt`` or ``azure://acct/cnt``."""
        scheme = asset_scheme_for(self.provider)
        if self.provider == PROVIDER_AZURE and self.account:
            return f"{scheme}://{self.account}/{self.bucket}"
        return f"{scheme}://{self.bucket}"

    @property
    def category_prefix(self) -> str:
        """Finding-category prefix for this reference's provider."""
        return category_prefix_for(self.provider)


def _clean_name(value: str) -> str | None:
    name = (value or "").split("?", 1)[0].strip().strip("/").lower()
    return name if name and _NAME_RE.match(name) else None


def _split_host_path(value: str) -> tuple[str, str]:
    """``(host, path_without_leading_slash)`` for a URL or a bare host+path."""
    parsed = urlsplit(value if "://" in value else "//" + value)
    return (parsed.hostname or "").lower().rstrip("."), (parsed.path or "").lstrip("/")


def _uri_form(value: str, scheme: str, provider: str, host: str | None) -> CloudRef | None:
    """Parse a ``<scheme>://bucket/key`` URI (``gs://`` / ``oss://``)."""
    rest = value[len(scheme) + 3 :].lstrip("/")
    head, _, key = rest.partition("/")
    bucket = _clean_name(head)
    if not bucket:
        return None
    return CloudRef(
        provider=provider,
        bucket=bucket,
        object_key=key.split("?", 1)[0] or None,
        endpoint_host=host,
    )


def _aws_ref(value: str) -> CloudRef | None:
    bucket = extract_bucket_name(value)
    if not bucket:
        return None
    return CloudRef(provider=PROVIDER_AWS, bucket=bucket, object_key=_aws_key(value, bucket))


def _aws_key(value: str, bucket: str) -> str | None:
    """Object key carried by an S3 reference, if any."""
    v = value.strip()
    if v.lower().startswith("s3://"):
        _, _, rest = v[5:].lstrip("/").partition("/")
        return rest.split("?", 1)[0] or None
    _host, path = _split_host_path(v)
    if not path:
        return None
    path = path.split("?", 1)[0]
    # Path-style URLs repeat the bucket as the first segment; strip it.
    first, _, rest = path.partition("/")
    if first.lower() == bucket:
        return rest or None
    return path or None


def _gcs_ref(value: str) -> CloudRef | None:
    if value.lower().startswith("gs://"):
        return _uri_form(value, "gs", PROVIDER_GCP, _GCS_HOST)
    host, path = _split_host_path(value)
    if not host.endswith(_GCS_HOST):
        return None
    path = path.split("?", 1)[0]
    if host == _GCS_HOST:  # path-style: storage.googleapis.com/<bucket>/<key>
        head, _, key = path.partition("/")
        bucket = _clean_name(head)
    else:  # virtual-hosted: <bucket>.storage.googleapis.com/<key>
        bucket = _clean_name(host[: -len("." + _GCS_HOST)])
        key = path
    if not bucket:
        return None
    # The GCS XML API serves every bucket path-style, including dotted names,
    # so the deep check always addresses storage.googleapis.com/<bucket>.
    return CloudRef(
        provider=PROVIDER_GCP, bucket=bucket, object_key=key or None, endpoint_host=_GCS_HOST
    )


def _azure_ref(value: str) -> CloudRef | None:
    host, path = _split_host_path(value)
    if not host.endswith(_AZURE_BLOB_SUFFIX):
        return None
    account = _clean_name(host[: -len(_AZURE_BLOB_SUFFIX)])
    if not account:
        return None
    path = path.split("?", 1)[0]
    head, _, blob = path.partition("/")
    container = _clean_name(head)
    if not container:
        return None
    return CloudRef(
        provider=PROVIDER_AZURE,
        bucket=container,
        object_key=blob or None,
        account=account,
        endpoint_host=host,
    )


def _do_spaces_ref(value: str) -> CloudRef | None:
    host, path = _split_host_path(value)
    if not host.endswith(_DO_SPACES_SUFFIX):
        return None
    labels = host[: -len(_DO_SPACES_SUFFIX)].split(".")
    # The CDN edge host inserts a "cdn" label; the origin host is the same
    # bucket/region pair, so drop it and scan the origin.
    labels = [label for label in labels if label != "cdn"]
    if not labels:
        return None
    path = path.split("?", 1)[0]
    region = labels[-1]
    if len(labels) == 1:  # path-style: <region>.digitaloceanspaces.com/<bucket>
        head, _, key = path.partition("/")
        bucket = _clean_name(head)
    else:  # virtual-hosted: <bucket>.<region>.digitaloceanspaces.com/<key>
        bucket = _clean_name(".".join(labels[:-1]))
        key = path
    if not bucket or not region:
        return None
    return CloudRef(
        provider=PROVIDER_DO_SPACES,
        bucket=bucket,
        object_key=key or None,
        region=region,
        endpoint_host=f"{bucket}.{region}{_DO_SPACES_SUFFIX}",
    )


def _alibaba_ref(value: str) -> CloudRef | None:
    if value.lower().startswith("oss://"):
        # No region in an oss:// URI, so there is no host to address it on;
        # the scanner skips such a ref rather than guessing a region.
        return _uri_form(value, "oss", PROVIDER_ALIBABA_OSS, None)
    host, path = _split_host_path(value)
    if not host.endswith(_ALIBABA_SUFFIX):
        return None
    labels = host[: -len(_ALIBABA_SUFFIX)].split(".")
    oss_at = next(
        (i for i, label in enumerate(labels) if label == "oss" or label.startswith("oss-")),
        None,
    )
    if oss_at is None:
        return None  # another aliyuncs.com service, not OSS
    path = path.split("?", 1)[0]
    # "oss-cn-hangzhou" / "oss-cn-hangzhou-internal" -> region "cn-hangzhou".
    region = labels[oss_at].removeprefix("oss-").removesuffix("-internal") or None
    if oss_at == 0:  # path-style: oss-<region>.aliyuncs.com/<bucket>/<key>
        head, _, key = path.partition("/")
        bucket = _clean_name(head)
    else:  # virtual-hosted: <bucket>.oss-<region>.aliyuncs.com/<key>
        bucket = _clean_name(".".join(labels[:oss_at]))
        key = path
    if not bucket:
        return None
    # Normalise the "-internal" (VPC-only) endpoint to the public one: the
    # internal host is unreachable from outside Alibaba's network, and it is
    # the same bucket either way.
    endpoint_label = f"oss-{region}" if region else labels[oss_at]
    endpoint = f"{bucket}.{endpoint_label}{_ALIBABA_SUFFIX}"
    return CloudRef(
        provider=PROVIDER_ALIBABA_OSS,
        bucket=bucket,
        object_key=key or None,
        region=region,
        endpoint_host=endpoint,
    )


# Order matters only in that each parser is host-anchored and so mutually
# exclusive; AWS is tried first because it is the most common reference.
_PARSERS = (_aws_ref, _gcs_ref, _azure_ref, _do_spaces_ref, _alibaba_ref)


def parse_cloud_ref(value: str) -> CloudRef | None:
    """Normalise one object-storage reference, or ``None`` if unrecognised.

    A bare bucket *name* with no scheme or host is intentionally not accepted:
    it carries no provider, and the caller decides what to do with it (AWS
    callers use ``extract_bucket_name`` / the bare-name path as before).
    """
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v:
        return None
    for parser in _PARSERS:
        ref = parser(v)
        if ref is not None:
            return ref
    return None


def cloud_provider_for(value: str) -> str | None:
    """The provider a reference belongs to, or ``None`` if unrecognised."""
    ref = parse_cloud_ref(value)
    return ref.provider if ref else None
