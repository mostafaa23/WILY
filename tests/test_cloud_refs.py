"""Phase: multi-cloud storage reference parsing (core/cloud_refs.py).

``parse_cloud_ref`` is the router every multi-cloud deep check depends on: it
decides which provider a scraped reference belongs to, which concrete
bucket/container it names, and which host the scanner must address it on. All
pure string work - no network, no mocks needed.
"""

from wily.core.cloud_refs import (
    PROVIDER_ALIBABA_OSS,
    PROVIDER_AWS,
    PROVIDER_AZURE,
    PROVIDER_DO_SPACES,
    PROVIDER_GCP,
    PUBLIC_BUCKET_CATEGORY_PREFIXES,
    cloud_provider_for,
    parse_cloud_ref,
)

# --------------------------------------------------------------------- AWS


def test_aws_forms_still_route_to_the_s3_scanner():
    for ref in (
        "s3://backups-123/db.sql",
        "https://assets-prod.s3.amazonaws.com/app/config.json",
        "https://s3.eu-west-1.amazonaws.com/logs-bucket/key.txt",
    ):
        assert cloud_provider_for(ref) == PROVIDER_AWS


def test_aws_object_key_is_recovered_in_both_addressing_styles():
    assert parse_cloud_ref("s3://b/db.sql").object_key == "db.sql"
    assert (
        parse_cloud_ref("https://b.s3.amazonaws.com/app/config.json").object_key
        == "app/config.json"
    )
    # Path-style repeats the bucket as the first segment; it is not the key.
    assert (
        parse_cloud_ref("https://s3.eu-west-1.amazonaws.com/logs/key.txt").object_key
        == "key.txt"
    )


# --------------------------------------------------------------------- GCS


def test_gcs_three_forms_all_resolve_to_the_path_style_endpoint():
    for ref in (
        "gs://my-bkt/x.json",
        "https://storage.googleapis.com/my-bkt/x.json",
        "https://my-bkt.storage.googleapis.com/x.json",
    ):
        parsed = parse_cloud_ref(ref)
        assert parsed.provider == PROVIDER_GCP
        assert parsed.bucket == "my-bkt"
        assert parsed.object_key == "x.json"
        # The XML API serves every bucket path-style, dotted names included.
        assert parsed.endpoint_host == "storage.googleapis.com"
        assert parsed.asset == "gs://my-bkt"
        assert parsed.category_prefix == "gcs-bucket"


# ------------------------------------------------------------------- Azure


def test_azure_ref_splits_account_from_container():
    parsed = parse_cloud_ref("https://acct1.blob.core.windows.net/backup/db.bak")
    assert parsed.provider == PROVIDER_AZURE
    assert parsed.account == "acct1"
    assert parsed.bucket == "backup"  # the container
    assert parsed.object_key == "db.bak"
    assert parsed.endpoint_host == "acct1.blob.core.windows.net"
    assert parsed.asset == "azure://acct1/backup"


def test_azure_account_root_without_a_container_is_not_a_deep_target():
    assert parse_cloud_ref("https://acct1.blob.core.windows.net/") is None


# ---------------------------------------------------------- DO Spaces / OSS


def test_do_spaces_virtual_hosted_cdn_and_path_forms_agree():
    for ref in (
        "https://spacey.nyc3.digitaloceanspaces.com/k.zip",
        "https://spacey.nyc3.cdn.digitaloceanspaces.com/k.zip",
        "https://nyc3.digitaloceanspaces.com/spacey/k.zip",
    ):
        parsed = parse_cloud_ref(ref)
        assert parsed.provider == PROVIDER_DO_SPACES
        assert parsed.bucket == "spacey"
        assert parsed.region == "nyc3"
        assert parsed.object_key == "k.zip"
        # The CDN edge host is normalised back to the origin Space.
        assert parsed.endpoint_host == "spacey.nyc3.digitaloceanspaces.com"
        assert parsed.asset == "do-spaces://spacey"
        assert parsed.category_prefix == "do-spaces-bucket"


def test_alibaba_oss_forms_and_internal_endpoint_normalisation():
    for ref in (
        "https://ossb.oss-cn-hangzhou.aliyuncs.com/k",
        "https://oss-cn-hangzhou.aliyuncs.com/ossb/k",
        # The VPC-only "-internal" host is rewritten to the public endpoint.
        "https://ossb.oss-cn-hangzhou-internal.aliyuncs.com/k",
    ):
        parsed = parse_cloud_ref(ref)
        assert parsed.provider == PROVIDER_ALIBABA_OSS
        assert parsed.bucket == "ossb"
        assert parsed.region == "cn-hangzhou"
        assert parsed.endpoint_host == "ossb.oss-cn-hangzhou.aliyuncs.com"
        assert parsed.category_prefix == "oss-bucket"


def test_oss_uri_has_no_region_so_no_endpoint_is_guessed():
    parsed = parse_cloud_ref("oss://ossb/x")
    assert parsed.provider == PROVIDER_ALIBABA_OSS
    assert parsed.bucket == "ossb"
    # No region in the URI -> no host; the scanner skips it rather than
    # guessing which of Alibaba's regions to probe.
    assert parsed.endpoint_host is None


# ---------------------------------------------------------------- negatives


def test_non_storage_hosts_are_rejected():
    for ref in (
        "https://api-xyz.execute-api.us-east-1.amazonaws.com/prod/orders",
        "https://foo.mns.cn-hangzhou.aliyuncs.com/queues",
        "https://example.com/assets/logo.png",
        "just-a-bucket-name",
        "",
    ):
        assert parse_cloud_ref(ref) is None


def test_public_bucket_prefixes_cover_every_provider():
    # The risk-trigger layer matches on these, so a missing provider would
    # silently lose its write/permission follow-up.
    assert set(PUBLIC_BUCKET_CATEGORY_PREFIXES) == {
        "s3-bucket-public",
        "gcs-bucket-public",
        "azure-blob-public",
        "do-spaces-bucket-public",
        "oss-bucket-public",
    }
