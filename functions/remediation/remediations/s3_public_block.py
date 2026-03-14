"""
Remediation: Enable S3 Block Public Access on a bucket.

Triggered when SecurityHub flags a bucket as publicly accessible.
"""
import logging

import boto3

logger = logging.getLogger(__name__)
s3 = boto3.client("s3")


def block_s3_public_access(finding: dict) -> str:
    """Enable all four S3 Block Public Access settings on the affected bucket."""
    bucket_name = _extract_bucket_name(finding)
    if not bucket_name:
        raise ValueError("Could not extract bucket name from finding")

    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    logger.info("Enabled Block Public Access on bucket: %s", bucket_name)
    return f"Enabled Block Public Access on s3://{bucket_name}"


def _extract_bucket_name(finding: dict) -> str | None:
    for resource in finding.get("Resources", []):
        if resource.get("Type") == "AwsS3Bucket":
            # Resource ID format: arn:aws:s3:::bucket-name
            arn = resource.get("Id", "")
            if arn.startswith("arn:aws:s3:::"):
                return arn.removeprefix("arn:aws:s3:::")
            details = resource.get("Details", {}).get("AwsS3Bucket", {})
            return details.get("Name")
    return None
