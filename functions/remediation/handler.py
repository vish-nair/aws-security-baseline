"""
Auto-Remediation Handler

Triggered by EventBridge rules on SecurityHub findings.
Routes each finding to the appropriate remediation function.
"""
import json
import logging
import os

import boto3

from remediations.iam_key_quarantine import quarantine_iam_key
from remediations.s3_public_block import block_s3_public_access
from remediations.sg_revoke_ssh import revoke_unrestricted_ssh

logger = logging.getLogger()
logger.setLevel(logging.INFO)

sns = boto3.client("sns")
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


# Maps SecurityHub finding types to remediation functions
REMEDIATIONS = {
    # IAM - compromised keys
    "TTPs/Initial Access/UnauthorizedAccess:IAMUser-AnomalousBehavior": quarantine_iam_key,
    "Effects/Data Exfiltration/UnauthorizedAccess:IAMUser-MaliciousIPCaller.Custom": quarantine_iam_key,
    # S3 - public access
    "Software and Configuration Checks/AWS Security Best Practices/S3.2": block_s3_public_access,
    "Software and Configuration Checks/AWS Security Best Practices/S3.8": block_s3_public_access,
    # EC2 - unrestricted SSH/RDP
    "Software and Configuration Checks/AWS Security Best Practices/EC2.19": revoke_unrestricted_ssh,
    "Software and Configuration Checks/AWS Security Best Practices/EC2.21": revoke_unrestricted_ssh,
}


def handler(event: dict, context) -> dict:
    logger.info("Received event: %s", json.dumps(event))

    findings = event.get("detail", {}).get("findings", [])
    if not findings:
        logger.warning("No findings in event, skipping")
        return {"statusCode": 200, "remediated": 0}

    remediated = 0
    skipped = 0

    for finding in findings:
        finding_type = finding.get("Types", [None])[0]
        finding_id = finding.get("Id", "unknown")
        severity = finding.get("Severity", {}).get("Label", "UNKNOWN")
        title = finding.get("Title", "Unknown finding")

        logger.info("Processing finding %s | type=%s | severity=%s", finding_id, finding_type, severity)

        remediation_fn = REMEDIATIONS.get(finding_type)
        if not remediation_fn:
            logger.info("No remediation registered for type: %s", finding_type)
            skipped += 1
            continue

        try:
            result = remediation_fn(finding)
            logger.info("Remediation succeeded: %s", result)
            remediated += 1

            _notify(
                subject=f"[AUTO-REMEDIATED] {title}",
                message=(
                    f"Finding: {title}\n"
                    f"Severity: {severity}\n"
                    f"Type: {finding_type}\n"
                    f"Finding ID: {finding_id}\n"
                    f"Remediation: {result}\n"
                ),
            )

        except Exception as exc:
            logger.exception("Remediation failed for finding %s: %s", finding_id, exc)
            _notify(
                subject=f"[REMEDIATION FAILED] {title}",
                message=(
                    f"Finding: {title}\n"
                    f"Severity: {severity}\n"
                    f"Finding ID: {finding_id}\n"
                    f"Error: {exc}\n"
                    f"Manual action required.\n"
                ),
            )

    return {"statusCode": 200, "remediated": remediated, "skipped": skipped}


def _notify(subject: str, message: str) -> None:
    try:
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject[:100], Message=message)
    except Exception as exc:
        logger.error("Failed to publish SNS notification: %s", exc)
