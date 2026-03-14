"""
Remediation: Quarantine a compromised IAM access key.

Disables the key and attaches a deny-all policy to the user
so no further damage can be done while the incident is investigated.
"""
import logging

import boto3

logger = logging.getLogger(__name__)
iam = boto3.client("iam")


QUARANTINE_POLICY_NAME = "SecurityBaseline-Quarantine"
QUARANTINE_POLICY_DOCUMENT = """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAll",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*"
    }
  ]
}"""


def quarantine_iam_key(finding: dict) -> str:
    """Disable the compromised access key and quarantine the IAM user."""
    resources = finding.get("Resources", [])
    if not resources:
        raise ValueError("No resources in finding")

    # GuardDuty findings include the access key ID and user ARN in Resources
    access_key_id = None
    username = None

    for resource in resources:
        if resource.get("Type") == "AwsIamAccessKey":
            details = resource.get("Details", {}).get("AwsIamAccessKey", {})
            access_key_id = details.get("AccessKeyId") or resource.get("Id", "").split("/")[-1]
            username = details.get("PrincipalName")

    if not access_key_id:
        raise ValueError(f"Could not extract access key ID from finding resources: {resources}")

    actions_taken = []

    # 1. Disable the compromised key
    if username:
        iam.update_access_key(
            UserName=username,
            AccessKeyId=access_key_id,
            Status="Inactive",
        )
        logger.info("Disabled access key %s for user %s", access_key_id, username)
        actions_taken.append(f"Disabled key {access_key_id}")

        # 2. Attach a deny-all inline policy to prevent further damage
        try:
            iam.put_user_policy(
                UserName=username,
                PolicyName=QUARANTINE_POLICY_NAME,
                PolicyDocument=QUARANTINE_POLICY_DOCUMENT,
            )
            logger.info("Attached quarantine policy to user %s", username)
            actions_taken.append(f"Quarantined user {username}")
        except iam.exceptions.NoSuchEntityException:
            logger.warning("User %s not found, skipping quarantine policy", username)
    else:
        logger.warning("No username found, only disabling key %s", access_key_id)
        actions_taken.append(f"Disabled key {access_key_id} (user unknown)")

    return "; ".join(actions_taken)
