"""
Remediation: Revoke unrestricted SSH (port 22) and RDP (port 3389) ingress rules.

Triggered when SecurityHub flags a security group with 0.0.0.0/0 or ::/0
open on port 22 or 3389.
"""
import logging

import boto3

logger = logging.getLogger(__name__)
ec2 = boto3.client("ec2")

RESTRICTED_PORTS = {22, 3389}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


def revoke_unrestricted_ssh(finding: dict) -> str:
    """Remove ingress rules allowing unrestricted SSH/RDP access."""
    sg_id = _extract_sg_id(finding)
    if not sg_id:
        raise ValueError("Could not extract security group ID from finding")

    response = ec2.describe_security_groups(GroupIds=[sg_id])
    sg = response["SecurityGroups"][0]

    rules_to_revoke = []
    for rule in sg.get("IpPermissions", []):
        from_port = rule.get("FromPort", 0)
        to_port = rule.get("ToPort", 65535)

        affected_ports = {
            p for p in RESTRICTED_PORTS
            if from_port <= p <= to_port
        }
        if not affected_ports:
            continue

        # Check for unrestricted IPv4
        open_ipv4 = [
            r for r in rule.get("IpRanges", [])
            if r.get("CidrIp") in OPEN_CIDRS
        ]
        # Check for unrestricted IPv6
        open_ipv6 = [
            r for r in rule.get("Ipv6Ranges", [])
            if r.get("CidrIpv6") in OPEN_CIDRS
        ]

        if open_ipv4 or open_ipv6:
            rules_to_revoke.append({
                **rule,
                "IpRanges": open_ipv4,
                "Ipv6Ranges": open_ipv6,
            })

    if not rules_to_revoke:
        logger.info("No unrestricted SSH/RDP rules found on %s (already remediated?)", sg_id)
        return f"No action needed on {sg_id}"

    ec2.revoke_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=rules_to_revoke,
    )

    revoked_ports = sorted({
        p for rule in rules_to_revoke
        for p in RESTRICTED_PORTS
        if rule.get("FromPort", 0) <= p <= rule.get("ToPort", 65535)
    })
    logger.info("Revoked unrestricted ports %s on security group %s", revoked_ports, sg_id)
    return f"Revoked unrestricted port(s) {revoked_ports} on {sg_id}"


def _extract_sg_id(finding: dict) -> str | None:
    for resource in finding.get("Resources", []):
        if resource.get("Type") == "AwsEc2SecurityGroup":
            details = resource.get("Details", {}).get("AwsEc2SecurityGroup", {})
            return details.get("GroupId") or resource.get("Id", "").split("/")[-1]
    return None
