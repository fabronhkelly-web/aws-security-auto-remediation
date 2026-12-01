"""Automatic remediation of three high-risk changes, triggered by EventBridge (CloudTrail API events).

  AuthorizeSecurityGroupIngress            -> revoke any 0.0.0.0/0 or ::/0 rule on SSH (22), RDP (3389) or all ports
  DeleteBucketPublicAccessBlock / PutBucketPolicy / PutBucketAcl -> turn S3 Block Public Access back on
  StopLogging (CloudTrail)                 -> start logging again

Every fix is written to DynamoDB (the evidence log) and emailed through SNS.
The fixes themselves (RevokeSecurityGroupIngress, PutBucketPublicAccessBlock, StartLogging) are NOT
in the EventBridge pattern, so the function can never trigger itself in a loop.

Scheduled watchdog (every 5 minutes): testing showed that when the account's ONLY trail is stopped,
the StopLogging event is recorded in CloudTrail Event history but is never delivered to EventBridge,
so the event-driven path never fires. The watchdog checks the trail directly, restarts it if needed,
and looks up who stopped it in Event history for the evidence record.
"""
import json
import os
import uuid
from datetime import datetime, timezone

import boto3

ec2 = boto3.client("ec2")
s3 = boto3.client("s3")
cloudtrail = boto3.client("cloudtrail")
sns = boto3.client("sns")
table = boto3.resource("dynamodb").Table(os.environ["TABLE"])
TOPIC_ARN = os.environ["TOPIC_ARN"]
TRAIL_NAME = os.environ.get("TRAIL_NAME", "")

RISKY_PORTS = {22, 3389}


def _is_risky(perm):
    if perm.get("IpProtocol") == "-1":  # all traffic
        return True
    start, end = perm.get("FromPort"), perm.get("ToPort")
    if start is None or end is None:
        return False
    return any(start <= port <= end for port in RISKY_PORTS)


def fix_security_group(detail):
    group_id = (detail.get("requestParameters") or {}).get("groupId")
    if not group_id:
        return "unknown", "no groupId in event - skipped"
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    revoked = []
    for perm in group.get("IpPermissions", []):
        if not _is_risky(perm):
            continue
        world_v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
        world_v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
        if not (world_v4 or world_v6):
            continue
        rule = {k: perm[k] for k in ("IpProtocol", "FromPort", "ToPort") if k in perm}
        if world_v4:
            rule["IpRanges"] = [{"CidrIp": "0.0.0.0/0"}]
        if world_v6:
            rule["Ipv6Ranges"] = [{"CidrIpv6": "::/0"}]
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[rule])
        revoked.append(f"{rule['IpProtocol']} {rule.get('FromPort', 'all')}-{rule.get('ToPort', 'all')} from the internet")
    action = "Revoked " + "; ".join(revoked) if revoked else "No internet-open SSH/RDP rule found - nothing to do"
    return group_id, action


def fix_bucket(detail):
    bucket = (detail.get("requestParameters") or {}).get("bucketName")
    if not bucket:
        return "unknown", "no bucketName in event - skipped"
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return bucket, "Re-enabled all four S3 Block Public Access settings"


def fix_trail(detail):
    name = (detail.get("requestParameters") or {}).get("name")
    if not name:
        return "unknown", "no trail name in event - skipped"
    cloudtrail.start_logging(Name=name)
    return name, "Restarted CloudTrail logging"


HANDLERS = {
    "AuthorizeSecurityGroupIngress": fix_security_group,
    "DeleteBucketPublicAccessBlock": fix_bucket,
    "PutBucketPolicy": fix_bucket,
    "PutBucketAcl": fix_bucket,
    "StopLogging": fix_trail,
}


def _record(event_name, resource, action, actor, source_ip, event_time, region):
    record = {
        "id": str(uuid.uuid4()),
        "remediatedAt": datetime.now(timezone.utc).isoformat(),
        "eventTime": event_time,
        "eventName": event_name,
        "resource": resource,
        "action": action,
        "actor": actor,
        "sourceIp": source_ip,
        "region": region,
    }
    table.put_item(Item=record)
    sns.publish(
        TopicArn=TOPIC_ARN,
        Subject=f"[AUTO-REMEDIATED] {event_name} on {resource}"[:100],
        Message=json.dumps(record, indent=2),
    )
    print(json.dumps(record))
    return record


def trail_watchdog(region):
    """Scheduled check: restart the trail if it is not logging, and find out who stopped it."""
    if not TRAIL_NAME:
        return {"status": "no trail configured"}
    if cloudtrail.get_trail_status(Name=TRAIL_NAME).get("IsLogging"):
        print(json.dumps({"watchdog": TRAIL_NAME, "isLogging": True}))
        return {"status": "ok"}

    actor, source_ip, event_time = "unknown", "", ""
    found = cloudtrail.lookup_events(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "StopLogging"}],
        MaxResults=1,
    ).get("Events", [])
    if found:
        ct = json.loads(found[0]["CloudTrailEvent"])
        identity = ct.get("userIdentity", {})
        actor = identity.get("arn", identity.get("type", "unknown"))
        source_ip = ct.get("sourceIPAddress", "")
        event_time = ct.get("eventTime", "")

    cloudtrail.start_logging(Name=TRAIL_NAME)
    record = _record(
        "StopLogging (found by scheduled watchdog)",
        TRAIL_NAME,
        "Restarted CloudTrail logging",
        actor,
        source_ip,
        event_time,
        region,
    )
    return {"status": "remediated", **record}


def handler(event, _context):
    if event.get("detail-type") == "Scheduled Event":
        return trail_watchdog(event.get("region", ""))

    detail = event.get("detail", {})
    event_name = detail.get("eventName", "")
    print(json.dumps({"received": event_name, "eventID": detail.get("eventID")}))

    if detail.get("errorCode"):
        print(f"Original call failed ({detail['errorCode']}) - nothing to remediate")
        return {"status": "skipped"}

    fixer = HANDLERS.get(event_name)
    if not fixer:
        return {"status": "ignored"}

    resource, action = fixer(detail)
    identity = detail.get("userIdentity", {})
    record = {
        "id": str(uuid.uuid4()),
        "remediatedAt": datetime.now(timezone.utc).isoformat(),
        "eventTime": detail.get("eventTime", ""),
        "eventName": event_name,
        "resource": resource,
        "action": action,
        "actor": identity.get("arn", identity.get("type", "unknown")),
        "sourceIp": detail.get("sourceIPAddress", ""),
        "region": event.get("region", ""),
    }
    table.put_item(Item=record)
    sns.publish(
        TopicArn=TOPIC_ARN,
        Subject=f"[AUTO-REMEDIATED] {event_name} on {resource}"[:100],
        Message=json.dumps(record, indent=2),
    )
    print(json.dumps(record))
    return {"status": "remediated", **record}
