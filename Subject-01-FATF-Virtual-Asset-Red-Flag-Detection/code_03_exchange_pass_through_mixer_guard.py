# Topic: FATF Exchange Pass-Through and Rapid Private Wallet Withdrawal Guard
# Keywords/Synonyms: exchange mixer, pass-through laundering, rapid withdrawal, VASP hopping, FATF red flag
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-01-FATF-Virtual-Asset-Red-Flag-Detection
# Linked Notes: Subject-01 -> Notes [1]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MIN_HOLD_MINUTES = 15
DEFAULT_TOPIC = "fatf-pass-through-str-topic"
SERVICE_ENDPOINT = "sns." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sns:CreateTopic", "sns:GetTopicAttributes", "sns:Publish", "sns:DeleteTopic", "sns:ListTopics"],
        "Resource": f"arn:aws:sns:*:{EXPECTED_ACCOUNT_ID}:fatf-*"
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    try:
        account_id = client.get_caller_identity()["Account"]
    except ClientError as exc:
        raise PermissionError(f"STS validation error: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS account blocked: {account_id}")
    return account_id

def ensure_str_topic(sns_client, topic_name=DEFAULT_TOPIC):
    paginator = sns_client.get_paginator("list_topics")
    arns = [t["TopicArn"] for page in paginator.paginate() for t in page.get("Topics", [])]
    matched = [a for a in arns if a.endswith(f":{topic_name}")]
    topic_arn = matched[0] if matched else sns_client.create_topic(Name=topic_name)["TopicArn"]
    sns_client.get_topic_attributes(TopicArn=topic_arn)
    return topic_arn

def check_pass_through_behavior(hold_minutes, trade_count, dest_type, user_id, sns_client=None, sts_client=None, topic_name=DEFAULT_TOPIC):
    verify_account_lock(sts_client)
    if hold_minutes < 0 or trade_count < 0:
        raise ValueError("Negative hold duration or trade count rejected")
    if hold_minutes < MIN_HOLD_MINUTES and trade_count == 0 and dest_type in {"UNHOSTED_PRIVATE", "WEAK_VASP"}:
        raise ValueError(f"FATF Red Flag: Exchange used as pass-through mixer by {user_id}")
    sns = sns_client or boto3.client("sns")
    topic_arn = ensure_str_topic(sns, topic_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{user_id}:{hold_minutes}"))
    sns.publish(TopicArn=topic_arn, Message=f"CLEARED:{user_id}:{token}")
    return {"status": "CLEARED", "idempotency_token": token, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(sns_client=None, topic_name=DEFAULT_TOPIC):
    sns = sns_client or boto3.client("sns")
    paginator = sns.get_paginator("list_topics")
    for page in paginator.paginate():
        for item in page.get("Topics", []):
            if item["TopicArn"].endswith(f":{topic_name}"):
                sns.delete_topic(TopicArn=item["TopicArn"])
    return {"deleted_topic": topic_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_TOPIC} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
