# Topic: FATF TBML Over-Shipping and Short-Shipping Weight/Quantity Discrepancy Guard
# Keywords/Synonyms: over-shipping, short-shipping, packing list mismatch, customs weight discrepancy, FATF TBML
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-02-Trade-Based-Money-Laundering-Risk-Indicators
# Linked Notes: Subject-02 -> Notes [1, 2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_WEIGHT_TOLERANCE_PCT = 5.0
DEFAULT_TOPIC = "tbml-shipping-weight-alerts"
SERVICE_ENDPOINT = "sns." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sns:CreateTopic", "sns:GetTopicAttributes", "sns:Publish", "sns:DeleteTopic", "sns:ListTopics"],
        "Resource": f"arn:aws:sns:*:{EXPECTED_ACCOUNT_ID}:tbml-*"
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

def ensure_topic(sns_client, topic_name=DEFAULT_TOPIC):
    paginator = sns_client.get_paginator("list_topics")
    arns = [t["TopicArn"] for page in paginator.paginate() for t in page.get("Topics", [])]
    matched = [a for a in arns if a.endswith(f":{topic_name}")]
    topic_arn = matched[0] if matched else sns_client.create_topic(Name=topic_name)["TopicArn"]
    sns_client.get_topic_attributes(TopicArn=topic_arn)
    return topic_arn

def check_shipment_weight_match(shipment_id, invoiced_kg, customs_measured_kg, sns_client=None, sts_client=None, topic_name=DEFAULT_TOPIC):
    verify_account_lock(sts_client)
    if invoiced_kg <= 0 or customs_measured_kg <= 0:
        raise ValueError("Invoiced and customs weights must be positive")
    diff_pct = abs((invoiced_kg - customs_measured_kg) / invoiced_kg) * 100.0
    if diff_pct > MAX_WEIGHT_TOLERANCE_PCT:
        raise ValueError(f"TBML Red Flag: Over/Short-shipping weight mismatch ({diff_pct:.2f}%) on {shipment_id}")
    sns = sns_client or boto3.client("sns")
    topic_arn = ensure_topic(sns, topic_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{shipment_id}:{invoiced_kg}"))
    sns.publish(TopicArn=topic_arn, Message=f"CLEARED:{shipment_id}:{token}")
    return {"status": "CLEARED", "diff_pct": round(diff_pct, 2), "endpoint": SERVICE_ENDPOINT}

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
