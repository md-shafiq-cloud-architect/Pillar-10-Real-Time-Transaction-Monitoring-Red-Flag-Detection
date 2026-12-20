# Topic: FinCEN FIN-2021-A004 Ransomware-as-a-Service (RaaS) Affiliate Split Payment Detector
# Keywords/Synonyms: RaaS affiliate split, 80/20 ransom split, developer payout, regular small transfers, FIN-2021-A004
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-03-FinCEN-Ransomware-Advisory-Red-Flag-Detection
# Linked Notes: Subject-03 -> Notes [1, 2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
DEFAULT_TOPIC = "fincen-raas-split-alerts"
SERVICE_ENDPOINT = "sns." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sns:CreateTopic", "sns:GetTopicAttributes", "sns:Publish", "sns:DeleteTopic", "sns:ListTopics"],
        "Resource": f"arn:aws:sns:*:{EXPECTED_ACCOUNT_ID}:fincen-*"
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

def detect_raas_revenue_split(total_inflow_usd, primary_out_usd, secondary_out_usd, sns_client=None, sts_client=None, topic_name=DEFAULT_TOPIC):
    verify_account_lock(sts_client)
    if total_inflow_usd <= 0 or primary_out_usd < 0 or secondary_out_usd < 0:
        raise ValueError("Invalid inflow or split outflow amounts")
    p_ratio = primary_out_usd / total_inflow_usd
    s_ratio = secondary_out_usd / total_inflow_usd
    if (0.75 <= p_ratio <= 0.85) and (0.15 <= s_ratio <= 0.25):
        raise ValueError(f"FIN-2021-A004 Red Flag: RaaS 80/20 affiliate split pattern ({p_ratio:.0%}/{s_ratio:.0%})")
    sns = sns_client or boto3.client("sns")
    topic_arn = ensure_topic(sns, topic_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{total_inflow_usd}:{primary_out_usd}"))
    sns.publish(TopicArn=topic_arn, Message=f"CLEARED:{token}")
    return {"status": "CLEARED", "token": token, "endpoint": SERVICE_ENDPOINT}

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
