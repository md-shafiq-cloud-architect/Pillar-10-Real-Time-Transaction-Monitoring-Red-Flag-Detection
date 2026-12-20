# Topic: FinCEN FIN-2019-A003 Multi-Kiosk Smurfing and CTR/SAR Structuring Guard
# Keywords/Synonyms: multi-kiosk smurfing, structuring below $10,000, split ATM deposits, FIN-2019-A003
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-04-FinCEN-Illicit-CVC-Activity-Red-Flag-Detection
# Linked Notes: Subject-04 -> Notes [1, 2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
CTR_LIMIT_USD = 10000.0
DEFAULT_TABLE = "cvc-multi-kiosk-smurfing-guard"
SERVICE_ENDPOINT = "dynamodb." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["dynamodb:CreateTable", "dynamodb:DescribeTable", "dynamodb:PutItem", "dynamodb:DeleteTable", "dynamodb:ListTables"],
        "Resource": f"arn:aws:dynamodb:*:{EXPECTED_ACCOUNT_ID}:table/cvc-*"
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

def ensure_table(ddb_client, table_name=DEFAULT_TABLE):
    paginator = ddb_client.get_paginator("list_tables")
    tables = [t for page in paginator.paginate() for t in page.get("TableNames", [])]
    if table_name not in tables:
        ddb_client.create_table(
            TableName=table_name,
            KeySchema=[{"AttributeName": "user_ref", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "user_ref", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def detect_kiosk_structuring(user_ref, kiosk_deposits_24h, distinct_kiosks, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if not user_ref or not kiosk_deposits_24h or any(d <= 0 for d in kiosk_deposits_24h) or distinct_kiosks < 1:
        raise ValueError("Invalid user reference, deposit list, or kiosk count")
    total_usd = sum(kiosk_deposits_24h)
    if distinct_kiosks >= 2 and all(d < CTR_LIMIT_USD for d in kiosk_deposits_24h) and total_usd > CTR_LIMIT_USD:
        raise ValueError(f"FIN-2019-A003 Red Flag: Multi-kiosk structuring (${total_usd:.2f} across {distinct_kiosks} kiosks)")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_table(ddb, table_name)
    audit_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{user_ref}:{total_usd}"))
    ddb.put_item(TableName=table_name, Item={"user_ref": {"S": user_ref}, "audit_id": {"S": audit_id}})
    return {"status": "CLEARED", "audit_id": audit_id, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(ddb_client=None, table_name=DEFAULT_TABLE):
    ddb = ddb_client or boto3.client("dynamodb")
    try:
        ddb.describe_table(TableName=table_name)
        ddb.delete_table(TableName=table_name)
        ddb.get_waiter("table_not_exists").wait(TableName=table_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return {"deleted_table": table_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_TABLE} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
