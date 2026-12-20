# Topic: FATF New Account Income Mismatch and Immediate Drain Guard
# Keywords/Synonyms: new account spike, income mismatch, wealth discrepancy, money mule deposit, FATF red flag
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-01-FATF-Virtual-Asset-Red-Flag-Detection
# Linked Notes: Subject-01 -> Notes [1, 2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
NEW_ACCOUNT_MAX_DAYS = 30
INCOME_MULTIPLIER_LIMIT = 3.0
DEFAULT_TABLE = "fatf-income-mismatch-audit"
SERVICE_ENDPOINT = "dynamodb." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["dynamodb:CreateTable", "dynamodb:DescribeTable", "dynamodb:PutItem", "dynamodb:DeleteTable", "dynamodb:ListTables"],
        "Resource": f"arn:aws:dynamodb:*:{EXPECTED_ACCOUNT_ID}:table/fatf-*"
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    try:
        account_id = client.get_caller_identity()["Account"]
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS account blocked: {account_id}")
    return account_id

def ensure_audit_table(ddb_client, table_name=DEFAULT_TABLE):
    paginator = ddb_client.get_paginator("list_tables")
    tables = [t for page in paginator.paginate() for t in page.get("TableNames", [])]
    if table_name not in tables:
        ddb_client.create_table(
            TableName=table_name,
            KeySchema=[{"AttributeName": "case_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "case_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def validate_deposit_vs_profile(account_age_days, annual_income_usd, deposit_usd, withdraw_ratio, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if annual_income_usd <= 0 or deposit_usd <= 0 or not (0.0 <= withdraw_ratio <= 1.0):
        raise ValueError("Invalid customer income, deposit, or withdrawal ratio")
    if account_age_days <= NEW_ACCOUNT_MAX_DAYS and deposit_usd > (annual_income_usd * INCOME_MULTIPLIER_LIMIT) and withdraw_ratio >= 0.85:
        raise ValueError(f"FATF Red Flag: New account ({account_age_days}d) deposit ${deposit_usd} exceeds income profile")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_audit_table(ddb, table_name)
    case_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{account_age_days}:{deposit_usd}"))
    ddb.put_item(TableName=table_name, Item={"case_id": {"S": case_id}, "status": {"S": "CLEARED"}})
    return {"status": "CLEARED", "case_id": case_id, "endpoint": SERVICE_ENDPOINT}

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
