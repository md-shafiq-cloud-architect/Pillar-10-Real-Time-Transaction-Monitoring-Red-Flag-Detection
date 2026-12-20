# Topic: FinCEN FIN-2024-A002 Illicit Fentanyl Precursor and CMLN Mirror Stablecoin Guard
# Keywords/Synonyms: FIN-2024-A002, illicit fentanyl, precursor chemicals, CMLN mirror trading, USDT cartel settlement
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-04-FinCEN-Illicit-CVC-Activity-Red-Flag-Detection
# Linked Notes: Subject-04 -> Notes [2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
DEFAULT_TABLE = "cvc-fentanyl-cmln-guard"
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
            KeySchema=[{"AttributeName": "flow_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "flow_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def screen_precursor_and_cmln_flow(flow_id, precursor_supplier_hit, cmln_mirror_pattern, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if not flow_id:
        raise ValueError("Flow ID is required")
    if precursor_supplier_hit or cmln_mirror_pattern:
        raise ValueError(f"FIN-2024-A002 Red Flag: Fentanyl precursor or CMLN mirror stablecoin pattern on {flow_id}")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_table(ddb, table_name)
    audit_id = str(uuid.uuid5(uuid.NAMESPACE_OID, flow_id))
    ddb.put_item(TableName=table_name, Item={"flow_id": {"S": flow_id}, "audit_id": {"S": audit_id}})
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
