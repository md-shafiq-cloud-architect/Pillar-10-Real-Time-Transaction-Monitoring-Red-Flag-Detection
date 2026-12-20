# Topic: FinCEN FIN-2019-A003 Darknet Marketplace and Tor Overlay Wallet Cluster Blocker
# Keywords/Synonyms: Darknet marketplace, AlphaBay, Tor onion market, illicit cluster exposure, FIN-2019-A003
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-04-FinCEN-Illicit-CVC-Activity-Red-Flag-Detection
# Linked Notes: Subject-04 -> Notes [1, 2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
DARKNET_PREFIXES = ("bc1qalpha", "1darknet", "0xtorvendor", "4monerodark")
DEFAULT_TABLE = "cvc-darknet-cluster-audit"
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
            KeySchema=[{"AttributeName": "tx_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "tx_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def screen_darknet_exposure(counterparty_wallet, darknet_hop_distance, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if not counterparty_wallet or darknet_hop_distance < 0:
        raise ValueError("Invalid counterparty wallet or hop distance")
    if counterparty_wallet.lower().startswith(DARKNET_PREFIXES) or (0 < darknet_hop_distance <= 2):
        raise ValueError(f"FIN-2019-A003 Red Flag: Darknet marketplace exposure ({counterparty_wallet}, hops={darknet_hop_distance})")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_table(ddb, table_name)
    tx_id = str(uuid.uuid5(uuid.NAMESPACE_OID, counterparty_wallet))
    ddb.put_item(TableName=table_name, Item={"tx_id": {"S": tx_id}, "wallet": {"S": counterparty_wallet}})
    return {"status": "CLEARED", "tx_id": tx_id, "endpoint": SERVICE_ENDPOINT}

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
