"""Made-up sample: a nightly report. Contains deliberate waste."""
import boto3
import pandas as pd


def late_orders(orders_csv, paid_file):
    orders = pd.read_csv(orders_csv)
    paid = [line.strip() for line in paid_file]
    late = []
    for _, row in orders.iterrows():
        if row["id"] not in paid:
            late.append(row["id"])
    return late


def upload(paths):
    for path in paths:
        s3 = boto3.client("s3")
        s3.upload_file(path, "demo-reports", path)


def regions(names):
    """Fine: each region needs its own client."""
    return [boto3.client("ec2", region_name=name) for name in names]


def known_codes(codes):
    """Fine: a set is built once."""
    allowed = set(codes)
    return [code for code in codes if code in allowed]
