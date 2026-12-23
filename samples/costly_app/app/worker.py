"""Made-up sample: summarizes uploaded documents. Contains deliberate mistakes."""
import json
import os
import time

import boto3
import requests
from openai import OpenAI

s3 = boto3.client("s3")
table = boto3.resource("dynamodb").Table("documents")
client = OpenAI()


def load_prompt():
    with open("prompts/summarize.txt", encoding="utf-8") as handle:
        return handle.read()


def summarize(text):
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": load_prompt()},
            {"role": "user", "content": text},
        ],
    )
    return response.choices[0].message.content


def notify(url, payload):
    while True:
        try:
            return requests.post(url, json=payload)
        except requests.RequestException:
            continue


def refine_until_good(text):
    draft = summarize(text)
    while "TODO" in draft:
        draft = summarize(draft)
    return draft


def handler(event, context):
    for record in event["Records"]:
        key = record["s3"]["object"]["key"]
        body = s3.get_object(Bucket=os.environ["BUCKET"], Key=key)["Body"].read().decode()
        summary = refine_until_good(body)
        s3.put_object(Bucket=os.environ["BUCKET"], Key=key + ".summary.json",
                      Body=json.dumps({"summary": summary}))


def report(document_ids):
    rows = []
    for document_id in document_ids:
        rows.append(table.get_item(Key={"id": document_id})["Item"])
    return rows


def wait_for_job(glue, job, run_id):
    for _ in range(60):
        state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
        if state in {"SUCCEEDED", "FAILED"}:
            return state
        time.sleep(30)
    raise TimeoutError(job)
