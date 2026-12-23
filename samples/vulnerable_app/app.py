"""Deliberately weak sample. Do not deploy."""
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.get("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


@app.post("/config")
def config():
    return yaml.load(request.data, Loader=yaml.Loader)


if __name__ == "__main__":
    app.run(debug=True)
