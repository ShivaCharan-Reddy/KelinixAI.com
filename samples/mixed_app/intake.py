"""Made-up sample: a small appointment form. Contains deliberate problems."""
import pickle

import requests


def send_booking(url, booking):
    return requests.post(url, json=booking, verify=False, timeout=10)


def load_draft(path):
    with open(path, "rb") as handle:
        return pickle.load(handle)
