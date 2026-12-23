import os

DEBUG = os.environ.get("DEBUG") == "1"
app_settings = {}
app_settings["DEBUG"] = True
