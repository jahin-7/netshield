#!/usr/bin/env python3
"""Test-only: create a read-only Wazuh API user for NetShield.

usage: create-api-user.py USER PASSWORD
Uses the built-in agents_readonly role, so the account cannot change anything.
"""
import json
import ssl
import sys
import urllib.request

user, password = sys.argv[1:3]
ctx = ssl._create_unverified_context()  # inside the container, talking to itself
base = "https://127.0.0.1:55000"


def call(method, path, body=None, token=None, basic=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body else None)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if basic:
        import base64
        req.add_header("Authorization", "Basic " + base64.b64encode(basic.encode()).decode())
    return urllib.request.urlopen(req, context=ctx, timeout=20).read().decode()


tok = call("POST", "/security/user/authenticate?raw=true", basic="wazuh:wazuh")
uid = json.loads(call("POST", "/security/users", {"username": user, "password": password}, tok))["data"]["affected_items"][0]["id"]
roles = json.loads(call("GET", "/security/roles?search=agents_readonly", token=tok))["data"]["affected_items"]
rid = [r["id"] for r in roles if r["name"] == "agents_readonly"][0]
call("POST", f"/security/users/{uid}/roles?role_ids={rid}", token=tok)
print("created", user, "with role agents_readonly")
