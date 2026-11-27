#!/usr/bin/env python3
"""Forward one Wazuh alert to NetShield's endpoint receiver.

Wazuh runs this as:  custom-netshield <alert_file> <api_key> <hook_url>
where api_key is the shared secret from the <integration> block of ossec.conf.

The alert is signed with HMAC-SHA256 over "<unix time>.<body>" so the receiver
can reject forgeries, tampering and replays. The secret is never sent. A hook
URL that is not loopback must be https (so alert contents are not readable on
the network); plain http to another address is refused unless the marker file
/var/ossec/etc/netshield-allow-plain-http exists, which is for test setups only.
If /var/ossec/etc/netshield-ca.pem exists it is the only CA trusted for https.
"""
import hashlib
import hmac
import ipaddress
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

CA_FILE = "/var/ossec/etc/netshield-ca.pem"
PLAIN_HTTP_MARKER = "/var/ossec/etc/netshield-allow-plain-http"


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def main(argv):
    if len(argv) < 4:
        print("usage: custom-netshield <alert_file> <api_key> <hook_url>", file=sys.stderr)
        return 2
    alert_file, secret, url = argv[1], argv[2], argv[3]
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        print("netshield: hook_url must be http(s)", file=sys.stderr)
        return 2
    if u.scheme == "http" and not is_loopback(u.hostname) and not os.path.exists(PLAIN_HTTP_MARKER):
        print("netshield: refusing plain http to a non-loopback address; use https", file=sys.stderr)
        return 2
    if len(secret) < 32:
        print("netshield: api_key (the shared secret) must be at least 32 characters", file=sys.stderr)
        return 2
    with open(alert_file, "rb") as f:
        body = f.read().strip()
    ts = str(int(time.time()))
    sig = "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "X-NetShield-Timestamp": ts,
        "X-NetShield-Signature": sig,
    })
    ctx = None
    if u.scheme == "https":
        ctx = ssl.create_default_context(cafile=CA_FILE if os.path.exists(CA_FILE) else None)
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            return 0 if 200 <= r.status < 300 else 1
    except urllib.error.HTTPError as e:
        print("netshield: receiver answered HTTP %d" % e.code, file=sys.stderr)
    except Exception as e:  # network, TLS, timeout
        print("netshield: could not deliver the alert: %s" % e, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
