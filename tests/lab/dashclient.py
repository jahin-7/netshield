#!/usr/bin/env python3
"""Minimal dashboard API client for the lab tests (standard library only).

  dashclient.py URL JAR login NAME PASSWORD SECRET
  dashclient.py URL JAR req METHOD PATH [JSON] [--no-csrf] [--origin O]
  dashclient.py URL JAR upload PATH FILE [--no-csrf]
  dashclient.py URL JAR raw PATH            (no cookie: for unauthenticated checks)

Prints the HTTP status on the first line and the body after it.
"""
import base64, hashlib, hmac, http.cookiejar, json, struct, sys, time, urllib.error, urllib.request


def totp(secret, now=None):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    step = int((now or time.time()) // 30)
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def load(jar):
    try:
        return json.load(open(jar))
    except Exception:
        return {}


def send(url, method, path, body=None, headers=None):
    req = urllib.request.Request(url + path, data=body, method=method, headers=headers or {})
    try:
        r = urllib.request.urlopen(req, timeout=120)
        return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers
    except (urllib.error.URLError, ConnectionError) as e:  # e.g. the server closed an oversize upload early
        return 0, json.dumps({"error": str(e)}), {}


def main():
    url, jar, cmd, *a = sys.argv[1:]
    flags = [x for x in a if x.startswith("--")]
    a = [x for i, x in enumerate(a) if not x.startswith("--") and not (i and a[i - 1] == "--origin")]
    st = load(jar)
    if cmd == "login":
        name, pw, secret = a
        code, body, hdr = send(url, "POST", "/api/v1/auth/login", json.dumps({"name": name, "password": pw, "code": totp(secret)}).encode(), {"Content-Type": "application/json"})
        if code == 200:
            ck = hdr.get("Set-Cookie", "")
            st = {"cookie": ck.split(";")[0], "csrf": json.loads(body)["csrf"], "setcookie": ck}
            json.dump(st, open(jar, "w"))
        print(code); print(body)
        return
    if cmd == "raw":
        code, body, hdr = send(url, "GET", a[0])
        print(code); print(body)
        return
    h = {"Cookie": st.get("cookie", "")}
    if "--no-csrf" not in flags and st.get("csrf"):
        h["X-CSRF-Token"] = st["csrf"]
    if "--origin" in sys.argv:
        h["Origin"] = sys.argv[sys.argv.index("--origin") + 1]
    if cmd == "req":
        method, path, *rest = a
        body = rest[0].encode() if rest else None
        if body is not None:
            h["Content-Type"] = "application/json"
        code, out, _ = send(url, method, path, body, h)
    elif cmd == "upload":
        path, f = a
        h["Content-Type"] = "application/octet-stream"
        code, out, _ = send(url, "POST", path, open(f, "rb").read(), h)
    else:
        sys.exit("bad command")
    print(code); print(out)


main()
