# Tailscale: private remote access to the dashboard

Decision D-013. The dashboard listens on `127.0.0.1:8480` only (the daemon refuses any other address). Tailscale Serve is the only thing that publishes it, to your own devices, over WireGuard. You still sign in to the dashboard with its own account and a one-time code.

**Never:** Funnel, a router port forward, `--listen 0.0.0.0`, Tailscale SSH, an exit node, subnet routes. `docs/REMOTE_ACCESS_THREAT_MODEL.md` says why.

Nothing here has been run. Every step is yours, as root where `sudo` is shown. Rollback for each is at the end.

## 0. Packages (already installed, service off)

`tailscale` is installed and `tailscaled` is disabled. Check: `systemctl is-enabled tailscaled` prints `disabled`.

## 1. Account hardening (in the browser, before the server joins)

1. Sign in to <https://login.tailscale.com/admin> with an identity provider account that has **two-step verification turned on at the provider** (Google, Microsoft, Apple or GitHub). Tailscale has no password of its own; this is where MFA lives.
2. *Settings → Device management → Device approval:* **on**. A new device cannot join until you approve it.
3. *Settings → Keys:* leave the default key expiry (180 days) for your phones and PCs. Do **not** create reusable auth keys; this guide uses the browser login link, so no key is ever typed, stored or put in the repository.
4. *DNS:* enable MagicDNS and **HTTPS Certificates**. Note the privacy cost: the certificate for `netshield.<tailnet>.ts.net` is recorded in public Certificate Transparency logs, so the machine name and tailnet name become public. Nothing else does. Use a plain hostname; do not put your name in it.
5. *Access controls:* paste `deploy/tailscale/policy.hujson` with `OWNER_LOGIN` replaced by your login. Save. The built-in tests must pass. If the console accepts the file, the server can only be reached on ports 443 and 8443, and only by you.

## 2. Join the server (root)

```bash
sudo systemctl enable --now tailscaled
sudo tailscale up --hostname=netshield --advertise-tags=tag:netshield-server \
     --accept-dns=false --accept-routes=false --ssh=false
```

It prints a login URL. Open it on a device you trust, approve. `--accept-dns=false` matters: this machine runs NetShield's own resolver and Tailscale must not rewrite its DNS settings. In the console, **approve** the new device if device approval asks.

Check: `tailscale status` shows `netshield` with the tag; the device list shows key expiry "disabled" for it (tagged devices do not expire).

## 3. Publish the dashboard and ntfy to your devices only (root)

```bash
sudo tailscale serve --bg --https=443  http://127.0.0.1:8480    # dashboard
sudo tailscale serve --bg --https=8443 http://127.0.0.1:2586    # ntfy (self-hosted)
tailscale serve status
tailscale funnel status     # must say nothing is exposed
```

Both lines forward to loopback addresses. Leave `--cookie-secure` at its default (on): the dashboard is served over HTTPS here.

Let the NetShield service read the status for the Remote access page: `sudo -u netshield tailscale status >/dev/null && echo ok` must print `ok`. If it does not, `sudo tailscale set --operator=netshield`.

## 4. Join your devices

Install Tailscale on the Windows PC, MacBook and both Android phones; sign in with the same account; approve each in the console. Open `https://netshield.<tailnet>.ts.net` and sign in with your dashboard account and code. Install the ntfy app on the phones, subscribe to `https://netshield.<tailnet>.ts.net:8443` with your topic, and keep battery optimisation off for ntfy and Tailscale so Android does not stall the connection.

## 5. Prove it (the acceptance test)

Record the results in `docs/results/remote-access-test.md`.

1. **From mobile data**, Wi-Fi off, on a phone and (tethered) on the Windows PC: the dashboard loads, you can sign in, and a test push arrives.
2. **Not from the public internet:** from any device *not* on the tailnet, `https://netshield.<tailnet>.ts.net` must not load (the name does not resolve or the connection times out), and a port scan of your public address finds nothing for 443, 8443, 8480, 2586. The WR3000S has no port forward to this machine (check its admin page).
3. **A tailnet device you did not approve**, or a second Tailscale account: cannot reach the server (policy and device approval).
4. In the dashboard, *Remote access* shows every check green and your sign-ins with their tailnet addresses.

## Revocation

- **Lost phone or PC:** delete the device in the Tailscale console (it can no longer reach the server at all), then disable or re-enrol the dashboard account's code if the device held it.
- **Suspected account takeover:** in the console, *Users* → suspend the user, remove all devices, rotate the identity provider password and MFA; on the server, `sudo tailscale logout` and remove the Serve config, then rejoin.
- **Stop all remote access immediately:** `sudo tailscale serve reset` (the dashboard stays on loopback), or `sudo systemctl stop tailscaled`. Local access and forwarding are unaffected.

## Rollback of this document's steps

| Step | Undo |
|---|---|
| 3 | `sudo tailscale serve reset` |
| 2 | `sudo tailscale logout && sudo systemctl disable --now tailscaled`; delete the device in the console |
| 1 | restore the previous access policy from the console's history |
