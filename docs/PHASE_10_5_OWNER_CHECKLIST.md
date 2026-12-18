# Phase 10.5 owner checklist

Everything here is run by you, as root where `sudo` appears. Nothing was run by the code. Do the steps in order; stop and tell me if any check does not give the stated result. The "undo" column returns that step to how it was.

`tailscale`, `restic` and `ntfy` are already installed with their services disabled.

## A. Service account and directories

```bash
sudo useradd --system --home-dir /var/lib/netshield --shell /usr/sbin/nologin netshield
sudo install -d -m 700 -o netshield -g netshield /var/lib/netshield /var/backups/netshield
sudo install -d -m 750 -o root -g netshield /etc/netshield
```
Check: `id netshield` shows the account; `ls -ld /var/lib/netshield` shows `drwx------ netshield netshield`.
Undo: `sudo userdel netshield` and remove the three directories (they hold state).

## B. Binaries, web files, configuration

```bash
cd ~/netshield
make build            # or: go build -o bin/ ./cmd/... ; npm --prefix apps/dashboard run build
sudo install -m 755 bin/netshieldd bin/netshieldctl /usr/local/bin/
sudo install -d /usr/local/share/netshield && sudo cp -r apps/dashboard/dist /usr/local/share/netshield/dashboard
sudo install -m 640 -o root -g netshield deploy/systemd/netshield.env.example /etc/netshield/netshield.env
```
Copy the lab configurations you are keeping into `/etc/netshield/` as `gateway.json`, `response.json`, `scan.json`, `endpoint.json`, `ids.json`, `corr.json`, `dns.json`, `qos.json`, `diag.json`, `notify.json` and `backup.json` (mode 640, `root:netshield`), then edit paths. **Start with `notify.json` `"enabled": false` and finish step E first.**
Check: `sudo -u netshield netshieldd --version`.
Undo: remove the installed files.

## C. First dashboard account (you, once)

```bash
sudo -u netshield netshieldd --state-dir /var/lib/netshield --config /etc/netshield/gateway.json user add YOURNAME --role admin --generate
```
It prints a password once and a TOTP secret; put the secret in an authenticator app now.

## D. Backups

```bash
sudo bash -c 'umask 077; head -c 32 /dev/urandom | base64 > /etc/netshield/restic-password'
sudo chown netshield:netshield /etc/netshield/restic-password
sudo -u netshield restic init --repo /var/backups/netshield/repo --password-file /etc/netshield/restic-password
```
**Copy `/etc/netshield/restic-password` into your password manager now.** Without it the backups cannot be read, including after this machine is lost.
Second copy (weekly, to the MacBook): create a second repository there (`restic init` over SFTP or a local folder you sync), make a second, different password, store it in the password manager, and put `copy_repo` and `copy_password_file` in `backup.json`. Leave them empty to skip for now; the weekly copy unit then fails visibly instead of pretending.
Check (after step F installs the units): `sudo systemctl start netshield-backup && journalctl -u netshield-backup -n 5` shows no error; the dashboard Overview shows Backups ok. Before step F you can try it by hand: `sudo -u netshield netshieldd --state-dir /var/lib/netshield --backup /etc/netshield/backup.json backup`.

## E. Install ntfy (self-hosted push)

The package installs a sample `/etc/ntfy/server.yml`; keep a copy (`sudo cp /etc/ntfy/server.yml /etc/ntfy/server.yml.orig`) before replacing it.

```bash
sudo tee /etc/ntfy/server.yml >/dev/null <<'YML'
base-url: "https://netshield.YOUR-TAILNET.ts.net:8443"
listen-http: "127.0.0.1:2586"
auth-default-access: "deny-all"
cache-file: "/var/lib/ntfy/cache.db"
auth-file: "/var/lib/ntfy/user.db"
YML
sudo systemctl enable --now ntfy
sudo ntfy user add --role=admin owner          # pick a password
sudo ntfy token add owner                      # prints a token tk_... ; save it to a file below
sudo install -d -m 700 -o netshield -g netshield /var/lib/netshield/notify
sudo bash -c 'umask 077; printf "%s" "tk_PASTE" > /var/lib/netshield/notify/ntfy-token'; sudo chown netshield:netshield /var/lib/netshield/notify/ntfy-token
```
Set `notify.json`: `"enabled": true`, `ntfy.url` `http://127.0.0.1:2586`, `ntfy.topic` a long random name (`head -c 12 /dev/urandom | base64 | tr '+/' '-_' | tr -d =`), `ntfy.token_file`, `dashboard_url` your `https://netshield.….ts.net`.
`auth-default-access: deny-all` plus the token means a stranger who guesses the topic still cannot read or post.
Undo: `sudo systemctl disable --now ntfy`; set `"enabled": false`.

## F. systemd

```bash
cd ~/netshield/deploy/systemd
sudo install -m 644 netshield*.service netshield*.timer netshield*.target /etc/systemd/system/
sudo install -d /etc/systemd/system/netshield-.service.d && sudo install -m 644 netshield-.service.d/10-hardening.conf /etc/systemd/system/netshield-.service.d/
sudo install -m 644 ../logrotate/netshield /etc/logrotate.d/netshield
sudo install -d /etc/systemd/journald.conf.d && sudo install -m 644 ../journald/netshield.conf /etc/systemd/journald.conf.d/ && sudo systemctl restart systemd-journald
sudo systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/netshield*.service
sudo systemctl enable --now netshield.target     # the server role; netshield-gateway.target is for phase 12
```
Do not enable `netshield-scan.service` until the scan mount and AppArmor steps from phase 8 are done.
Check: `systemctl list-timers 'netshield-*'` shows the timers; `systemctl status netshield-api` is active; `curl -s http://127.0.0.1:8480/api/v1/health` prints `{"status":"ok"}`.
Undo: `sudo systemctl disable --now netshield.target 'netshield-*'`, remove the files, `daemon-reload`.
**If a unit fails because of the hardening**, `journalctl -u UNIT` says which; tell me the line and I will relax that one unit. Do not weaken the shared drop-in.

## G. Tailscale and the tailnet

Follow `deploy/tailscale/README.md` sections 1 to 4. Paste `deploy/tailscale/policy.hujson` first.

## H. Tests that need you

Write what happened, with dates, in `docs/results/remote-access-test.md` (copy `docs/results/remote-access-test.template.md`).

1. **Remote route:** from a phone on mobile data and the Windows PC away from your Wi-Fi: dashboard loads and signs in; a test push arrives (Notifications → Send a test push).
2. **Not public:** from a device not on your tailnet the dashboard address does not load; your public IP shows nothing on 443, 8443, 8480, 2586.
3. **Reboot:** `sudo reboot`. After it, without logging in: `systemctl is-active netshield-api netshield-response`; timers listed; dashboard reachable remotely; blocks from before the reboot are back (`netshieldctl --mode lab ... response status`).
4. **Power off:** shut the laptop down for 30 minutes, start it. The next hourly report run builds one catch-up report per template, and Overview shows a backup older than 36 hours only if you were off that long.
5. **ISP down:** unplug the ONU for 5 minutes. The dashboard still works locally; remote access does not (expected); diagnostics for that period show failures or gaps; reports say what they cover; the notification for anything raised during the outage arrives after it returns or is shown as failed.
6. **Tailscale disconnects:** `sudo systemctl stop tailscaled`. Remote access stops; Remote access page (locally) shows Tailscale not running; forwarding is untouched. Start it again.
7. **Disk fills:** do not fill the real disk. The lab tests cover it; check `Overview → Disk space` is ok and tell me the free space.
8. **Report worker crash:** `sudo systemctl kill -s KILL netshield-reports.service` while it runs (or `sudo systemctl start netshield-reports` then kill it), then start it again: no partial reports (`ls /var/lib/netshield/reports`), and the next run finishes.
9. **Restore drill:** `sudo systemctl start netshield-restore-test`; `journalctl -u netshield-restore-test` ends with "restore test passed"; Overview shows no backup warning.

## I. When all of it passes

Tell me. I will mark phase 10.5 done in `docs/PROGRESS.md`, and you commit.
