# Recovery with local console access

Use this when something is wrong and you are at the machine (keyboard and screen, or a local SSH session on your home network). Everything here works with no internet and no Tailscale. Run the commands as your normal user; `sudo` where shown.

Two facts keep recovery simple: the dashboard is only a view and control panel (stopping it never stops forwarding), and all state is in `/var/lib/netshield` with an encrypted copy in `/var/backups/netshield`.

## 1. Quick state

```bash
systemctl --failed --no-pager                         # anything NetShield-related failing
systemctl status netshield-api --no-pager
journalctl -u netshield-api -n 50 --no-pager
curl -s http://127.0.0.1:8480/api/v1/health           # {"status":"ok"} when the API is up
sudo -u netshield netshieldd --state-dir /var/lib/netshield --config /etc/netshield/gateway.json \
     --notify /etc/netshield/notify.json --backup /etc/netshield/backup.json doctor
```
`doctor` lists every configuration file, every secret-file permission, leftover backup plaintext and the audit chain. A line that starts `bad` is the problem; `not-configured` is normal for files you do not use. (Use the same flags as `NSD_ARGS` in `/etc/netshield/netshield.env`.)

## 2. Cannot sign in to the dashboard

| Symptom | Fix |
|---|---|
| Wrong password or code a few times, then "locked" | wait for the lock to expire (a few minutes), or reset below |
| Forgot the password | `sudo -u netshield netshieldd --state-dir /var/lib/netshield --config /etc/netshield/gateway.json user passwd NAME` (reads the new password from the terminal; 12 characters minimum; ends that account's sessions) |
| Lost the authenticator | `... user totp NAME` prints a new secret; add it to an authenticator app |
| Account disabled | `... user enable NAME` |
| Everything locked, no admin left | `... user add NAME --role admin --generate` creates a new admin; delete the old one afterwards |

The sign-in attempts, lock-outs and every change are in the audit log (the dashboard's audit view). `netshieldd ... audit-verify` proves the log has not been edited.

## 3. Remote access is down but the machine is fine

Remote access is Tailscale; the machine does not need it.
```bash
sudo systemctl status tailscaled --no-pager; tailscale status
sudo tailscale serve status                 # should show both ports "(tailnet only)"
sudo tailscale funnel status                # must show nothing public
```
- Tailscale stopped: `sudo systemctl start tailscaled`. After a reboot it starts by itself.
- Needs login again (key expired): `sudo tailscale up --hostname=netshield --advertise-tags=tag:netshield-server --accept-dns=false --accept-routes=false --ssh=false`, open the link, approve.
- Serve config lost: `sudo tailscale serve --bg --https=443 http://127.0.0.1:8480` and `sudo tailscale serve --bg --https=8443 http://127.0.0.1:2586`.
- **Stop all remote access immediately:** `sudo tailscale serve reset` (the dashboard stays on loopback) or `sudo systemctl stop tailscaled`.

## 4. A device or account is lost or suspected

1. Tailscale admin console → Machines → the device → Remove. It can no longer reach the server at all.
2. Change the dashboard password and authenticator for any account that device held.
3. Rotate the secrets in section 7 if the device could have read them.
4. Suspected account takeover: in the console, Users → suspend; remove all devices; change the identity-provider password and second factor; on the server `sudo tailscale logout`, then rejoin.

## 5. Restore from backup

The backup is an encrypted restic repository. You need `/etc/netshield/restic-password` (or your password-manager copy, **without it the backups cannot be read**).
```bash
sudo systemctl start netshield-restore-test         # proves the newest backup restores and its databases pass integrity_check
sudo -u netshield restic --repo /var/backups/netshield/repo --password-file /etc/netshield/restic-password snapshots
sudo -u netshield restic --repo /var/backups/netshield/repo --password-file /etc/netshield/restic-password \
     restore latest --target /var/lib/netshield/restore-manual
```
The restored files are under `restore-manual/<staging path>/state` (databases, reports, diagnostics) and `.../config`. To replace live state: `sudo systemctl stop netshield.target`, copy the wanted files into `/var/lib/netshield` (owner `netshield:netshield`, mode 600/700), start the target. Keep the restore directory until the dashboard shows the data, then delete it (it holds secrets in clear): `sudo rm -rf /var/lib/netshield/restore-manual`.

A backup that keeps failing: `journalctl -u netshield-backup -n 30`. A stale lock from a killed run is cleared automatically; a full disk or a missing password file is named in the message.

## 6. Roll back an upgrade

```bash
sudo deploy/install/rollback.sh --list       # saved versions, newest first
sudo deploy/install/rollback.sh              # restore the newest; or give a name from --list
```
`upgrade.sh` already rolls back by itself when the install fails or the new version is not healthy within 30 seconds. Snapshots are in `/var/lib/netshield-upgrade` (the last five are kept).

## 7. Rotate secrets

| Secret | How |
|---|---|
| Dashboard password | `user passwd NAME` (section 2) |
| Authenticator | `user totp NAME` |
| ntfy password | `sudo ntfy user change-pass NAME` |
| ntfy token | `sudo ntfy token add NAME`, store it as in the checklist (`/var/lib/netshield/notify/ntfy-token`, mode 600, owner netshield), then `sudo ntfy token remove NAME tk_OLD` |
| ntfy topic | edit `topic` in `/etc/netshield/notify.json`, resubscribe the phones |
| restic password | `restic key passwd` (then update `/etc/netshield/restic-password` and the password manager; keep the old until the new one works) |
| Tailscale | remove the device and rejoin (section 4) |

## 8. Firewall response got in the way (gateway role, phase 12)

The response loop blocks and quarantines through one nftables table. To release everything at once and stop the loop: `sudo scripts/recovery/release-all.sh`. Forwarding is separate and unaffected.

## 9. Remove NetShield

`sudo deploy/install/uninstall.sh` removes programs and units and keeps data and backups; `--purge-data` and `--purge-backups` delete them after a typed confirmation. It does not touch Tailscale, ntfy or restic.
