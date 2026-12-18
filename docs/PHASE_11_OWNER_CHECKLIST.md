# Phase 11 owner checklist

Phase 11 is built and tested in the lab (`docs/HARDENING_TESTS.md`). These steps put it on the host and prove it there. Each is a few minutes.

## 1. Upgrade (this is also the first host run of the upgrade script)

```bash
cd ~/netshield
go build -o bin/ ./cmd/... && npm --prefix apps/dashboard run build
sudo deploy/install/upgrade.sh
```
Expected: steps 1 to 5 print, ending `healthy: upgraded from ... to ...`. A backup runs first; if anything fails it says so and changes nothing, or rolls back by itself. Check `curl -s http://127.0.0.1:8480/api/v1/health` prints `{"status":"ok"}`.

## 2. The new checks

```bash
ARGS=$(sed -n 's/^NSD_ARGS=//p' /etc/netshield/netshield.env)
sudo -u netshield netshieldd $ARGS config-check
sudo -u netshield netshieldd $ARGS doctor
sudo -u netshield netshieldd $ARGS audit-verify
```
Expected: no line starting `bad`. Lines starting `not-configured` are normal (gateway files do not exist on this machine). If `doctor` says a secret file is too open, `sudo chmod 600` that file and run it again. Open the dashboard Overview: "Configuration files", "Secret file permissions", "Backups" and "Disk space" should all be ok.

## 3. Rotate the secrets that appeared in the setup chat

Dashboard password (pick one that is long and that you can paste): `sudo -u netshield netshieldd $ARGS user passwd jahin`. ntfy password: `sudo ntfy user change-pass jahin`. Details and the other secrets: `docs/RECOVERY.md` section 7.

## 4. Rollback works (optional, 2 minutes)

```bash
sudo deploy/install/rollback.sh --list
sudo deploy/install/rollback.sh        # restores the version from before step 1
sudo deploy/install/upgrade.sh         # then upgrade again
```

## 5. Still open from 10.5

The power-off, ISP-down and outside port-scan tests (`docs/results/remote-access-test.md`), and the second backup repository (`copy_repo` in `/etc/netshield/backup.json`).

## 6. When finished

Remove the temporary sudo rule: `sudo rm /etc/sudoers.d/netshield-setup`.
