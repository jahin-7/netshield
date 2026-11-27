# Endpoint telemetry with Wazuh (phase 9)

Validated against a **real Wazuh 4.14.11 manager and agent** (the current stable release, 25 Nov 2026; 5.0 is still pre-release) running in rootless podman containers (`tests/lab/test_endpoint.sh`), plus unit tests for the adapter (`internal/endpoint`). `netshieldctl endpoint ...`, configured by `configs/endpoint-lab.json` (`--endpoint FILE`).

**This is not an antivirus replacement.** Wazuh's file-integrity monitoring tells you that a watched file was added, changed or deleted, with its hash. It does not decide whether a change is malicious, and NetShield's adapter does not either. It is one more source of evidence next to the network sensors.

## Architecture

```
household computer ── Wazuh agent ──► Wazuh manager (hosted off this laptop, D-019)
                                         │  integration script (custom-netshield),
                                         │  HMAC-signed, https in production
                                         ▼
                              NetShield endpoint receiver ── approved agents only ──► events
                                         ▲                                              │
                      read-only manager API (agent list, keepalives) ──► health        ▼
                                                                      mapped to a NetShield device
```

- **Push, authenticated.** The manager's own integration mechanism runs `integrations/wazuh/custom-netshield` for each alert at or above a level. It signs `"<unix time>.<body>"` with HMAC-SHA256 under a shared secret (the `api_key` in the manager's `ossec.conf`; the secret is never sent). The receiver checks the signature before it parses or stores anything, rejects timestamps outside `max_skew_seconds`, caps the body size, and ignores replays (alert ids are unique). A receiver that listens beyond loopback must use TLS (the configuration is rejected otherwise), and the script refuses plain http to any non-loopback address.
- **Pull, read-only.** The adapter polls the manager's REST API for the agent list and keepalive times. It logs in with a dedicated account that has Wazuh's built-in `agents_readonly` role, verifies the manager's certificate against a configured CA file every time (there is no option to skip it), and refuses a credentials file readable by others. A transport guard in the client rejects every request except the login and reads of `/agents`, so a command such as Wazuh's active response (a `PUT`) cannot be sent, even by a bug.
- **File option.** `endpoint ingest FILE` reads a Wazuh `alerts.json` that is copied or mounted here, remembering its position and tolerating partial lines and rotation.

## Consent and mapping

- Agents are never deployed by NetShield and no household device has one. A new agent that contacts the adapter or appears in the manager API is recorded as **pending**.
- **Nothing is stored for a pending agent.** Its alerts are only counted (`dropped-unapproved`).
- `endpoint approve AGENT_ID --device MAC --by NAME --note "device owner agreed ..."` needs a named approver, a note recording the device owner's consent, and a device that already exists in the NetShield inventory. The approval is bound to the agent's current **name**: if agent id 001 later shows up under a different name (a reinstall, or someone else's machine reusing the id), its alerts are dropped and the change is audited.
- **Consent starts at approval.** The live webhook is judged when the alert arrives. When an old `alerts.json` is read afterwards (`endpoint ingest`), alerts from before the approval time are dropped and counted (`dropped-before-approval`), so backfilling cannot store what happened before the owner agreed. The real-Wazuh test found this: reading the manager's file after approval had stored a pre-approval probe alert.
- `endpoint revoke` withdraws it; stored events are kept, new ones are dropped.
- Events are joined to the device at query time (`endpoint events --device MAC|IP`), so renaming a device or changing its address needs no data migration.

## What is kept

Only alerts at or above `min_level` whose rule groups match the configured `groups` (the lab config keeps syscheck, rootcheck and authentication failures). From each, only: alert id, time, agent id/name/IP, rule id, level, short description, rule groups, and for file-integrity alerts the path, event type, SHA-256 and size. **No raw log line and no free-form data field is ever parsed or stored** (a test inspects the schema and the stored text). Events older than `retention_days` (90) are pruned.

## Agent health

States: `pending-approval`, `active`, `stale`, `disconnected`, `never-connected`, `revoked`, `unknown`. An approved agent is `stale` when neither the manager's keepalive nor an event has been seen within `stale_after_seconds`. A quiet but healthy agent produces no alerts, so keepalives from the manager API are what keep it `active`; without the API configured, `endpoint status` says so.

## Response is disabled

- The adapter contains no code that sends a command to an agent or manager, and its configuration has no active-response setting (an unknown key is rejected, and a test proves `active_response` is one).
- The test agent and manager are configured with active response disabled, and the test checks the manager's API log for any write or active-response request.
- Enabling any response later would be a separate, reviewed change, and would go through the response service of phase 7.

## Supported operating systems (Wazuh 4.14)

From Wazuh's documentation (the installation guide and the packages list for 4.14.11). Treat these as the documented packages, not a tested matrix: the agent page itself only says it is supported "on the most popular operating systems" and the version tables came back summarised, so check the live page before relying on a specific version.

- **Agent, Windows:** MSI packages, documented from "XP or later" (32 and 64-bit) up to Windows 11 and Server 2025.
- **Agent, macOS:** Intel and Apple silicon `.pkg` packages; no version range was found on the pages read.
- **Agent, Linux:** packages for Ubuntu (12 and later), Debian (7 and later), RHEL and CentOS (6/7 and later), Rocky and Alma (10 and later), Fedora (22 and later), SUSE, openSUSE, Oracle Linux, Amazon Linux and Raspberry Pi OS (Buster and later), on x86_64 and aarch64 plus some 32-bit and ARM variants.
- **Manager:** Linux only (for example Ubuntu, Debian 8+, RHEL/CentOS 7+, Amazon Linux), x86_64 and aarch64.
- A manager must be the same version as its agents or newer.

Only Linux was exercised here (an Ubuntu 24.04 agent). The Windows and macOS agents were not run, because no household device was enrolled.

## Test results

`tests/lab/test_endpoint.sh` (39 checks) runs a real Wazuh 4.14.11 manager and an Ubuntu 24.04 agent in one rootless podman pod, built from Wazuh's own apt repository, with the lab device `lan2` (10.99.1.12) in the NetShield inventory:

- The manager, its API and a read-only API user (built-in `agents_readonly` role) come up; the agent enrols and connects; its active response is off.
- An unsigned alert is refused (401); the new agent is **pending**; real alerts arrive through the real integration script (run by Wazuh's own Python) and are **dropped and counted, with nothing stored**.
- Approval without a consent note, or for a device not in the inventory, is refused. After an approved mapping, a controlled change on the endpoint (create, append, delete `/monitored/report.txt`) produces **added, modified and deleted events attributed to the lan2 device** (MAC, IP, name, agent name all correct), the modified event carries the file's real SHA-256, nothing is attributed to the other device, only the configured security groups are stored, and no raw log text is stored.
- Re-reading the manager's real `alerts.json` stores nothing twice and nothing from before the approval; no real alert was malformed.
- A stopped agent is reported **disconnected** and the restarted agent **active** again (through the read-only API). World-readable API credentials are refused.
- The manager's API log shows no write or active-response request; the adapter has no command to send.
- Revoking stops storage (new alerts are dropped); the audit trail records pending, approved and revoked with the OS account.
- Measured: the manager container about 470-530 MB resident, the agent about 30 MB.

Three real problems were found by this test and fixed:

1. **Locked database.** The receiver and the `endpoint` CLI are separate processes writing one SQLite file, and a write that met the other's lock failed immediately (`SQLITE_BUSY`), which would have lost an alert (Wazuh does not retry). Every NetShield database now waits up to 5 seconds for a lock, and the receiver logs any alert it cannot process.
2. **Back-filling past consent**, described above.
3. **Delivery latency.** Wazuh's integration runner delivers alerts one at a time, and a freshly started manager and agent emit hundreds of level-3-and-up alerts (security assessment, the manager's own checks) first, so the alert for the controlled file change could sit minutes in the queue. The `<group>` filter on the integration fixes it by forwarding only what NetShield keeps.

The captured real alerts for the controlled change are kept as test fixtures (`testdata/endpoint/real-wazuh-4.14.11-alerts.json`) and parsed by a unit test.

## Setting it up for real

1. Host the Wazuh manager somewhere other than this laptop (it needs about 400 MB idle here and more with real traffic; D-019).
2. Copy `integrations/wazuh/custom-netshield` and `custom-netshield.py` to the manager's `/var/ossec/integrations/` (root:wazuh, mode 750) and add to its `ossec.conf`:
   ```xml
   <integration>
     <name>custom-netshield</name>
     <hook_url>https://GATEWAY:8098/v1/wazuh/alert</hook_url>
     <api_key>SHARED_SECRET (at least 32 characters; `netshieldctl endpoint secret` creates one)</api_key>
     <level>3</level>
     <group>syscheck,rootcheck,authentication_failed,authentication_failures</group>
     <alert_format>json</alert_format>
   </integration>
   <active-response><disabled>yes</disabled></active-response>
   ```
   Put the CA that signed the receiver's certificate at `/var/ossec/etc/netshield-ca.pem`.
   The `<group>` line matters: it is the data-minimising filter on the manager's side, and it keeps the manager's single-file integration queue short (see Limits).
3. Give the receiver a certificate (`tls_cert`, `tls_key`) and a specific listen address; create the read-only API user and put its login in a mode-600 file; set `manager_api` in the configuration.
4. For each device whose owner agrees, install the agent on it yourself, then `endpoint approve` it.

## Limits

- **Only Linux was run.** The test endpoint is an Ubuntu 24.04 container. Windows and macOS agents use the same alert format, but no Windows or macOS agent was exercised, and no household device was enrolled.
- **The manager is not on this machine in real use**, so the integration script's TLS path (https to the gateway, `netshield-ca.pem`) is covered by unit tests of the receiver and by the script's own refusal rules, while the lab run used plain http over a loopback-mapped test link (the manager container reaches the host through the container network's host-loopback address, and the script's test-only marker file permits that).
- **A new agent restarts once.** After enrolling, a Wazuh agent restarts itself to apply the group configuration the manager sends, and file monitoring is down for about half a minute. A file created in that window is not reported as "added". The lab test waits until real-time monitoring is proven to work (probe files reach the manager) before the controlled change. Expect the same gap in real life right after enrolling a device.
- **Delivery is one alert at a time and not retried.** Without the `<group>` filter on the manager's integration, the queue fills with irrelevant alerts and real ones arrive minutes late. If the receiver is down or errors, that alert is not resent by Wazuh; `endpoint ingest` on a copy of the manager's `alerts.json` backfills the gap (subject to the consent rule above).
- **Device mapping depends on the inventory.** An agent can only be mapped to a device that `devices scan` has already seen, and the mapping follows the MAC address, so a device with a randomised MAC address changes identity.
- **Weak spots of a shared secret.** Anyone who can read the manager's `ossec.conf` can forge alerts to the receiver; the secret is only as private as that file. Rotating it means changing both sides.
- **The receiver's rate is not limited**, only its body size and signature. A signed-but-noisy manager could fill the database until retention prunes it.
- **Not wired into correlation yet.** Endpoint events are stored and shown per device; they do not yet feed the phase 6 scoring.
- Wazuh's own indexer and dashboard are not used or needed here (the manager alone is about 400-500 MB resident, the agent about 30 MB, measured).
