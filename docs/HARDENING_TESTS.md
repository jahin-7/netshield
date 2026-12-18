# Phase 11 acceptance: failure outcomes and verification matrix

Gate from the brief: reboot, service restart, bad configuration, stale feed, disk-full and failed rule update each have a documented outcome and never silently leave the network in an unknown state. "Host" means run on the NetShield laptop; "lab" means a test in this repository (`scripts/check.sh` runs them all).

## 1. Failure outcomes

| Failure | What happens | How it was shown | Evidence |
|---|---|---|---|
| **Reboot** | The server role comes back by itself: API, Tailscale, ntfy and the timers start without anyone logging in; Tailscale Serve is restored (tailnet only, Funnel off); `systemctl --failed` is empty. The gateway-role units are not in this target (phase 12). | host, 2026-12-18 | `docs/results/remote-access-test.md` |
| **Service restart (hard kill)** | `kill -9` of the API: systemd restarts it after its restart delay and the dashboard answers again in about 6 s; no data is lost (SQLite). Forwarding is unaffected because the API is not in the data path. The restart limit (5 in 300 s) stops a crash loop from spinning forever and leaves the unit failed, which `systemctl --failed` and the dashboard show. | host, 2026-12-18 (SIGKILL, healthy again in 5.7 s, one restart counted) | `StartLimit*` in `netshield-api.service` |
| **Report worker killed** | No partial report is ever visible; an interrupted write leaves a temporary file that the next run removes; the next run builds the missing report. | lab, 80 random SIGKILLs | `TestReportWorkerSurvivesBeingKilledRepeatedly` |
| **Bad configuration** | `netshieldd config-check` loads every file through the service's own validator and names the file and the reason; a missing optional file is "not-configured", not an error. Overview shows "Configuration files" as degraded and a push is raised once a day. A bad file never stops a running service. The upgrade script refuses to start when the new build rejects a live file. A bad notification config makes the notify worker fail loudly, not silently. | lab | `TestConfigCheckMissingIsNotAFailureButInvalidIs`, `TestOverviewAndAlertsShowAFailingCheck`, `TestNotifyWorkerWithBrokenConfigFailsLoudly`, install test "new version rejects the configuration" |
| **Secret file too open, state directory too open, plaintext left by an interrupted backup** | `netshieldd doctor` flags each by name; Overview shows "Secret file permissions" as degraded and a push is raised. | lab | `TestDoctorFlagsSecretsAndStateReadableByOthers` |
| **Stale or failed DNS feed** | The previous list stays in force; Overview shows "DNS feeds" degraded with each feed's state (`stale`, `missing`, `error`); a push is raised once a day. A feed that has never updated is reported as missing, not as healthy. | lab | `TestStaleFeedAndRuleUpdateAreVisibleAndAlert`, `TestFeedUpdateKeepsOldDataOnFailure`, `TestStatusCountsStaleFeeds` |
| **Failed IDS rule update** | The engine validates the candidate file first; a failed fetch, an empty file, a file that shrank by more than half, or rules the engine rejects all keep the previous rules in force and record the error; Overview shows "IDS rules" degraded with a push. The rule set that was active stays active. | lab | `internal/ids/manager_test.go` ("engine rejects", "empty", "shrank"), `TestApplyVersionsAndRollbackOnFailure`, `TestStaleFeedAndRuleUpdateAreVisibleAndAlert` |
| **Disk full** | A report, a backup stage or a database write that cannot complete fails cleanly: no partial report, the backup records the failure and removes its plaintext staging directory, and a free-space check stops a backup before it starts. Overview shows the level (warn below 15% or 2 GB, critical below 5% or 512 MB) and a push is raised once a day. | lab (a file-size limit simulates a full disk; the real disk is never filled) | `TestDiskFullLeavesNoPartialReport`, `TestDiskFullDuringStagingFailsCleanly`, `TestBackupRefusesWhenDiskIsTooFullAndRecordsIt`, `TestDiskLevelsAndAlerts` |
| **Backup interrupted (killed restic)** | The repository keeps a lock; the next run removes locks left by dead processes (`restic unlock`, stale only) and carries on. Before this fix every later backup failed for weeks on the host. | lab, a real restic killed mid-backup; host | `TestBackupClearsALockLeftByAKilledRestic` |
| **Corrupt database** | The affected section of a report becomes a stated gap, not a crash and not a zero. | lab | `TestCorruptDatabaseBecomesAGapNotACrash` |
| **Outage (power or ISP)** | Reports show the missing period as "no data" coverage, never as a quiet network. | lab | `TestOutageShowsUpAsCoverageNotAsGoodNews`; the physical power-off and ISP-down tests are not run (owner, phase 12) |
| **Failed upgrade** | The new version is checked against the live configuration and a backup is taken before anything changes; the previous binaries, dashboard and unit files are saved; an error during install, or a new version that is not healthy after 30 s, restores the saved version automatically. `rollback.sh` restores any of the last five. | lab sandbox (40 checks); not yet run on the host | `tests/install/test_install.sh` |
| **Audit log edited or truncated** | Each row carries the hash of the row before it. `netshieldd audit-verify` (and `doctor`) names the first row that was edited, deleted or inserted. Cutting rows from the end is caught only by comparing the head hash to one recorded elsewhere. | lab | `TestAuditChainDetectsEditDeleteAndInsert`, `TestAuditChainAcceptsRowsWrittenBeforeTheChainAndConcurrentWriters` |

## 2. Verification matrix (task 14)

| Required check | Where it is proven |
|---|---|
| Report scheduling: 07:00 local, finished periods only, once per period, catch-up after downtime | `TestDueWindow`, `TestRunDueReportsIsIdempotent`, `TestBadTimezoneIsAnErrorNotUTC` |
| Report export authorisation: admin to generate, every export audited, refused when the audit write fails | `TestReportsGenerateListExportAndAudit`, `TestReportRequestRules` |
| Notification secrets: token file must be mode 600, no redirects, topic and token scrubbed from errors, push text carries no device names or addresses | `TestNTFYAdapterRefusesLooseTokenAndHidesSecrets`, `TestNTFYAdapterErrorsAndRedirects`, `TestMessagesCarryNoNetworkData`, `TestNotificationsScreenAndTestPush` |
| Alert deduplication, cooldown, quiet hours, hourly cap, bounded retries | `TestSendDedupAndThreshold`, `TestCooldownAndRateLimit`, `TestQuietHoursHoldThenOneDigest`, `TestFailedPushIsVisibleAndRetriedThenGivesUp` |
| Backup encryption | `TestBackupRestoreWithRealRestic` (a marker written to the database never appears in the repository) |
| Restore drill | `TestWeeklyCopyIsARestorableSecondRepository`; host run 2026-12-18 ("restore test passed") |
| Remote access safety: Funnel off, private publishing, key expiry, restricted tag; no keys shown; admin-only | `TestRemoteHealthyAndNeverLeaksKeys`, `TestRemoteFunnelAndPublicProxyAreFlagged`, `TestRemoteKeyExpiryWarning`, `TestRemoteIsAdminOnlyAndShowsAccessLog`; host: Remote access page, five checks ok |
| Dashboard not reachable from the public internet | host: listening sockets (loopback only, Tailscale interface only), Funnel off. The outside port scan is the owner's open row |

## 3. Throughput with each feature on and off (task 12)

Not measured, and the reason matters: this machine is Wi-Fi only until the USB Ethernet adapters arrive (phase 12), and a lab run over virtual links measures the CPU of the test, not the NICs and the ISP link that the benchmark exists to show. The QoS benchmark in `tests/lab/bench_qos.sh` and `docs/results/qos-lab` is the lab-level measurement that exists. The on/off benchmark (forwarding alone, plus fair-share scheduling, plus DNS filtering, plus the IDS, plus all of them) is therefore the first measurement of phase 12, with the method fixed here: same iperf3 client and server, three runs per setting, median reported, CPU and memory of each NetShield process recorded, and the result file stating the hardware.

## 4. Not run

Power off 30 minutes, ISP down 5 minutes, an outside port scan, a foreign tailnet device, the upgrade script on the host, the throughput benchmark on real hardware (phase 12). Each is listed in `docs/results/remote-access-test.md` or the phase 11 owner checklist.
