# NetShield: Technical Report

**GitHub:** https://github.com/jahin-7/netshield
**Video (3:55):** https://youtu.be/eJ85WQeHJQU

## 1. Introduction

NetShield is a self-hosted security gateway for a home network, running on Linux. It does five things:

- **Watches** every device on the network.
- **Shares** the internet line fairly between devices.
- **Blocks** malicious domains.
- **Detects** suspicious traffic and scans files.
- **Reports** what it found, with the evidence behind every finding.

It never blocks anything automatically. Every firewall action is proposed, approved by an administrator, time-limited and recorded. Everything it shows comes from records it actually measured; when data is missing it says so instead of showing a zero.

The owner manages everything from a private web dashboard. The dashboard is reachable from the owner's phone only through a private Tailscale network, and nothing is published to the internet.

### What it is made of

| Part | Technology |
|---|---|
| Backend services | Go (about 28,000 lines), SQLite |
| Dashboard | React and TypeScript (about 3,300 lines) |
| Bandwidth control | Linux `tc` with CAKE, DRR, HTB and priority schedulers |
| Firewall | nftables, with administrator-approved, expiring actions |
| DNS protection | Unbound resolver with malware, phishing, command-and-control and ad feeds |
| Intrusion detection | Suricata (passive) and Zeek, with an explainable scoring engine |
| File scanning | ClamAV and YARA, on a mount where nothing can be executed |
| Endpoint agents | Wazuh |
| Notifications | Self-hosted ntfy server |
| Remote access | Tailscale (private network only, Funnel off) |
| Operations | systemd services and timers, encrypted restic backups with weekly restore drills |

### How it is tested

- **621 lab checks across 11 suites.** Every gateway feature is tested in an isolated virtual network built from Linux namespaces, so the real network is never touched.
- **48 install and upgrade checks**, including a failed install and an automatic rollback.
- **A gate before every change:** Go tests, `go vet`, staticcheck, govulncheck, the dashboard tests, and a scan for leaked secrets.

In the demo video, the gateway pages of the dashboard are shown with sample data. The lab tests then run live and prove each gateway feature.

## 2. Challenges (STAR)

### Challenge 1: Database files that other users could read

- **Situation.** During a security audit of the running server, one database file (`dashboard.db`) was readable by every user on the machine (mode 0644). It holds password hashes and session data.
- **Task.** I had built nine separate services that each open their own SQLite database. Each one relied on the service's umask to keep files private. A database created by hand from the command line did not get that protection.
- **Action.**
  - I wrote one small package, `internal/sqlitedb`, which every database now opens through. It creates the file with mode 0600 and also tightens an existing file and its journal.
  - I added a self-check to the `doctor` command that walks the state directory and reports any database file that is readable by others.
  - I wrote tests that create files under a loose umask and prove they still end up private.
- **Result.** Every database is private no matter how it is created. The scheduled self-check now reports "database files: 2 private", and a regression would raise an alert on the owner's phone.

### Challenge 2: A false alarm in the middle of an upgrade

- **Situation.** Right after an upgrade, a "configuration or secret-file check is failing" alert was pushed to the phone at 00:19. Nothing was actually wrong.
- **Task.** The upgrade script replaced the binaries and restarted the services. Meanwhile the systemd timers (self-check, notifications, reports) kept firing.
- **Action.**
  - I traced it to a timer that ran the new self-check binary while the old API process still held the old file permissions.
  - I added `pause_timers` and `resume_timers` to the install library. An upgrade or rollback now stops the active NetShield timers first, and a shell `EXIT` trap restarts them however the script ends.
  - I added four checks to the install test suite. I confirmed they fail without the fix and pass with it.
- **Result.** Upgrades and rollbacks no longer race the scheduled jobs. The install suite grew to 48 checks, all passing.

### Challenge 3: Time stored in milliseconds, shown as seconds

- **Situation.** While recording the demo, the Security page showed an alert from the year 58934. The overview also counted every alert ever stored as "last 24 hours".
- **Task.** The intrusion-detection store keeps timestamps in milliseconds, for precision when matching events from different sensors. The dashboard and the overview treated those numbers as seconds.
- **Action.**
  - I added millisecond-aware formatting functions to the dashboard and used them for alerts and findings.
  - I fixed the 24-hour window in the overview to compare milliseconds with milliseconds.
  - I wrote a Go test that stores one recent and one old alert and checks that only the recent one is counted. It fails on the old code. I also added a dashboard unit test for the formatter.
- **Result.** Correct dates and correct counts, with tests that stop the bug from returning. The fix was deployed with the normal upgrade script.

### Challenge 4: Testing a network gateway without breaking the real network

- **Situation.** A mistake in firewall, NAT or DHCP rules can take the whole home network offline. Testing on the real network was too risky.
- **Task.** I needed a realistic test network, with a gateway, an internet side and several client devices, that runs without root and can be thrown away.
- **Action.**
  - I built a lab from Linux user, network and mount namespaces: one holder process owns the virtual topology, and stopping it removes everything.
  - Inside the lab, daemons such as dnsmasq failed when dropping privileges, because user namespaces deny `setgroups()`. I wrote a tiny preload shim that turns that call into a no-op inside the lab only.
  - Later, Ubuntu's AppArmor profile for `dig` refused to load the shim and printed errors. I narrowed the shim to the processes that need it.
  - Every test also takes a snapshot of the host network before and after, and fails if anything changed.
- **Result.** 621 checks across 11 suites run on the real tools (Suricata, Zeek, Unbound, ClamAV, Wazuh, nftables, tc), with no root access during the tests and no effect on the real network.

### Challenge 5: Remote access without exposing the dashboard

- **Situation.** The owner wants to check the network from their phone while away, but publishing an admin dashboard to the internet is a serious risk.
- **Task.** Make the dashboard reachable from the owner's own devices only, and make it obvious if that ever changes.
- **Action.**
  - The dashboard listens only on the loopback interface. Tailscale shares it with the private network only, and Funnel (public sharing) stays off.
  - The server uses a restricted tag, and the dashboard keeps its own sign-in: argon2id password hashing, an authenticator code at every sign-in, a lockout and short sessions.
  - The Remote access page checks all of this live and lists every sign-in.
- **Result.** The dashboard works from the owner's phone and is invisible from the internet. All five remote-access safety checks pass, and any change shows up on the page.

## 3. Skills shown

- **Systems programming in Go:** concurrent services with mutexes, timeouts and graceful shutdown.
- **Linux networking:** nftables, `tc` queueing disciplines (CAKE, DRR, HTB, priority), DHCP, NAT and namespaces.
- **Security engineering:**
  - least-privilege systemd units: no capabilities, `NoNewPrivileges`, a seccomp filter, a read-only system;
  - a threat model, a hash-chained audit log, and secret handling;
  - integrating Suricata, Zeek, ClamAV, YARA and Wazuh.
- **Frontend:** a typed React dashboard that validates every API response with zod and shows missing data honestly.
- **Testing and operations:**
  - a namespace-based test lab;
  - upgrade and rollback scripts with automatic rollback;
  - encrypted backups with restore drills;
  - a CI-style gate with vulnerability and secret scanning.
