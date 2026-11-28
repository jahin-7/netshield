# Remote access threat model (phase 10.5)

Scope: reaching the NetShield dashboard (and the ntfy server) from outside the home network. The gateway's own threats are in `THREAT_MODEL.md`.

## What is being protected

The dashboard can change the firewall, quarantine devices, release scanned files and read every device's name, address and DNS history. Whoever controls it controls the home network. The dashboard database holds Argon2id password hashes and TOTP secrets.

## The design in one paragraph

The API binds to loopback and refuses any other address. Tailscale Serve is the only publisher and offers it to the owner's own approved devices over WireGuard. A grants policy admits only the owner's login, to ports 443 and 8443 of one tagged machine. Inside that, the dashboard has its own account, Argon2id password, mandatory TOTP, roles, CSRF tokens, session expiry and an audit log. Three independent things must all be defeated: tailnet membership and policy, a device the owner approved, and a dashboard login with a second factor.

## Paths an attacker might take

| # | Path | Control | Where it is enforced | Residual risk |
|---|---|---|---|---|
| 1 | Reach the dashboard from the internet | no listener beyond loopback; no port forward; Funnel off and not grantable | `netshieldd` refuses non-loopback `--listen`; policy has no `funnel` attribute; Remote access page flags Funnel or a non-loopback Serve target | a mistake on the router or in Serve; the page and `tailscale funnel status` catch it |
| 2 | Join the tailnet | identity-provider MFA, device approval, policy tests | Tailscale console | account takeover at the identity provider (below) |
| 3 | A tailnet peer other than the owner's | grants admit only `OWNER_LOGIN`, only 443 and 8443; the server initiates nothing | policy file and its built-in tests | a policy edit that widens access; the tests fail on save for the denied ports |
| 4 | Guess a dashboard login | Argon2id, mandatory TOTP with replay protection, lockout after repeated failures, 10 attempts per minute per device address | `internal/api` | a stolen password and a stolen phone together |
| 5 | Brute force through the Serve proxy | the per-device limit uses the tailnet address Serve reports, so one noisy device cannot lock out another and the audit names the real device | `clientAddr` trusts `X-Forwarded-For` only from loopback | a local process on the server can forge it, which only misattributes its own requests |
| 6 | Steal a session | HttpOnly, Secure, SameSite=Strict cookie; idle and absolute expiry; CSRF token and same-origin check on every change | `internal/api` | malware on an approved device |
| 7 | Stolen or lost approved device | remove it in the Tailscale console (instant for network reach); disable the dashboard account to end sessions | console, Settings page | a session already open on the device until removal |
| 8 | Compromise of the Tailscale account | MFA at the identity provider; device approval means a new device still needs approving; tagged server so keys are not user keys | console | an attacker with the account can approve their own device and edit the policy. The dashboard login and TOTP are the remaining barrier, and the audit log shows the new device's sign-ins |
| 9 | Compromise of Tailscale the company's control plane | end-to-end WireGuard between devices; the dashboard login still required | design | a malicious coordination server could add a device to the tailnet, then face the dashboard login. Accepted for a free-tier home network; the overlay is swappable (D-013) |
| 10 | Read traffic on the path | WireGuard, then HTTPS from Serve's certificate | Tailscale | none new |
| 11 | Learn the machine exists | the HTTPS certificate name is in public Certificate Transparency logs | documented in `deploy/tailscale/README.md` | the hostname and tailnet name are public; use a plain hostname |
| 12 | Intercept or forge push notifications | self-hosted ntfy reached over the tailnet; topic is a long random name; bearer token; fixed generic message text | `internal/notify` | see `NOTIFICATIONS.md` for the relay trade-off |
| 13 | Read backups | restic encryption; password held off the server for the second copy | `BACKUP_RESTORE.md` | losing the restic password loses the backups |

## Accepted limits

- Remote access is only as available as the home line, the server's power and Tailscale's coordination service. While any of them is down you cannot reach the dashboard from away; the gateway keeps forwarding and enforcing the last configuration (it does not depend on the control plane).
- The first administrator device that is approved is trusted completely until removed.
- The dashboard cannot tell a person from malware running on their approved device.
- Until the phase 11 split, the API process holds `CAP_NET_ADMIN`. A dashboard bug that gave code execution would have it. This is the largest remaining risk in this design and the first item of phase 11.

## Verification (phase 10.5, owner steps)

`deploy/tailscale/README.md` section 5 lists the checks: reach from mobile data, not reachable from the public internet, unapproved device refused, and the Remote access page all green. Automated checks that already pass in the lab: loopback-only listener, proxied-address trust rules, per-device rate limit, audit of remote sign-ins, the Remote access checks for Funnel, public Serve targets, unreadable Serve configuration and key expiry, and that no key or login URL appears in the response.
