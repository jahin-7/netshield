# Notifications (phase 10.5, step B)

`internal/notify` records alerts in an inbox and pushes the important ones to the owner's phone through a self-hosted ntfy server (D-015). `netshieldd notify-run` is the worker: it turns new stored findings and firewall responses into alerts, retries failed pushes, sends the quiet-hours digest and prunes old records. A timer runs it every minute (step D).

## What is sent

A push has a title such as `NetShield: high alert`, a body of the form `A security finding needs review. Open the dashboard to review.`, a priority, and a link to the dashboard. The text is a fixed sentence chosen by NetShield. **No device name, address, domain, signature or file name is ever put in a push**, so the lock screen and any relay learn only that something needs attention. The dashboard (behind login) has the detail.

## Rules, in order

1. Pushing disabled: the alert is kept in the inbox, nothing is sent.
2. Below `min_level`: inbox only.
3. Cool-down: one push per alert group (`finding:<device>`, `action:<kind>`) every `cooldown_minutes`.
4. Quiet hours: held, and one digest ("N alert(s) were held") goes out when quiet hours end. Critical alerts bypass quiet hours when `critical_bypass_quiet` is true.
5. Hourly limit: `max_per_hour` pushes, then `suppressed-rate`.
6. A failed push is shown as failed with its reason, retried up to three times in 24 hours, then left failed. A digest that cannot be sent leaves its alerts held.

The same stored event is alerted once (its reference is unique), so running the worker twice never double-sends.

Severity mapping: a correlated finding scoring 70 or more is `high`, or `critical` when other evidence corroborated it; a firewall action waiting for approval is `medium`; one in effect or failed is `high`.

## Authentication and secrets

- The adapter sends `Authorization: Bearer <token>` read from `ntfy.token_file` on every push. The file must be absolute and mode 600 or the push is refused.
- Redirects are not followed, so a token is never forwarded to another host.
- The topic acts like a password on an open ntfy server, so it must be 8 to 64 characters. Errors and the stored delivery history have the topic and token removed. The dashboard never shows either.
- `ntfy.url` must be https, or plain http only to this machine, a tailnet address (100.64.0.0/10) or a `*.ts.net` name, where WireGuard already encrypts the traffic.
- Sending a test push needs an admin, the CSRF token and a confirmation, and is audited.

## Privacy trade-off

| Route | What an outsider can learn | Cost |
|---|---|---|
| Self-hosted ntfy over the tailnet (chosen, D-015) | nothing leaves your own devices | The ntfy Android app must keep a connection to the server over Tailscale. Android may delay or drop it when the phone is idle unless battery optimisation is turned off for the app and Tailscale |
| ntfy.sh public relay, or ntfy's upstream relay for instant Android/iOS push | the relay sees that a message with this topic was sent, its priority and its timing; because our text is fixed and generic, it does not see content | Instant delivery. Anyone who learns the topic can read or send to it, so it needs a long random topic and an access token |

If instant delivery matters more than keeping even the existence of an alert off third-party servers, ntfy's `upstream-base-url` relay sends only a poll request (message ID, no text) to Google or Apple's push services. That is a choice for the owner; it is not enabled.
