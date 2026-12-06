# ssh-log-bruteforce-detector

Flag SSH brute-force attacks in your own auth logs, in one command. Point it
at `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL/CentOS) and
it reports, per source IP: failed-password attempts, usernames tried,
successful logins, and whether the pattern looks like a brute-force attack —
with a timeline of what each flagged IP did.

It flags an IP when it makes **5 or more failed logins within 10 minutes**
(both adjustable), when it racks up **20+ failed logins overall** (a slow,
spread-out attack), when it tries **5+ different usernames**, or when a login
**succeeds after failed attempts from the same IP** — the one case worth
checking first, because it may mean an account is already compromised.

Everything runs locally. The tool only reads a log file you point it at; it
never connects to anything and never touches a remote host.

## Usage

No installation needed — Python 3.8+ standard library only.

```sh
# Analyse your own auth log
python3 ssh_log_bruteforce_detector.py /var/log/auth.log

# Stricter: flag at 10 failures in a 15-minute window
python3 ssh_log_bruteforce_detector.py /var/log/auth.log --threshold 10 --window 15

# Machine-readable output
python3 ssh_log_bruteforce_detector.py /var/log/auth.log --json

# Offline demos (no log file needed)
python3 ssh_log_bruteforce_detector.py --sample        # bundled attack log
python3 ssh_log_bruteforce_detector.py --sample-clean  # bundled clean log
```

Syslog dates carry no year, so the current year is assumed; pass
`--year 2025` for an older log.

Exit codes: `0` = no brute-force pattern found, `1` = at least one attacker
flagged, `2` = usage / input error — so you can wire it into a cron job or
a monitoring script.

## Example run

```text
$ python3 ssh_log_bruteforce_detector.py --sample
SSH brute-force detector — report
========================================
Verdict: ATTACK DETECTED

Lines read: 23 (1 skipped, not sshd lines)
Unique source IPs: 3
Failed logins: 16  |  Successful logins: 2  |  Attackers flagged: 1

Flagged attackers:
  203.0.113.7 — 12 failed logins, 8 usernames tried
    (admin, deploy, guest, oracle, postgres, root, test, ubuntu),
    2026-12-07T08:01:12 → 2026-12-07T08:20:00
    - 12 failed logins within 10 minutes (threshold 5)
    - tried 8 different usernames
    Timeline:
      2026-12-07T08:01:12  failed user=root
      2026-12-07T08:01:14  failed user=root
      2026-12-07T08:01:17  failed user=admin
      ...

Findings:
  - 203.0.113.7: 12 failed logins (8 usernames tried) — 12 failed logins
    within 10 minutes (threshold 5); tried 8 different usernames

Recommendations:
  - Block the flagged IPs at the firewall (or let fail2ban do it
    automatically) and check the accounts they targeted.
  - Disable password authentication and use SSH keys only,
    if you have not already.
  - Consider changing the SSH port or rate-limiting new
    connections — it will not stop a determined attacker, but it
    cuts the noise.
```

The bundled clean log (`--sample-clean`) shows the other side: two normal
key logins, one mistyped password followed by a successful login, and no
flagged IP — verdict `CLEAN`, exit code `0`.

A note on the second IP in the attack sample (`198.51.100.23`): it made only
3 failed logins, spread minutes apart, so it stays below the threshold and is
reported but not flagged. A few failed logins a day from random IPs is normal
internet background noise — the tool flags the pattern, not the noise.

## What it parses

- `Failed password for root from 203.0.113.7 port 52110 ssh2`
- `Failed password for invalid user admin from ...` (and the matching
  `Invalid user admin from ...` line)
- `Accepted password` / `Accepted publickey for ...`
- `Connection closed` / `Connection reset by ... [preauth]`

Other lines (PAM session messages, cron, unrelated services) are counted as
skipped and ignored.

## Authorised use only

Use this tool only on logs from systems you own or are authorised to
administer. Reading someone else's auth logs without permission is not
authorised use, and the tool is not a substitute for a proper intrusion
detection setup: pair it with fail2ban (or your firewall's rate limiting),
key-only SSH authentication, and regular log review.
