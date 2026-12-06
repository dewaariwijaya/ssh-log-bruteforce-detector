#!/usr/bin/env python3
"""ssh-log-bruteforce-detector — flag SSH brute-force attacks in your own logs.

Reads an SSH auth log (e.g. /var/log/auth.log or /var/log/secure) and reports,
per source IP: failed-password attempts, usernames tried, successful logins,
and whether the pattern looks like a brute-force attack — with a timeline.

Defensive tool for logs from systems you own or are authorised to administer.
It only reads a log file you point it at; it never connects to anything and
never touches a remote host.

Usage:
    python3 ssh_log_bruteforce_detector.py /var/log/auth.log
    python3 ssh_log_bruteforce_detector.py auth.log --threshold 10 --window 15
    python3 ssh_log_bruteforce_detector.py --sample          # bundled attack log
    python3 ssh_log_bruteforce_detector.py --sample-clean    # bundled clean log
    python3 ssh_log_bruteforce_detector.py auth.log --json

Exit codes: 0 = no brute-force pattern found, 1 = at least one attacker
flagged, 2 = usage / input error.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

VERSION = "1.0.0"

# Syslog lines look like: "Dec  7 08:15:23 myserver sshd[1234]: Failed password ..."
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)

FAILED_RE = re.compile(
    r"Failed (?:password|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from "
    r"(?P<ip>\d+\.\d+\.\d+\.\d+) port \d+"
)
INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
DISCONNECT_RE = re.compile(
    r"(?:Connection closed|Connection reset) by "
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)(?: port \d+)? \[preauth\]"
)

MONTHS = {name: i + 1 for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def plural(n, word):
    """Return '1 attempt' / '3 attempts' with correct singular/plural."""
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


class Event:
    """One parsed sshd log line."""

    def __init__(self, when, ip, kind, user=None):
        self.when = when
        self.ip = ip
        self.kind = kind  # 'failed', 'accepted', 'invalid_user', 'disconnect'
        self.user = user


def parse_line(line, year):
    """Parse one syslog line; return an Event or None if not an sshd line."""
    m = SYSLOG_RE.match(line.rstrip("\n"))
    if not m:
        return None
    if not m.group("prog").endswith("sshd"):
        return None
    try:
        when = datetime(year, MONTHS[m.group("mon")], int(m.group("day")),
                        int(m.group("hour")), int(m.group("min")),
                        int(m.group("sec")))
    except (KeyError, ValueError):
        return None
    msg = m.group("msg")
    for regex, kind in ((FAILED_RE, "failed"), (ACCEPTED_RE, "accepted"),
                        (INVALID_USER_RE, "invalid_user"),
                        (DISCONNECT_RE, "disconnect")):
        hit = regex.search(msg)
        if hit:
            return Event(when, hit.group("ip"), kind,
                         hit.groupdict().get("user"))
    return None


def parse_log(text, year):
    """Parse a whole log; return (events, stats about skipped lines)."""
    events = []
    skipped = 0
    total = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        total += 1
        event = parse_line(line, year)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return events, {"lines_read": total, "lines_skipped": skipped}


def max_in_window(times, window):
    """Most events inside any rolling window of `window` minutes."""
    if not times:
        return 0
    times = sorted(times)
    best = 1
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyse(events, threshold, window_minutes):
    """Group events per IP and flag brute-force patterns."""
    window = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event.ip].append(event)

    report_ips = []
    for ip, ip_events in by_ip.items():
        failures = [e for e in ip_events if e.kind == "failed"]
        successes = [e for e in ip_events if e.kind == "accepted"]
        invalids = [e for e in ip_events if e.kind == "invalid_user"]
        disconnects = [e for e in ip_events if e.kind == "disconnect"]
        users = sorted({e.user for e in failures + invalids if e.user})
        fail_times = [e.when for e in failures]
        burst = max_in_window(fail_times, window)

        reasons = []
        if burst >= threshold:
            reasons.append(
                f"{burst} failed logins within {window_minutes} minutes "
                f"(threshold {threshold})")
        if len(failures) >= 20 and burst < threshold:
            reasons.append(
                f"{len(failures)} failed logins overall — slow, spread-out "
                "attack (below the burst threshold)")
        if len(users) >= 5:
            reasons.append(f"tried {len(users)} different usernames")
        success_after_fail = bool(
            successes and failures
            and max(e.when for e in failures) < min(e.when for e in successes)
            and any(s.when > f.when for s in successes for f in failures))
        if success_after_fail:
            reasons.append(
                "a login SUCCEEDED after failed attempts from this IP — "
                "check whether that account is compromised")

        report_ips.append({
            "ip": ip,
            "failed": len(failures),
            "accepted": len(successes),
            "invalid_user_lines": len(invalids),
            "preauth_disconnects": len(disconnects),
            "usernames_tried": users,
            "first_seen": min(e.when for e in ip_events).isoformat(),
            "last_seen": max(e.when for e in ip_events).isoformat(),
            "max_failed_in_window": burst,
            "flagged": bool(reasons),
            "reasons": reasons,
            "timeline": [
                {"time": e.when.isoformat(), "event": e.kind,
                 "user": e.user} for e in sorted(ip_events, key=lambda e: e.when)
            ],
        })
    report_ips.sort(key=lambda r: (-r["failed"], r["ip"]))
    return report_ips


def build_report(events, stats, ip_reports, threshold, window_minutes):
    """Assemble the final report dict used by both text and JSON output."""
    attackers = [r for r in ip_reports if r["flagged"]]
    failed_total = sum(r["failed"] for r in ip_reports)
    accepted_total = sum(r["accepted"] for r in ip_reports)

    findings = []
    for r in attackers:
        findings.append(
            f"{r['ip']}: {plural(r['failed'], 'failed login')} "
            f"({plural(len(r['usernames_tried']), 'username')} tried) — "
            + "; ".join(r["reasons"]))
    if not attackers and failed_total:
        findings.append(
            f"{plural(failed_total, 'failed login')} seen, but no IP "
            f"crossed the brute-force threshold ({threshold} in "
            f"{window_minutes} minutes)")

    recommendations = []
    if attackers:
        recommendations.append(
            "Block the flagged IPs at the firewall (or let fail2ban do it "
            "automatically) and check the accounts they targeted.")
        recommendations.append(
            "Disable password authentication and use SSH keys only, "
            "if you have not already.")
        recommendations.append(
            "Consider changing the SSH port or rate-limiting new "
            "connections — it will not stop a determined attacker, but it "
            "cuts the noise.")
    elif failed_total:
        recommendations.append(
            "Nothing crossed the threshold, but keep watching: a few failed "
            "logins a day is normal internet background noise.")
    else:
        recommendations.append(
            "No failed logins at all in this log — either a very quiet "
            "server or a log that only covers a short window.")

    verdict = ("ATTACK DETECTED" if attackers else "CLEAN")
    return {
        "tool": "ssh-log-bruteforce-detector",
        "version": VERSION,
        "verdict": verdict,
        "threshold_failed_in_window": threshold,
        "window_minutes": window_minutes,
        "summary": {
            "lines_read": stats["lines_read"],
            "lines_skipped": stats["lines_skipped"],
            "unique_ips": len(ip_reports),
            "failed_logins": failed_total,
            "successful_logins": accepted_total,
            "attackers_flagged": len(attackers),
        },
        "attackers": attackers,
        "all_ips": ip_reports,
        "findings": findings,
        "recommendations": recommendations,
    }


def render_text(report):
    """Human-readable report."""
    lines = []
    summary = report["summary"]
    lines.append("SSH brute-force detector — report")
    lines.append("=" * 40)
    lines.append(f"Verdict: {report['verdict']}")
    lines.append("")
    lines.append(
        f"Lines read: {summary['lines_read']} "
        f"({summary['lines_skipped']} skipped, not sshd lines)")
    lines.append(f"Unique source IPs: {summary['unique_ips']}")
    lines.append(
        f"Failed logins: {summary['failed_logins']}  |  "
        f"Successful logins: {summary['successful_logins']}  |  "
        f"Attackers flagged: {summary['attackers_flagged']}")
    lines.append("")

    if report["attackers"]:
        lines.append("Flagged attackers:")
        for r in report["attackers"]:
            lines.append(
                f"  {r['ip']} — {plural(r['failed'], 'failed login')}, "
                f"{plural(len(r['usernames_tried']), 'username')} tried "
                f"({', '.join(r['usernames_tried'][:8])}"
                f"{', ...' if len(r['usernames_tried']) > 8 else ''}), "
                f"{r['first_seen']} → {r['last_seen']}")
            for reason in r["reasons"]:
                lines.append(f"    - {reason}")
            lines.append("    Timeline:")
            for entry in r["timeline"]:
                user = f" user={entry['user']}" if entry["user"] else ""
                lines.append(
                    f"      {entry['time']}  {entry['event']}{user}")
        lines.append("")
    elif report["all_ips"]:
        lines.append("Per-IP summary (nothing flagged):")
        for r in report["all_ips"]:
            lines.append(
                f"  {r['ip']} — {plural(r['failed'], 'failed login')}, "
                f"{plural(r['accepted'], 'successful login')}, "
                f"{r['first_seen']} → {r['last_seen']}")
        lines.append("")

    if report["findings"]:
        lines.append("Findings:")
        for finding in report["findings"]:
            lines.append(f"  - {finding}")
        lines.append("")
    lines.append("Recommendations:")
    for rec in report["recommendations"]:
        lines.append(f"  - {rec}")
    return "\n".join(lines) + "\n"


SAMPLE_ATTACK = """\
Dec  7 08:01:12 myserver sshd[1011]: Failed password for root from 203.0.113.7 port 52110 ssh2
Dec  7 08:01:14 myserver sshd[1012]: Failed password for root from 203.0.113.7 port 52114 ssh2
Dec  7 08:01:17 myserver sshd[1013]: Failed password for invalid user admin from 203.0.113.7 port 52118 ssh2
Dec  7 08:01:19 myserver sshd[1014]: Failed password for invalid user test from 203.0.113.7 port 52122 ssh2
Dec  7 08:01:22 myserver sshd[1015]: Failed password for invalid user ubuntu from 203.0.113.7 port 52126 ssh2
Dec  7 08:01:25 myserver sshd[1016]: Failed password for root from 203.0.113.7 port 52130 ssh2
Dec  7 08:01:28 myserver sshd[1017]: Failed password for invalid user deploy from 203.0.113.7 port 52134 ssh2
Dec  7 08:01:31 myserver sshd[1018]: Failed password for invalid user guest from 203.0.113.7 port 52138 ssh2
Dec  7 08:01:33 myserver sshd[1019]: Failed password for root from 203.0.113.7 port 52142 ssh2
Dec  7 08:01:36 myserver sshd[1020]: Failed password for invalid user oracle from 203.0.113.7 port 52146 ssh2
Dec  7 08:01:39 myserver sshd[1021]: Failed password for invalid user postgres from 203.0.113.7 port 52150 ssh2
Dec  7 08:01:42 myserver sshd[1022]: Failed password for root from 203.0.113.7 port 52154 ssh2
Dec  7 08:02:05 myserver sshd[1030]: Invalid user admin from 198.51.100.23 port 40210
Dec  7 08:02:40 myserver sshd[1031]: Failed password for invalid user admin from 198.51.100.23 port 40214 ssh2
Dec  7 08:04:11 myserver sshd[1032]: Invalid user test from 198.51.100.23 port 40218
Dec  7 08:04:44 myserver sshd[1033]: Failed password for invalid user test from 198.51.100.23 port 40222 ssh2
Dec  7 08:06:02 myserver sshd[1034]: Invalid user backup from 198.51.100.23 port 40226
Dec  7 08:06:37 myserver sshd[1035]: Failed password for invalid user backup from 198.51.100.23 port 40230 ssh2
Dec  7 08:09:15 myserver sshd[1040]: Accepted publickey for dewa from 192.168.1.10 port 51234 ssh2: RSA SHA256:abc
Dec  7 08:09:16 myserver sshd[1040]: pam_unix(sshd:session): session opened for user dewa by (uid=0)
Dec  7 08:12:01 myserver sshd[1050]: Failed password for dewa from 192.168.1.10 port 51240 ssh2
Dec  7 08:12:09 myserver sshd[1051]: Accepted password for dewa from 192.168.1.10 port 51244 ssh2
Dec  7 08:20:00 myserver sshd[1060]: Connection closed by 203.0.113.7 port 52160 [preauth]
"""

SAMPLE_CLEAN = """\
Dec  7 08:09:15 myserver sshd[1040]: Accepted publickey for dewa from 192.168.1.10 port 51234 ssh2: RSA SHA256:abc
Dec  7 08:09:16 myserver sshd[1040]: pam_unix(sshd:session): session opened for user dewa by (uid=0)
Dec  7 08:12:01 myserver sshd[1050]: Failed password for dewa from 192.168.1.10 port 51240 ssh2
Dec  7 08:12:09 myserver sshd[1051]: Accepted password for dewa from 192.168.1.10 port 51244 ssh2
Dec  7 09:30:44 myserver sshd[1100]: Accepted publickey for admin from 192.168.1.20 port 60100 ssh2: ED25519 SHA256:def
Dec  7 10:02:31 myserver sshd[1110]: Connection closed by 192.168.1.20 port 60108 [preauth]
"""

SAMPLE_YEAR = 2026


def load_sample(name):
    if name == "attack":
        return SAMPLE_ATTACK, SAMPLE_YEAR
    return SAMPLE_CLEAN, SAMPLE_YEAR


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Flag SSH brute-force attacks in your own auth logs.")
    parser.add_argument("logfile", nargs="?",
                        help="path to an SSH auth log (e.g. /var/log/auth.log)")
    parser.add_argument("--sample", action="store_true",
                        help="analyse the bundled attack log (no file needed)")
    parser.add_argument("--sample-clean", action="store_true",
                        help="analyse the bundled clean log (no file needed)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failed logins in the window that flag an IP "
                             "(default: 5)")
    parser.add_argument("--window", type=int, default=10,
                        help="rolling window in minutes (default: 10)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year to assume for syslog dates, which carry "
                             "no year (default: current year)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    args = parser.parse_args(argv)

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if args.window < 1:
        parser.error("--window must be at least 1 minute")

    if args.sample and args.sample_clean:
        parser.error("pick one of --sample or --sample-clean")

    if args.sample or args.sample_clean:
        if args.logfile:
            parser.error("a sample and a log file cannot be combined")
        text, year = load_sample("attack" if args.sample else "clean")
        events, stats = parse_log(text, year)
    else:
        if not args.logfile:
            parser.error("give a log file, or use --sample / --sample-clean")
        try:
            with open(args.logfile, "r", encoding="utf-8",
                      errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"error: cannot read {args.logfile}: {exc}", file=sys.stderr)
            return 2
        events, stats = parse_log(text, args.year)

    ip_reports = analyse(events, args.threshold, args.window)
    report = build_report(events, stats, ip_reports,
                          args.threshold, args.window)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report), end="")
    return 1 if report["attackers"] else 0


if __name__ == "__main__":
    sys.exit(main())
