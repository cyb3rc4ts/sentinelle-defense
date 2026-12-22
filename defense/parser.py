"""Reads OpenSSH log lines, in classic syslog or ISO 8601 format."""
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

# Careful: the account name is chosen by the attacker and may well contain
# "from 1.2.3.4 port 22 ssh2". The greedy ".*" and the "$" make sure we always keep
# the last "from", the one sshd wrote itself.
#
# Failed "publickey" attempts are ignored on purpose: a normal client often tries
# several keys before finding the right one.
LINE = re.compile(
    r"^(?P<date>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d+ [\d:]{8}) \S+ "
    r"sshd(?:-session|-auth)?\[\d+\]: "
    r"(?:message repeated (?P<repeats>\d{1,4}) times: \[ )?"
    r"(?P<state>Failed (?:password|keyboard-interactive/pam)"
    r"|Accepted (?:password|publickey|keyboard-interactive/pam)) for "
    r"(?:invalid user )?(?P<account>.*) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?\]?$"
)
# a single line must not be able to stand for millions of events
REPEATS_MAX = 100
SYSLOG_DATE = re.compile(r"^[A-Z][a-z]{2} +\d+ [\d:]{8}")


class Event(NamedTuple):
    date: datetime  # always UTC, so servers in different timezones can be compared
    ip: str
    account: str
    success: bool


def parse_date(text, now):
    """`now` is local time, naive: it only serves to guess the missing year."""
    if text[0].isdigit():
        # before Python 3.11, fromisoformat understands neither "Z" nor "+0100"
        text = re.sub(r"Z$", "+00:00", text)
        text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
        return datetime.fromisoformat(text).astimezone(timezone.utc)

    # syslog does not record the year: try this one, then the previous one
    for year in (now.year, now.year - 1):
        try:
            date = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue  # typically a February 29th
        if date <= now + timedelta(days=1):
            return date.astimezone(timezone.utc)
    raise ValueError(f"unreadable date: {text}")


def stamp(line, now=None):
    """Syslog dates carry no timezone: add ours before the line leaves this machine."""
    match = SYSLOG_DATE.match(line)
    if not match:
        return line
    try:
        date = parse_date(match[0], now or datetime.now())
    except (ValueError, OverflowError):
        return line
    return date.astimezone().isoformat() + line[match.end():]


def normalize_ip(text):
    ip = ipaddress.ip_address(text.split("%")[0])  # fe80::1%eth0
    # ::ffff:10.0.0.1 and 10.0.0.1 are the same machine
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def parse_line(line, now=None):
    """Returns the events found in a line (empty list if it is none of our business)."""
    match = LINE.match(line.rstrip())
    if not match:
        return []
    try:
        ip = normalize_ip(match["ip"])
        date = parse_date(match["date"], now or datetime.now())
    except (ValueError, OverflowError):  # absurd dates included
        return []
    event = Event(date, ip, match["account"], match["state"].startswith("Accepted"))
    return [event] * min(int(match["repeats"] or 1), REPEATS_MAX)
