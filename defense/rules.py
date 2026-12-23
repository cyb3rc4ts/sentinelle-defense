"""Detection rules over sliding time windows."""
import json
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from operator import attrgetter
from typing import NamedTuple

SEVERITIES = ["critical", "high", "medium"]
ONE_HOUR = timedelta(hours=1)
# reported, never blocked: see detect()
SHARED_LOGIN = "login during distributed attack"


class Thresholds(NamedTuple):
    failures: int = 5        # from one address, within the window
    accounts: int = 4        # tried by one address, within the window
    addresses: int = 5       # aiming at one account, within the window
    slow_failures: int = 20  # from one address, within an hour
    window_minutes: int = 5


def load_thresholds(path):
    with open(path) as f:
        values = json.load(f)
    if not isinstance(values, dict) or set(values) - set(Thresholds._fields):
        raise ValueError(f"expected only these keys: {', '.join(Thresholds._fields)}")
    if not all(type(v) is int and 0 < v <= 10_000 for v in values.values()):
        raise ValueError("thresholds must be integers between 1 and 10000")
    return Thresholds(**values)


class Alert(NamedTuple):
    severity: str
    rule: str
    ip: str  # empty when the attack comes from several addresses
    date: datetime  # first time the rule was met
    count: int
    account: str = ""
    last: datetime = None  # last time it was met
    gap: timedelta = None  # silence after which this would be a new attack


class Window:
    """Recent failures, and how many different accounts or addresses they involve."""

    def __init__(self, duration, field):
        self.duration = duration
        self.key = attrgetter(field)
        self.failures = deque()
        # kept up to date as we go: recounting on every line would be too slow
        self.distinct = Counter()

    def __len__(self):
        return len(self.failures)

    def add(self, event):
        self.failures.append(event)
        self.distinct[self.key(event)] += 1

    def trim(self, now):
        while self.failures and now - self.failures[0].date > self.duration:
            value = self.key(self.failures.popleft())
            self.distinct[value] -= 1
            if not self.distinct[value]:
                del self.distinct[value]


class Journal:
    """Keeps a single alert for as long as the same attack goes on."""

    def __init__(self):
        self.alerts = []
        self.ongoing = {}  # (rule, ip, account) -> position in self.alerts

    def report(self, severity, rule, ip, date, count, account, gap):
        key = (rule, ip, account)
        position = self.ongoing.get(key)
        if position is None or date - self.alerts[position].last > gap:
            self.ongoing[key] = len(self.alerts)
            self.alerts.append(Alert(severity, rule, ip, date, count, account, date, gap))
        else:
            alert = self.alerts[position]
            self.alerts[position] = alert._replace(count=max(count, alert.count), last=date)

    def sorted(self):
        return sorted(self.alerts, key=lambda a: (SEVERITIES.index(a.severity), a.date))


def detect(events, thresholds=Thresholds()):
    short = timedelta(minutes=thresholds.window_minutes)
    by_ip = defaultdict(lambda: Window(short, "account"))
    by_ip_slow = defaultdict(lambda: Window(ONE_HOUR, "account"))
    by_account = defaultdict(lambda: Window(short, "ip"))
    journal = Journal()

    for e in sorted(events, key=attrgetter("date")):
        fast, slow, target = by_ip[e.ip], by_ip_slow[e.ip], by_account[e.account]
        for window in (fast, slow, target):
            window.trim(e.date)

        if e.success:
            own = (len(fast) >= thresholds.failures
                   or len(fast.distinct) >= thresholds.accounts
                   or len(slow) >= thresholds.slow_failures)
            # one address among many that failed on this account: it may be a bot that
            # guessed right, or an administrator who mistyped while bots were busy
            shared = (e.ip in target.distinct
                      and len(target.distinct) >= thresholds.addresses)
            if own or shared:
                journal.report("critical", "login after failures" if own else SHARED_LOGIN,
                               e.ip, e.date, max(len(fast), len(slow)), e.account, short)
            continue

        for window in (fast, slow, target):
            window.add(e)

        if len(fast) >= thresholds.failures:
            journal.report("medium", "brute force", e.ip, e.date, len(fast), "", short)
        elif len(slow) >= thresholds.slow_failures:
            journal.report("medium", "slow brute force", e.ip, e.date, len(slow), "", ONE_HOUR)

        if len(fast.distinct) >= thresholds.accounts:
            journal.report("high", "password spraying", e.ip, e.date, len(fast.distinct),
                           "", short)

        if len(target.distinct) >= thresholds.addresses:
            journal.report("high", "distributed attack", "", e.date, len(target.distinct),
                           e.account, short)

    return journal.sorted()
