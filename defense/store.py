"""Everything the server remembers, in one SQLite file."""
import os
import sqlite3
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from .firewall import protected
from .parser import Event, normalize_ip, parse_line
from .rules import ONE_HOUR, SHARED_LOGIN, Thresholds, detect

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS batches(id TEXT PRIMARY KEY, received REAL);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date REAL, ip TEXT, account TEXT, success INT, machine TEXT);
CREATE INDEX IF NOT EXISTS events_by_date ON events(date);
CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY, severity TEXT, rule TEXT, ip TEXT, account TEXT,
    first REAL, last REAL, count INT);
CREATE INDEX IF NOT EXISTS alerts_by_key ON alerts(rule, ip, account);
CREATE TABLE IF NOT EXISTS blocks(ip TEXT PRIMARY KEY, expires REAL, seen REAL);
CREATE TABLE IF NOT EXISTS forgiven(ip TEXT PRIMARY KEY, last_event INT);
CREATE TABLE IF NOT EXISTS machines(name TEXT PRIMARY KEY, seen REAL);
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, role TEXT, password TEXT);
CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY, date REAL, who TEXT, action TEXT, detail TEXT);
"""
RETENTION = timedelta(days=7)
RECENT = 3600  # older alerts are recorded, but nobody is notified
CLOCK_DRIFT = 86400  # a line dated further ahead than this is nonsense


class Store:
    def __init__(self, path):
        # it holds password hashes: nobody else gets to read it (-wal and -shm follow)
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        try:
            os.chmod(path, 0o600)
        except PermissionError:  # not ours to change, but say so
            print(f"warning: cannot restrict {path}, check who can read it", file=sys.stderr)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()
        self.cursor = 0  # last event already analysed; after a restart, look again
        self.next_purge = 0

    def close(self):
        self.db.close()

    def _query(self, sql, params=()):
        with self.lock:
            return self.db.execute(sql, params).fetchall()

    def add_batch(self, machine, batch, lines):
        # a date far ahead would never be purged
        horizon = time.time() + CLOCK_DRIFT
        events = [e for line in lines for e in parse_line(line)
                  if e.date.timestamp() < horizon]
        with self.lock, self.db:  # the whole batch goes in, or nothing does
            new = self.db.execute("INSERT OR IGNORE INTO batches VALUES(?,?)",
                                  (f"{machine}:{batch}", time.time())).rowcount
            if new:  # otherwise: resent or replayed, already counted
                self.db.executemany(
                    "INSERT INTO events(date,ip,account,success,machine) VALUES(?,?,?,?,?)",
                    [(e.date.timestamp(), e.ip, e.account, e.success, machine)
                     for e in events])

    def analyze(self, block_seconds=3600, never=(), thresholds=Thresholds()):
        """All machines together: that is where distributed attacks show up.

        Only runs when something new arrived, but then looks far enough back to
        rebuild the windows, even for lines that arrived hours late.
        Returns the new alerts.
        """
        [(newest, oldest)] = self._query(
            "SELECT max(id), min(date) FROM events WHERE id > ?", (self.cursor,))
        fresh = []
        if newest is not None:
            window = timedelta(minutes=thresholds.window_minutes)
            since = oldest - (max(ONE_HOUR, window) + window).total_seconds()
            # what had arrived when an administrator unblocked an address is forgiven
            rows = self._query(
                "SELECT date, ip, account, success FROM events AS e WHERE date >= ? "
                "AND id > IFNULL((SELECT last_event FROM forgiven WHERE ip = e.ip), 0)", (since,))
            alerts = detect(
                [Event(datetime.fromtimestamp(d, timezone.utc), ip, account, bool(ok))
                 for d, ip, account, ok in rows], thresholds)
            now = time.time()
            with self.lock, self.db:
                for alert in alerts:
                    if self._save(alert) and now - alert.last.timestamp() <= RECENT:
                        fresh.append(alert)
                    # an old attack read from an old log is not worth blocking anymore
                    if (alert.ip and alert.rule != SHARED_LOGIN and now - alert.last.timestamp() <= block_seconds
                            and not protected(alert.ip, never)):
                        self._block(alert.ip, alert.last.timestamp(), block_seconds, newest)
            self.cursor = newest
        if time.monotonic() >= self.next_purge:
            self.purge()
            self.next_purge = time.monotonic() + 3600
        return fresh

    def _save(self, alert):
        """Extends a known alert if they overlap. Returns True for a new one."""
        first, last = alert.date.timestamp(), alert.last.timestamp()
        gap = alert.gap.total_seconds()
        known = self.db.execute(
            "SELECT id FROM alerts WHERE rule=? AND ip=? AND account=? "
            "AND first <= ? AND last >= ?",
            (alert.rule, alert.ip, alert.account, last + gap, first - gap)).fetchone()
        if known:
            self.db.execute(
                "UPDATE alerts SET first=min(first,?), last=max(last,?), count=max(count,?) "
                "WHERE id=?", (first, last, alert.count, known[0]))
            return False
        self.db.execute(
            "INSERT INTO alerts(severity,rule,ip,account,first,last,count) "
            "VALUES(?,?,?,?,?,?,?)",
            (alert.severity, alert.rule, alert.ip, alert.account, first, last, alert.count))
        return True

    def _block(self, ip, seen, duration, newest):
        now = time.time()
        active = self.db.execute("SELECT 1 FROM blocks WHERE ip=? AND expires > ?",
                                 (ip, now)).fetchone()
        # (re)block only if something happened since the last time
        # and not if someone unblocked it while we were analysing: one statement, so
        # that "defense unblock", in another process, cannot slip in between
        changed = self.db.execute(
            "INSERT INTO blocks(ip,expires,seen) SELECT ?,?,? WHERE NOT EXISTS("
            "SELECT 1 FROM forgiven WHERE ip=? AND last_event >= ?) "
            "ON CONFLICT(ip) DO UPDATE SET expires=excluded.expires, seen=excluded.seen "
            "WHERE excluded.seen > seen",
            (ip, now + duration, seen, ip, newest)).rowcount
        if changed and not active:
            self._audit("system", "block", ip)

    def blocks(self):
        """Blocked addresses and seconds left."""
        now = time.time()
        rows = self._query("SELECT ip, expires FROM blocks WHERE expires > ?", (now,))
        return {ip: int(expires - now) for ip, expires in rows}

    def unblock(self, ip, who="cli"):
        try:
            ip = normalize_ip(ip)  # "2001:DB8::1" must find "2001:db8::1"
        except ValueError:
            return False
        with self.lock, self.db:
            done = self.db.execute("DELETE FROM blocks WHERE ip=? AND expires > ?",
                                   (ip, time.time())).rowcount
            if done:
                self.db.execute("INSERT OR REPLACE INTO forgiven "
                                "SELECT ?, IFNULL(max(id), 0) FROM events", (ip,))
                self._audit(who, "unblock", ip)
        return bool(done)

    def alerts(self, limit=-1):
        """Most recent last."""
        rows = self._query(
            "SELECT severity, rule, ip, account, first, last, count FROM alerts "
            "ORDER BY last DESC LIMIT ?", (limit,))
        return rows[::-1]

    def saw_machine(self, name):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO machines VALUES(?,?)", (name, time.time()))

    def forget_machine(self, name):
        with self.lock, self.db:
            self.db.execute("DELETE FROM machines WHERE name=?", (name,))

    def machines(self):
        return self._query("SELECT name, seen FROM machines ORDER BY name")

    def set_user(self, name, role, password_hash, who="cli"):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO users VALUES(?,?,?)",
                            (name, role, password_hash))
            self._audit(who, "set user", f"{name} ({role})")

    def remove_user(self, name, who="cli"):
        with self.lock, self.db:
            done = self.db.execute("DELETE FROM users WHERE name=?", (name,)).rowcount
            if done:
                self._audit(who, "remove user", name)
        return bool(done)

    def user(self, name):
        rows = self._query("SELECT role, password FROM users WHERE name=?", (name,))
        return rows[0] if rows else None

    def users(self):
        return self._query("SELECT name, role FROM users ORDER BY name")

    def _audit(self, who, action, detail=""):
        self.db.execute("INSERT INTO audit(date,who,action,detail) VALUES(?,?,?,?)",
                        (time.time(), who, action, detail))

    def audit(self, who, action, detail=""):
        with self.lock, self.db:
            self._audit(who, action, detail)

    def audit_log(self, limit=-1):
        """Most recent first."""
        return self._query(
            "SELECT date, who, action, detail FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    def purge(self):
        """Alerts and the audit log stay: they are the history."""
        limit = time.time() - RETENTION.total_seconds()
        with self.lock, self.db:
            self.db.execute("DELETE FROM events WHERE date < ?", (limit,))
            self.db.execute("DELETE FROM batches WHERE received < ?", (limit,))
            self.db.execute("DELETE FROM blocks WHERE expires < ? AND seen < ?",
                            (time.time(), limit))
            # nothing left to forgive once those events are gone
            self.db.execute("DELETE FROM forgiven WHERE last_event < "
                            "(SELECT min(id) FROM events)")
