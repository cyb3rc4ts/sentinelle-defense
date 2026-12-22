import gzip
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from defense.parser import Event, normalize_ip, parse_date, parse_line, stamp
from defense.rules import Thresholds, detect, load_thresholds
from defense.scan import read_events


def event(second, account="root", success=False, ip="203.0.113.1"):
    date = datetime(2026, 12, 21, 10, tzinfo=timezone.utc) + timedelta(seconds=second)
    return Event(date, ip, account, success)


def rules(events, thresholds=Thresholds()):
    return [a.rule for a in detect(events, thresholds)]


FAILED = "srv sshd[7]: Failed password for root from 203.0.113.9 port 22 ssh2"


class ParserTest(unittest.TestCase):
    def test_formats(self):
        for date in ("2026-12-21T10:00:00+01:00", "Dec  1 10:00:00"):
            [e] = parse_line(f"{date} {FAILED}")
            self.assertEqual((e.ip, e.account, e.success), ("203.0.113.9", "root", False))

    def test_injection_in_account_name(self):
        [e] = parse_line("Dec 21 10:00:00 srv sshd[7]: Failed password for invalid user "
                         "x from 10.0.0.1 port 1 ssh2 from 203.0.113.9 port 22 ssh2")
        self.assertEqual(e.ip, "203.0.113.9")

    def test_repeated_message(self):
        line = ("Dec 21 10:00:00 srv sshd[7]: message repeated {} times: "
                "[ Failed password for root from 203.0.113.9 port 22 ssh2]")
        self.assertEqual(rules(parse_line(line.format(5))), ["brute force"])
        self.assertEqual(parse_line(line.format(999999999)), [])

    def test_unusual_dates(self):
        now = datetime(2029, 1, 10)
        self.assertEqual(parse_date("Feb 29 12:00:00", now).year, 2028)
        for text in ("2026-12-21T10:00:00Z", "2026-12-21T11:00:00+0100"):
            self.assertEqual(parse_date(text, now).hour, 10)
        self.assertEqual(parse_line(f"0001-01-01T00:00:00+23:00 {FAILED}"), [])

    def test_stamp_keeps_the_instant_and_adds_the_timezone(self):
        line = f"Dec 21 10:00:00 {FAILED}"
        stamped = stamp(line)
        self.assertRegex(stamped, r"^\d{4}-12-21T10:00:00[+-]\d\d:\d\d srv ")
        self.assertEqual(parse_line(stamped), parse_line(line))

    def test_mapped_ipv4(self):
        self.assertEqual(normalize_ip("::ffff:10.0.0.1"), "10.0.0.1")


class RulesTest(unittest.TestCase):
    def test_threshold_and_window(self):
        self.assertEqual(rules([event(i) for i in range(4)]), [])
        self.assertEqual(rules([event(i) for i in range(5)]), ["brute force"])
        self.assertEqual(rules([event(i * 600) for i in range(5)]), [])
        self.assertEqual(rules([event(i) for i in range(3)], Thresholds(failures=3)),
                         ["brute force"])

    def test_spraying(self):
        self.assertEqual(rules([event(i, f"u{i}") for i in range(4)]), ["password spraying"])

    def test_success_after_failures(self):
        alerts = detect([event(i) for i in range(5)] + [event(9, success=True)])
        self.assertEqual(alerts[0].severity, "critical")

    def test_two_separate_attacks(self):
        waves = [event(i) for i in range(5)] + [event(86400 + i) for i in range(5)]
        self.assertEqual(rules(waves), ["brute force", "brute force"])

    def test_slow_brute_force(self):
        self.assertEqual(rules([event(i * 120) for i in range(25)]), ["slow brute force"])

    def test_distributed_attack(self):
        attempts = [event(i, ip=f"198.51.100.{i}") for i in range(5)]
        self.assertEqual(rules(attempts), ["distributed attack"])

    def test_thresholds_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "rules.json")
            for content, valid in (('{"failures": 3}', True), ('{"failure": 3}', False),
                                   ('{"failures": 0}', False), ('{"failures": "3"}', False)):
                with open(path, "w") as f:
                    f.write(content)
                if valid:
                    self.assertEqual(load_thresholds(path).failures, 3)
                else:
                    with self.assertRaises(ValueError):
                        load_thresholds(path)


class ScanTest(unittest.TestCase):
    def test_gzip_and_giant_line(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "auth.log.2.gz")
            with gzip.open(path, "wt") as f:
                f.write("x" * 20_000 + f"\nDec 21 10:00:00 {FAILED}\n")
            self.assertEqual(len(read_events([path])), 1)
