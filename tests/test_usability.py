import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timedelta

from tests.test_server import Case


def sshd(address, state="Failed", account="root"):
    date = (datetime.now().astimezone() - timedelta(seconds=5)).isoformat()
    return f"{date} srv sshd[1]: {state} password for {account} from {address} port 22 ssh2"


class LockoutTest(Case):
    def test_admin_typo_during_a_botnet_is_not_blocked(self):
        lines = [sshd(f"198.51.100.{i}") for i in range(5)]
        lines += [sshd("192.0.2.44"), sshd("192.0.2.44", "Accepted")]
        self.store.add_batch("web1", "1", lines)
        rules = [alert.rule for alert in self.store.analyze()]
        self.assertIn("login during distributed attack", rules)
        self.assertEqual(self.store.blocks(), {})


class MessageTest(Case):
    def run_defense(self, *arguments, **extra):
        return subprocess.run([sys.executable, "-m", "defense", *arguments],
                              capture_output=True, timeout=20, **extra)

    def test_startup_errors_are_messages(self):
        keys = self.path("keys.json")
        with open(keys, "w") as f:
            json.dump({"web1": "ab" * 32}, f)
        for wrong in (["--host", "0.0.0.0"], ["--cert", self.path("absent.pem")],
                      ["--db", self.path("no/such/folder.db")]):
            done = self.run_defense("server", "--keys", keys, "--db", self.path("a.db"),
                                    *wrong)
            self.assertIn(b"cannot start", done.stderr, wrong)
            self.assertNotIn(b"Traceback", done.stderr, wrong)

    def test_output_that_cannot_hold_every_character(self):
        log = self.path("auth.log")
        self.write(log, [])
        with open(log, "w", encoding="utf-8") as f:
            f.write((sshd("203.0.113.9") + "\n") * 5)
            f.write(sshd("203.0.113.9", "Accepted", "\u0430dmin") + "\n")
        done = self.run_defense("scan", log, env=dict(os.environ, PYTHONIOENCODING="cp1252"))
        self.assertEqual(done.returncode, 3, done.stderr)

    def test_scan_reads_standard_input(self):
        log = (sshd("203.0.113.9") + "\n") * 5
        done = self.run_defense("scan", "-", input=log.encode())
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn(b"brute force", done.stdout)
