import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
import urllib.error
from datetime import datetime, timedelta

from defense.__main__ import reload_keys
from defense.agent import send
from defense.keys import add_machine, read_keys, remove_machine
from defense.server import create_server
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


class MachineTest(Case):
    def test_add_and_revoke_without_restart(self):
        path, keys = self.path("keys.json"), {}
        first = add_machine(path, "web1")
        date = reload_keys(path, keys, None, self.store)
        url = f"http://127.0.0.1:{self.start(create_server(('127.0.0.1', 0), self.store, keys))}"
        send(url, "web1", first, "1", [])
        remove_machine(path, "web1")
        os.utime(path, ns=(date + 1, date + 1))  # coarse clocks on some file systems
        reload_keys(path, keys, date, self.store)
        with self.assertRaises(urllib.error.HTTPError) as refused:
            send(url, "web1", first, "2", [])
        self.assertEqual(refused.exception.code, 401)
        refused.exception.close()
        self.assertEqual(self.store.machines(), [])

    def test_a_broken_file_keeps_the_previous_keys(self):
        path = self.path("keys.json")
        self.write(path, ["{not json"])
        keys = {"web1": "ab" * 32}
        with contextlib.redirect_stderr(io.StringIO()):
            reload_keys(path, keys, None, self.store)
        self.assertIn("web1", keys)

    @unittest.skipUnless(os.name == "posix", "file modes")
    def test_keys_file_is_private_and_names_are_checked(self):
        path = self.path("keys.json")
        add_machine(path, "web1")
        self.assertEqual(os.stat(path).st_mode & 0o077, 0)
        for wrong in ("web1", "a b", "x\ny", ""):
            with self.assertRaises(ValueError):
                add_machine(path, wrong)
        self.assertEqual(list(read_keys(path)), ["web1"])
