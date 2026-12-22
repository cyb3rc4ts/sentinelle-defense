"""One test per bug found in review, so none of them comes back."""
import contextlib
import io
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from unittest import mock

from defense import agent
from defense.__main__ import main
from defense.agent import send
from defense.notify import message
from defense.parser import parse_line
from defense.rules import Alert, detect
from defense.server import create_server

from .test_server import ATTACKER, KEY, Case, DashboardTest, line


def has_ipv6():
    try:
        with socket.create_server(("::1", 0), family=socket.AF_INET6):
            return True
    except OSError:
        return False


class UnblockTest(Case):
    def block(self, ago=0):
        self.store.add_batch("web1", "1", [line(ago=ago)] * 5)
        self.store.analyze()
        self.assertIn(ATTACKER, self.store.blocks())

    def test_holds_when_an_agent_clock_runs_fast(self):
        self.block(ago=-200)
        self.store.unblock(ATTACKER)
        self.store.add_batch("web1", "2", [line(ago=-200)])
        self.store.analyze()
        self.assertEqual(self.store.blocks(), {})

    def test_holds_when_clicked_during_an_analysis(self):
        self.block()
        self.store.add_batch("web1", "2", [line()] * 5)

        def unblock_meanwhile(*args):
            alerts = detect(*args)
            self.store.unblock(ATTACKER)
            return alerts

        with mock.patch("defense.store.detect", unblock_meanwhile):
            self.store.analyze()
        self.assertEqual(self.store.blocks(), {})


class DataTest(Case):
    @unittest.skipUnless(os.name == "posix", "file modes")
    def test_database_is_private(self):
        self.assertEqual(os.stat(self.path("test.db")).st_mode & 0o077, 0)

    def test_dates_far_in_the_future_are_dropped(self):
        self.store.add_batch("web1", "1", [line(ago=-10 * 86400)])
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone(), (0,))

    def test_repeated_message_cannot_flood_memory(self):
        repeated = ("Dec 21 10:00:00 srv sshd[7]: message repeated 9999 times: "
                    "[ Failed password for root from 203.0.113.9 port 22 ssh2]")
        self.assertEqual(len(parse_line(repeated)), 100)

    def test_account_name_cannot_inject_into_the_webhook(self):
        name = "``` @all [click](http://x)"
        text = message([Alert("high", "distributed attack", "", datetime.now(), 5, name)])
        self.assertTrue(text.startswith("```\n") and text.endswith("\n```"))
        self.assertEqual(text.count("```"), 2)  # the name cannot leave the code block


class CliTest(Case):
    def run_main(self, *argv):
        with contextlib.redirect_stderr(io.StringIO()):
            return main(list(argv))

    def test_new_password_keeps_the_role(self):
        db = self.path("test.db")
        with mock.patch("getpass.getpass", return_value="long enough password"):
            self.run_main("user", "add", "alice", "--role", "admin", "--db", db)
            self.run_main("user", "add", "alice", "--db", db)
        self.assertEqual(self.store.user("alice")[0], "admin")

    def test_missing_files_give_a_message_not_a_traceback(self):
        missing = self.path("nope.json")
        for argv in (["scan", "x.log", "--rules", missing], ["server", "--keys", missing]):
            with self.assertRaises(SystemExit):
                self.run_main(*argv)

    def test_agent_refuses_plain_http_at_startup(self):
        with mock.patch.dict(os.environ, {"SENTINELLE_KEY": KEY}), \
                mock.patch("defense.agent.run") as run:
            with self.assertRaises(SystemExit):
                self.run_main("agent", "x.log", "--url", "http://server", "--machine", "web1")
        run.assert_not_called()


class Stop(Exception):
    pass


class AgentLoopTest(unittest.TestCase):
    def test_shipping_errors_do_not_slow_down_the_firewall(self):
        clock, synced = [1000.0], []

        def sleep(seconds):
            clock[0] += seconds
            if clock[0] > 1600:
                raise Stop

        def fetch(*args):
            synced.append(clock[0])
            return {}

        with mock.patch.object(agent.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(agent.time, "sleep", sleep), \
                mock.patch.object(agent, "fetch_blocks", fetch), \
                mock.patch.object(agent, "ship_once", side_effect=OSError("unreadable")), \
                contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(Stop):
            agent.run("log", "state", "url", "web1", KEY)
        self.assertLessEqual(max(b - a for a, b in zip(synced, synced[1:])), 11)


class CookieTest(DashboardTest):
    def test_cookies_of_other_local_apps_are_ignored(self):
        cookie = self.sign_in("alice")[0]
        page = self.request(cookie='prefs={"dark":true}; ' + cookie)[2]
        self.assertNotIn('action="/login"', page)


class Ipv6Test(Case):
    @unittest.skipUnless(has_ipv6(), "no IPv6 here")
    def test_server_and_agent_over_ipv6(self):
        port = self.start(create_server(("::1", 0), self.store, {"web1": KEY}))
        send(f"http://[::1]:{port}", "web1", KEY, "1", [line()])
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone(), (1,))


# only the new test from the dashboard class, not all the inherited ones again
for name in [n for n in vars(DashboardTest) if n.startswith("test_")]:
    setattr(CookieTest, name, None)
del DashboardTest, Case


class StartupErrors(unittest.TestCase):
    def test_bad_configuration_exits_with_a_message_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            keys = os.path.join(directory, "keys.json")
            with open(keys, "w") as f:
                f.write("{}")
            args = [sys.executable, "-m", "defense", "server", "--keys", keys,
                    "--db", os.path.join(directory, "x.db"), "--host", "0.0.0.0"]
            done = subprocess.run(args, capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 1)
        self.assertIn("cannot start the server", done.stderr)
        self.assertNotIn("Traceback", done.stderr)
