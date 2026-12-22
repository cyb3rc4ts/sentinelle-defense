import ipaddress
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

from defense.accounts import check_password, hash_password
from defense.agent import fetch_blocks, send, ship_once
from defense.dashboard import create_dashboard
from defense.firewall import script
from defense.notify import message
from defense.protocol import sign, verify
from defense.server import create_server
from defense.store import Store

KEY = "ab" * 32
ATTACKER = "203.0.113.9"


def line(account="root", state="Failed", ago=0):
    date = (datetime.now().astimezone() - timedelta(seconds=ago)).isoformat()
    return f"{date} srv sshd[1]: {state} password for {account} from {ATTACKER} port 22 ssh2"


class Case(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.store = Store(self.path("test.db"))
        self.addCleanup(self.store.close)

    def path(self, name):
        return os.path.join(self.folder.name, name)

    def start(self, server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_port

    def write(self, path, lines, mode="a"):
        with open(path, mode) as f:
            f.writelines(text + "\n" for text in lines)


class StoreTest(Case):
    def test_long_attack_stays_one_alert(self):
        for i, ago in enumerate((4 * 3600, 4 * 3600, 100, 0)):
            self.store.add_batch("web1", str(i), [line(ago=ago)] * 5)
            self.store.analyze()
        self.store.add_batch("web1", "again", [line()])
        self.store.analyze()
        self.assertEqual(len(self.store.alerts()), 2)  # four hours ago, and now

    def test_late_lines_are_analysed_but_not_blocked(self):
        self.store.analyze()
        self.store.add_batch("web1", "1", [line(ago=5 * 3600)] * 5)
        self.assertEqual(self.store.analyze(), [])  # too old to notify anyone
        self.assertEqual(len(self.store.alerts()), 1)
        self.assertEqual(self.store.blocks(), {})

    def test_unblock_forgives_the_past(self):
        self.store.add_batch("web1", "1", [line(ago=1)] * 5)
        self.assertEqual(len(self.store.analyze()), 1)
        self.assertIn(ATTACKER, self.store.blocks())
        self.assertTrue(self.store.unblock(f"::ffff:{ATTACKER}", "alice"))
        time.sleep(0.01)
        self.store.add_batch("web1", "2", [line()])  # one typo is not an attack
        self.store.analyze()
        self.assertEqual(self.store.blocks(), {})
        time.sleep(0.01)
        self.store.add_batch("web1", "3", [line()] * 5)  # this is
        self.store.analyze()
        self.assertIn(ATTACKER, self.store.blocks())
        self.assertEqual([row[2] for row in self.store.audit_log()],
                         ["block", "unblock", "block"])

    def test_protected_network(self):
        self.store.add_batch("web1", "1", [line()] * 5)
        self.store.analyze(never=[ipaddress.ip_network("203.0.113.0/24")])
        self.assertEqual(self.store.blocks(), {})

    def test_purge(self):
        with self.store.db:
            self.store.db.execute("INSERT INTO batches VALUES('old', 0)")
            self.store.db.execute("INSERT INTO blocks VALUES('203.0.113.1', 0, 0)")
        self.store.purge()
        for table in ("batches", "blocks"):
            self.assertEqual(self.store.db.execute(f"SELECT * FROM {table}").fetchall(), [])


class AgentTest(Case):
    def setUp(self):
        super().setUp()
        server = create_server(("127.0.0.1", 0), self.store, {"web1": KEY, "web2": KEY})
        self.url = f"http://127.0.0.1:{self.start(server)}/"  # trailing slash on purpose
        self.log, self.state = self.path("auth.log"), self.path("agent.state")

    def ship_all(self):
        while ship_once(self.log, self.state, self.url, "web1", KEY):
            pass

    def count(self):
        return self.store.db.execute("SELECT count(*) FROM events").fetchone()[0]

    def test_attack_spread_over_two_machines(self):
        for machine in ("web1", "web2"):  # 3 failures each: invisible on its own
            self.write(self.path(machine), [line()] * 3)
            ship_once(self.path(machine), self.path(machine + ".state"), self.url, machine, KEY)
        self.store.analyze()
        [alert] = self.store.alerts()
        self.assertEqual((alert[1], alert[6]), ("brute force", 6))
        self.assertIn(ATTACKER, fetch_blocks(self.url, "web2", KEY))

    def test_rename_rotation(self):
        self.write(self.log, [line("a")] * 3)
        self.ship_all()
        self.write(self.log, [line("b")] * 2)  # written just before the rotation
        os.rename(self.log, self.log + "-20261222")
        self.write(self.log, [line("c")], "w")
        self.ship_all()
        self.assertEqual(self.count(), 6)

    def test_copytruncate_rotation(self):
        self.write(self.log, [line("a")] * 3)
        self.ship_all()
        self.write(self.log, [line("b")] * 2)
        shutil.copy(self.log, self.log + ".1")
        self.write(self.log, [line("c", ago=-1)] * 8, "w")  # already longer than what we read
        self.ship_all()
        self.assertEqual(self.count(), 13)

    def test_damaged_state_and_half_written_line(self):
        for expected, content in enumerate(("{damaged", "[]"), 1):
            self.write(self.state, [content], "w")
            self.write(self.log, [line()], "w")
            with open(self.log, "a") as f:
                f.write("half a li")
            self.ship_all()
            self.assertEqual(self.count(), expected)  # the half line is never sent

    def test_retry_after_outage_counts_once(self):
        self.write(self.log, [line()] * 3)
        with self.assertRaises(OSError):
            ship_once(self.log, self.state, "http://127.0.0.1:1", "web1", KEY)
        self.write(self.log, [line()])
        self.ship_all()
        self.assertEqual(self.count(), 4)

    def test_replayed_batch(self):
        for _ in range(3):
            send(self.url, "web1", KEY, "same", [line()] * 2)
        self.assertEqual(self.count(), 2)

    def test_wrong_key_and_plain_http(self):
        with self.assertRaises(urllib.error.HTTPError) as error:
            send(self.url, "web1", "cd" * 32, "1", [line()])
        self.assertEqual(error.exception.code, 401)
        error.exception.close()
        with self.assertRaises(ValueError):
            send("http://10.0.0.1", "web1", KEY, "1", [])

    def test_signature(self):
        date = str(int(time.time()))
        signature = sign(KEY, "web1", "/v1/blocks", date, body=b"{}")
        self.assertTrue(verify(KEY, "web1", "/v1/blocks", date, b"{}", signature))
        self.assertFalse(verify(KEY, "web1", "/v1/batches", date, b"{}", signature))
        self.assertFalse(verify(KEY, "web1", "/v1/blocks", "9" * 400, b"{}", signature))

    def test_connection_limit(self):
        server = create_server(("127.0.0.1", 0), self.store, {}, maximum=1)
        port = self.start(server)
        with socket.create_connection(("127.0.0.1", port)):  # takes the only slot
            with socket.create_connection(("127.0.0.1", port), timeout=5) as refused:
                self.assertEqual(refused.recv(1), b"")

    @unittest.skipUnless(shutil.which("openssl"), "openssl is needed to make a certificate")
    def test_tls(self):
        cert, key = self.path("cert.pem"), self.path("key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        server = create_server(("127.0.0.1", 0), self.store, {"web1": KEY}, cert, key)
        url = f"https://127.0.0.1:{self.start(server)}"
        send(url, "web1", KEY, "1", [line()], ca=cert)
        self.assertEqual(self.count(), 1)
        with self.assertRaises(urllib.error.URLError):
            send(url, "web1", KEY, "2", [line()])  # unknown authority


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class DashboardTest(Case):
    PASSWORD = "correct horse battery"

    def setUp(self):
        super().setUp()
        self.store.set_user("alice", "admin", hash_password(self.PASSWORD))
        self.store.set_user("bob", "viewer", hash_password(self.PASSWORD))
        port = self.start(create_dashboard(("127.0.0.1", 0), self.store))
        self.url = f"http://127.0.0.1:{port}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)

    def request(self, path="/", form=None, cookie=""):
        data = urllib.parse.urlencode(form).encode() if form else None
        request = urllib.request.Request(self.url + path, data, {"Cookie": cookie})
        try:
            response = self.opener.open(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.headers, response.read().decode()

    def sign_in(self, name):
        status, headers, _ = self.request("/login", {"name": name, "password": self.PASSWORD})
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"].split(";")[0]
        page = self.request(cookie=cookie)[2]
        return cookie, page.split('name="csrf" value="')[1].split('"')[0], page

    def test_passwords(self):
        stored = hash_password("s3cret-enough")
        self.assertTrue(check_password("s3cret-enough", stored))
        self.assertFalse(check_password("something else", stored))
        self.assertFalse(check_password("s3cret-enough", None))

    def test_roles_and_csrf(self):
        self.store.add_batch("web1", "1", [line("<script>")] * 5 + [line("<script>", "Accepted")])
        self.store.analyze()
        cookie, csrf, page = self.sign_in("bob")
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("Unblock", page)
        form = {"ip": ATTACKER, "csrf": csrf}
        self.assertEqual(self.request("/unblock", form, cookie)[0], 403)

        cookie, csrf, page = self.sign_in("alice")
        self.assertIn("Unblock", page)
        self.assertEqual(self.request("/unblock", {"ip": ATTACKER, "csrf": "x"}, cookie)[0], 403)
        self.assertIn(ATTACKER, self.store.blocks())
        self.assertEqual(self.request("/unblock", {"ip": ATTACKER, "csrf": csrf}, cookie)[0], 303)
        self.assertEqual(self.store.blocks(), {})

    def test_removed_user_loses_the_session(self):
        cookie = self.sign_in("alice")[0]
        self.store.remove_user("alice")
        self.assertIn('action="/login"', self.request(cookie=cookie)[2])

    def test_login_is_rate_limited(self):
        wrong = {"name": "alice", "password": "nope"}
        self.assertEqual([self.request("/login", wrong)[0] for _ in range(6)],
                         [401] * 5 + [429])


class OutputTest(unittest.TestCase):
    def test_firewall_script(self):
        never = [ipaddress.ip_network("10.0.0.0/8")]
        refused = {"10.1.1.1": 60, "127.0.0.1": 60, "fe80::1%} flush ruleset": 60}
        self.assertNotIn("add element", script(refused, never))
        text = script({"203.0.113.9": 60, "2001:db8::1": 60}, ports=(22, 2222))
        self.assertIn("tcp dport { 22, 2222 } drop", text)
        self.assertIn("blocked6 { 2001:db8::1 timeout 60s }", text)

    def test_webhook_cannot_ping_everyone(self):
        from defense.rules import Alert
        alert = Alert("high", "distributed attack", "", datetime.now(), 5, "<!channel>")
        self.assertNotIn("<!channel>", message([alert]))
