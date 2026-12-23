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
