"""Follows a log and ships sshd lines to the server, without losing any if it is down."""
import glob
import hashlib
import hmac
import http.client
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlsplit

from .firewall import apply, script
from .parser import stamp
from .protocol import sign

LINE_MAX = 8192
HEAD = 128
SYNC_EVERY = 10
# network down, nft failing, garbage answered: all worth another try
ERRORS = (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException)


def load_state(path):
    try:
        with open(path) as f:
            state = json.load(f)
        return {"inode": int(state["inode"]), "start": int(state["start"]),
                "end": int(state["end"]), "head": str(state["head"])}
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        return {}  # missing or damaged: read everything again


def save_state(path, state):
    with open(path + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(path + ".tmp", path)


def head_of(f, length):
    """Fingerprint of the beginning of a file, to recognise it after a rotation."""
    f.seek(0)
    return hashlib.sha256(f.read(min(length, HEAD))).hexdigest()


def continues(path, state):
    """Does this file still hold what we have already read?"""
    try:
        with open(path, "rb") as f:
            return (os.fstat(f.fileno()).st_size >= state["end"]
                    and head_of(f, state["end"]) == state["head"])
    except OSError:
        return False


def pick_source(log, state):
    """The log itself, or the rotated file we have not finished reading."""
    if not state:
        return log
    if (os.path.exists(log) and os.stat(log).st_ino == state["inode"]
            and continues(log, state)):
        return log
    # renamed (same inode) or copied then truncated (same beginning)
    rotated = [p for p in glob.glob(glob.escape(log) + "?*") if not p.endswith(".gz")]
    rotated.sort(key=lambda p: os.stat(p).st_ino != state["inode"])
    return next((p for p in rotated if continues(p, state)), log)


def read_lines(f, start, limit):
    """Up to one batch of complete sshd lines, and where it stops."""
    f.seek(start)
    lines, end, volume = [], start, 0
    while len(lines) < 500 and volume < 100_000 and (limit is None or end < limit):
        raw, too_long = f.readline(LINE_MAX), False
        while len(raw) == LINE_MAX and not raw.endswith(b"\n"):
            raw, too_long = f.readline(LINE_MAX), True
        if not raw.endswith(b"\n"):
            break  # still being written
        end = f.tell()
        if not too_long and b"sshd" in raw:
            lines.append(raw.decode("utf-8", "replace").rstrip("\n"))
            volume += len(raw)
    return lines, end


def check_url(url):
    target = urlsplit(url)
    if target.scheme != "https" and not (
            target.scheme == "http" and target.hostname in ("127.0.0.1", "::1")):
        raise ValueError("the agent requires https")


def post(url, path, machine, key, data, ca=None):
    """Sends a signed request, returns (body, its signature, ours)."""
    check_url(url)
    body = json.dumps(data).encode()
    date = str(int(time.time()))
    signature = sign(key, machine, path, date, body=body)
    request = urllib.request.Request(url.rstrip("/") + path, body, {
        "X-Machine": machine, "X-Date": date, "X-Signature": signature})
    context = ssl.create_default_context(cafile=ca) if url.startswith("https:") else None
    with urllib.request.urlopen(request, timeout=10, context=context) as response:
        return response.read(10_000_000), response.headers.get("X-Signature", ""), signature


def send(url, machine, key, batch, lines, ca=None):
    post(url, "/v1/batches", machine, key, {"batch": batch, "lines": lines}, ca)


def fetch_blocks(url, machine, key, ca=None):
    body, received, sent = post(url, "/v1/blocks", machine, key, {}, ca)
    # tied to our request, so an old answer cannot be served again
    if not hmac.compare_digest(sign(key, "response", sent, body=body).encode(),
                               received.encode()):
        raise ValueError("badly signed response from the server")
    return json.loads(body)


def ship_once(log, state_path, url, machine, key, ca=None):
    """Ships one batch. Returns False when there is nothing left to read."""
    state = load_state(state_path)
    source = pick_source(log, state)
    with open(source, "rb") as f:
        info = os.fstat(f.fileno())
        same = bool(state) and continues(source, state)
        start = state["start"] if same else 0
        # a batch already tried keeps the same bounds, so the server recognises it
        limit = state["end"] if same and state["end"] > start else None
        lines, end = read_lines(f, start, limit)
        head = head_of(f, end)
    if end == start:
        if source != log:  # done with the rotated file, on to the new one
            save_state(state_path, {})
            return True
        return False
    progress = {"inode": info.st_ino, "start": start, "end": end, "head": head}
    save_state(state_path, progress)
    if lines:
        batch = hashlib.sha256(f"{head}:{start}:{end}:{lines}".encode()).hexdigest()
        send(url, machine, key, batch, [stamp(line) for line in lines], ca)
    save_state(state_path, dict(progress, start=end))
    return True


def run(log, state_path, url, machine, key, ca=None, enforce=False, never=(), ports=(22,)):
    delay, next_sync, next_ship, shown = 2, 0, 0, None
    while True:
        # two schedules: a firewall problem must not stop the logs, and backing off
        # on the logs must not delay the blocks
        if time.monotonic() >= next_sync:
            next_sync = time.monotonic() + SYNC_EVERY
            try:
                blocks = fetch_blocks(url, machine, key, ca)
                text = script(blocks, never, ports)
                if enforce:
                    apply(text)
                elif set(blocks) != shown:
                    shown = set(blocks)
                    print("dry run, nothing is applied:", text, sep="\n", flush=True)
            except ERRORS as error:
                print(f"agent: firewall sync: {error}", file=sys.stderr)
        if time.monotonic() >= next_ship:
            try:
                more = ship_once(log, state_path, url, machine, key, ca)
                delay = 2
                next_ship = time.monotonic() + (0 if more else delay)
            except ERRORS as error:
                wrong = getattr(error, "code", 0) == 401
                hint = " (check the key and the clock)" if wrong else ""
                print(f"agent: {error}{hint}", file=sys.stderr)
                delay = min(delay * 2, 60)
                next_ship = time.monotonic() + delay
        time.sleep(max(0, min(next_sync, next_ship) - time.monotonic()))
