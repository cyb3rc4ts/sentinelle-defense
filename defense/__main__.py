import argparse
import getpass
import ipaddress
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import zlib

from . import __version__, agent
from .accounts import PASSWORD_MIN, ROLES, hash_password
from .dashboard import create_dashboard, when
from .keys import add_machine, read_keys, remove_machine
from .notify import notify
from .protocol import valid_key
from .rules import Thresholds, detect, load_thresholds
from .scan import read_events
from .server import create_server
from .store import Store


def network(text):
    return ipaddress.ip_network(text, strict=False)  # accept 192.168.1.10/24


def port(text):
    value = int(text)
    if not 0 < value < 65536:
        raise argparse.ArgumentTypeError("not a port number")
    return value


def rules_file(path):
    try:
        return load_thresholds(path)
    except (OSError, ValueError) as error:
        raise argparse.ArgumentTypeError(str(error))


def arguments(argv):
    p = argparse.ArgumentParser(prog="defense",
                                description="Detects and blocks SSH attacks across servers.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = p.add_subparsers(dest="command", required=True)
    commands.add_parser("key", help="generate a machine key")

    s = commands.add_parser("server", help="collect, analyse, serve the dashboard")
    s.add_argument("--keys", required=True, help='JSON file {"machine": "key"}')
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=port, default=8443)
    s.add_argument("--cert")
    s.add_argument("--tls-key")
    s.add_argument("--block-minutes", type=int, default=60)
    s.add_argument("--dashboard-host", default="127.0.0.1")
    s.add_argument("--dashboard-port", type=port, default=8444)

    a = commands.add_parser("agent", help="ship a log and block what the server says")
    a.add_argument("log")
    a.add_argument("--url", required=True)
    a.add_argument("--machine", required=True)
    a.add_argument("--state", default="agent.state")
    a.add_argument("--ca", help="certificate authority of the server, if private")
    a.add_argument("--apply", action="store_true",
                   help="really change the firewall (default: dry run, only print)")
    a.add_argument("--ssh-port", type=port, action="append", help="default: 22 (repeatable)")

    scan = commands.add_parser("scan", help="analyse log files without any server")
    scan.add_argument("logs", nargs="+", help="log files, .gz included, or - for stdin")
    for x in (s, scan):
        x.add_argument("--rules", type=rules_file, default=Thresholds(),
                       help="JSON file overriding detection thresholds")
    for x in (s, a):
        x.add_argument("--never", type=network, action="append", default=[],
                       metavar="NETWORK", help="never blocked (repeatable)")

    machine = commands.add_parser("machine", help="add or revoke agents, without restart")
    machine.add_argument("action", choices=["add", "remove", "list"])
    machine.add_argument("name", nargs="?")
    machine.add_argument("--keys", default="keys.json")

    alerts = commands.add_parser("alerts")
    blocks = commands.add_parser("blocks", help="addresses blocked right now")
    audit = commands.add_parser("audit", help="who did what")
    unblock = commands.add_parser("unblock")
    unblock.add_argument("ip")
    user = commands.add_parser("user", help="manage dashboard accounts")
    user.add_argument("action", choices=["add", "remove", "list"])
    user.add_argument("name", nargs="?")
    user.add_argument("--role", choices=ROLES,
                      help="default: unchanged, or viewer for a new account")
    for x in (s, alerts, blocks, audit, unblock, user):
        x.add_argument("--db", default="defense.db")

    args = p.parse_args(argv)
    if args.command == "user" and args.action != "list" and not args.name:
        p.error("a user name is required")
    if args.command == "machine" and args.action != "list" and not args.name:
        p.error("a machine name is required")
    if args.command == "server" and not 0 < args.block_minutes <= 1440:
        p.error("--block-minutes must be between 1 and 1440")
    return args


def load_keys(path):
    try:
        keys = read_keys(path)
    except (OSError, ValueError) as error:
        sys.exit(f"cannot read the keys file: {error}")
    if os.name == "posix" and os.stat(path).st_mode & 0o007:
        print(f"warning: {path} is readable by everyone", file=sys.stderr)
    return keys


def reload_keys(path, keys, seen, store):
    """Adding or revoking a machine does not need a restart. Returns the file's date."""
    try:
        modified = os.stat(path).st_mtime_ns
        if modified == seen:
            return seen
        fresh = read_keys(path)
    except (OSError, ValueError) as error:  # half edited by hand: keep the old keys
        print(f"keys not reloaded: {error}", file=sys.stderr)
        return seen
    revoked = set(keys) - set(fresh)
    # never empty, even for a moment: other threads are reading it
    keys.update(fresh)
    for machine in revoked:
        del keys[machine]
        store.forget_machine(machine)
    return modified


def manage_machine(args):
    try:
        if args.action == "list":
            for name in sorted(read_keys(args.keys)):
                print(name)
        elif args.action == "remove":
            if not remove_machine(args.keys, args.name):
                sys.exit("unknown machine")
        else:
            key = add_machine(args.keys, args.name)
            print(f"On {args.name}, in /etc/sentinelle/agent.env:\n")
            print(f"SENTINELLE_KEY={key}\nMACHINE={args.name}")
    except (OSError, ValueError) as error:
        sys.exit(f"keys file: {error}")


def serve(args):
    keys = load_keys(args.keys)
    keys_date = None
    try:
        store = Store(args.db)
        servers = [
            create_server((args.host, args.port), store, keys, args.cert, args.tls_key),
            create_dashboard((args.dashboard_host, args.dashboard_port), store,
                             args.cert, args.tls_key),
        ]
    # missing file, busy port, bad certificate (an OSError too), TLS not configured
    except (OSError, ValueError, sqlite3.Error) as error:
        sys.exit(f"cannot start: {error}")
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    scheme = "https" if args.cert else "http"
    host = args.dashboard_host
    host = f"[{host}]" if ":" in host else host
    print(f"dashboard: {scheme}://{host}:{args.dashboard_port}", flush=True)
    if not store.users():
        print("no dashboard account yet: defense user add NAME --role admin", flush=True)
    webhook = os.environ.get("SENTINELLE_WEBHOOK")  # holds a secret, hence not an option
    while True:
        time.sleep(5)
        try:
            keys_date = reload_keys(args.keys, keys, keys_date, store)
            fresh = store.analyze(args.block_minutes * 60, args.never, args.rules)
        except sqlite3.Error as error:  # database busy: next round
            print(f"analysis: {error}", file=sys.stderr)
            continue
        if fresh and webhook:
            threading.Thread(target=notify, args=(webhook, fresh), daemon=True).start()


def manage_user(store, args):
    if args.action == "list":
        for name, role in store.users():
            print(f"{name}\t{role}")
    elif args.action == "remove":
        if not store.remove_user(args.name):
            sys.exit("unknown user")
    else:
        password = getpass.getpass(f"Password for {args.name}: ")
        if len(password) < PASSWORD_MIN:
            sys.exit(f"at least {PASSWORD_MIN} characters, please")
        if getpass.getpass("Again: ") != password:
            sys.exit("passwords differ")
        # changing a password must not silently demote an admin
        known = store.user(args.name)
        role = args.role or (known[0] if known else "viewer")
        store.set_user(args.name, role, hash_password(password))


def silence_stdout():
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def scan(args):
    try:
        events = read_events(args.logs)
    except (OSError, EOFError, zlib.error, ValueError) as error:  # damaged .gz included
        print(f"cannot read: {error}", file=sys.stderr)
        return 2
    alerts = detect(events, args.rules)
    try:
        for a in alerts:
            # !r neutralises control characters in a hostile account name
            account = f" account={a.account[:64]!r}" if a.account else ""
            print(f"[{a.severity.upper()}] {a.date.astimezone():%Y-%m-%d %H:%M:%S} "
                  f"{a.ip or 'several addresses'}: {a.rule} ({a.count}){account}")
        print(f"{len(alerts)} alert(s), {len(events)} event(s) analysed")
        sys.stdout.flush()
    except BrokenPipeError:  # "| head": the exit code must still say what was found
        silence_stdout()
    if any(a.severity == "critical" for a in alerts):
        return 3
    return 1 if alerts else 0


def main(argv=None):
    args = arguments(argv)
    # Windows consoles and Git Bash cannot write every character, and attackers choose
    # account names: escape what does not fit instead of crashing
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if args.command == "key":
        print(secrets.token_hex(32))
    elif args.command == "scan":
        return scan(args)
    elif args.command == "machine":
        manage_machine(args)
    elif args.command == "server":
        serve(args)
    elif args.command == "agent":
        key = os.environ.get("SENTINELLE_KEY")  # not an option: "ps" would show it
        if not valid_key(key):
            sys.exit("SENTINELLE_KEY is missing or invalid")
        try:
            agent.check_url(args.url)
        except ValueError as error:
            sys.exit(str(error))
        agent.run(args.log, args.state, args.url, args.machine, key, args.ca,
                  args.apply, args.never, args.ssh_port or [22])
    else:
        # a mistyped path would otherwise create an empty database and show nothing
        if args.command != "user" and not os.path.exists(args.db):
            sys.exit(f"no database at {args.db} (see --db)")
        try:
            store = Store(args.db)
        except (OSError, sqlite3.Error) as error:
            sys.exit(f"cannot open {args.db}: {error}")
        if args.command == "user":
            manage_user(store, args)
        elif args.command == "alerts":
            for severity, rule, ip, account, _, last, count in store.alerts():
                shown = f" account={account[:64]!r}" if account else ""
                print(f"{when(last)} [{severity}] {rule} {ip or 'several addresses'}"
                      f"{shown} ({count})")
        elif args.command == "blocks":
            for ip, seconds in store.blocks().items():
                print(f"{ip} {seconds // 60} min left")
        elif args.command == "audit":
            for date, who, action, detail in store.audit_log():
                print(f"{when(date)} {who!r} {action} {detail}")
        else:
            print("unblocked" if store.unblock(args.ip) else "that address is not blocked")
    return 0


def cli():
    try:
        status = main()
        sys.stdout.flush()
    except KeyboardInterrupt:
        status = 130
    except BrokenPipeError:  # "defense alerts | head": the reader left, that is fine
        silence_stdout()
        status = 0
    sys.exit(status)


if __name__ == "__main__":
    cli()
