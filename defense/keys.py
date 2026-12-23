"""The keys file: {"machine": "key"}, one secret per agent."""
import json
import os
import re
import secrets

from .protocol import valid_key

NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")  # it travels in an HTTP header


def read_keys(path):
    """Raises OSError or ValueError, with a message fit to be shown."""
    with open(path, encoding="utf-8") as f:
        keys = json.load(f)
    if not isinstance(keys, dict):
        raise ValueError('the keys file must look like {"machine": "key"}')
    # better to refuse than to reject an agent without saying why
    wrong = [machine for machine, key in keys.items() if not valid_key(key)]
    if wrong:
        raise ValueError(f"invalid key for: {', '.join(wrong)} (see: defense key)")
    return keys


def write_keys(path, keys):
    """Replaces the file in one step, keeping its owner: "sudo" must not lock the server out."""
    try:
        before = os.stat(path)
    except FileNotFoundError:
        before = None
    temporary = f"{path}.{os.getpid()}.tmp"
    handle = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            json.dump(keys, f, indent=2)
        if before and hasattr(os, "chown"):
            os.chown(temporary, before.st_uid, before.st_gid)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)


def add_machine(path, name):
    """Returns the new key. An existing machine is left alone."""
    if not NAME.fullmatch(name):
        raise ValueError("a machine name is made of letters, digits, dots, - and _")
    keys = read_keys(path) if os.path.exists(path) else {}
    if name in keys:
        raise ValueError(f"{name} already has a key: remove it first to replace it")
    keys[name] = secrets.token_hex(32)
    write_keys(path, keys)
    return keys[name]


def remove_machine(path, name):
    keys = read_keys(path)
    if keys.pop(name, None) is None:
        return False
    write_keys(path, keys)
    return True
