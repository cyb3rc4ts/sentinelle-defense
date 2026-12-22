"""Request signing: HMAC-SHA256, one key per machine."""
import hashlib
import hmac
import time

MAX_SKEW = 300  # seconds


def sign(key, *parts, body=b""):
    message = "".join(f"{part}\n" for part in parts).encode() + body
    return hmac.new(bytes.fromhex(key), message, hashlib.sha256).hexdigest()


def valid_key(key):
    try:
        return len(bytes.fromhex(key)) >= 32
    except (TypeError, ValueError):
        return False


def verify(key, machine, path, date, body, signature):
    # isdigit and the length limit: a huge number would overflow the subtraction
    if not key or not date.isdigit() or len(date) > 12:
        return False
    if abs(time.time() - int(date)) > MAX_SKEW:
        return False
    expected = sign(key, machine, path, date, body=body)
    return hmac.compare_digest(expected.encode(), signature.encode())
