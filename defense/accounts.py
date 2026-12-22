"""Dashboard accounts: two roles, passwords hashed with scrypt."""
import hashlib
import hmac
import secrets

ROLES = ("viewer", "admin")  # only an admin can unblock
PASSWORD_MIN = 12


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${digest.hex()}"


# compared against when the user does not exist, so both cases take as long
DUMMY = hash_password(secrets.token_hex(16))


def check_password(password, stored):
    salt = bytes.fromhex((stored or DUMMY).split("$")[0])
    ok = hmac.compare_digest(hash_password(password, salt), stored or DUMMY)
    return ok and stored is not None
