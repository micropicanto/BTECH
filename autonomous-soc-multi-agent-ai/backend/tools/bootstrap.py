"""Create or rotate a role hash in a private, untracked local backend .env."""
from getpass import getpass
from pathlib import Path
import sys

from dotenv import set_key
from app.auth import password_hash


if __name__ == "__main__":
    if sys.argv[1:] not in (["admin"], ["analyst"]):
        sys.exit("Usage: python -m tools.bootstrap admin|analyst")
    if not sys.stdin.isatty() or not Path(".env").is_file():
        sys.exit("Use an interactive terminal in backend with a private .env file.")
    value = getpass("New unique password (16+ characters): ")
    if not 16 <= len(value) <= 256 or value != getpass("Confirm password: "):
        sys.exit("Invalid length or confirmation mismatch")
    set_key(".env", "SOC_" + sys.argv[1].upper() + "_PASSWORD_HASH", password_hash(value))
    print("Role hash saved. Restart the local backend.")
