"""Create or update a user in a KubeAudit users file.

    python -m kubeaudit.useradd users.json alice --role admin
    echo 's3cret' | python -m kubeaudit.useradd users.json bob --password-stdin

The file is the JSON object the app reads from KUBEAUDIT_USERS_FILE. Only
password hashes are stored, in Werkzeug's scrypt format. The hash is computed
with the standard library alone, so this runs on an Ansible controller with a
bare python3 and no packages installed.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import string
import sys
from pathlib import Path

MIN_LENGTH = 12
_SALT_CHARS = string.ascii_letters + string.digits


def scrypt_hash(password: str, *, n: int = 2**15, r: int = 8, p: int = 1) -> str:
    """Same output format as werkzeug.security.generate_password_hash(method="scrypt")."""
    salt = "".join(secrets.choice(_SALT_CHARS) for _ in range(16))
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=n, r=r, p=p, maxmem=132 * n * r * p)
    return f"scrypt:{n}:{r}:{p}${salt}${digest.hex()}"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="kubeaudit.useradd", description="Add a user to a KubeAudit users file")
    p.add_argument("file", type=Path)
    p.add_argument("username")
    p.add_argument("--role", action="append", dest="roles", help="repeatable; default: viewer")
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    args = p.parse_args(argv)

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass(f"Password for {args.username}: ")
        if password != getpass.getpass("Again: "):
            p.error("passwords do not match")
    if len(password) < MIN_LENGTH:
        p.error(f"password must be at least {MIN_LENGTH} characters")

    users = json.loads(args.file.read_text()) if args.file.exists() else {}
    users[args.username] = {
        "password_hash": scrypt_hash(password),
        "roles": args.roles or ["viewer"],
    }
    args.file.write_text(json.dumps(users, indent=2) + "\n")
    os.chmod(args.file, 0o600)
    print(f"{args.username} saved to {args.file} with roles {users[args.username]['roles']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
