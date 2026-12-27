#!/usr/bin/env python3
"""Atomically upsert a single KEY=VALUE entry into a 0600 env file from stdin.

Reads the secret value strictly from stdin so it never appears on argv or logs.
Prints ONLY 'changed' or 'unchanged' to stdout (never prints the key's value).
"""

import os
import stat
import sys
import tempfile


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("usage: upsert-env-key.py <env_file> <KEY>\n")
        return 2

    env_path = sys.argv[1]
    key = sys.argv[2]
    if not key or "=" in key or "\n" in key:
        sys.stderr.write("invalid env key name\n")
        return 2

    value = sys.stdin.read().rstrip("\r\n")
    if not value:
        sys.stderr.write("empty secret value on stdin\n")
        return 1
    if "\n" in value or "\r" in value:
        sys.stderr.write("secret value must be single-line\n")
        return 1

    existing_lines: list[str] = []
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as fh:
            existing_lines = fh.read().splitlines()

    prefix = f"{key}="
    new_line = f"{prefix}{value}"
    found = False
    new_lines: list[str] = []
    for line in existing_lines:
        if line.startswith(prefix):
            found = True
            new_lines.append(new_line)
        else:
            new_lines.append(line)
    if not found:
        new_lines.append(new_line)

    if new_lines == existing_lines:
        if os.path.exists(env_path):
            mode = stat.S_IMODE(os.stat(env_path).st_mode)
            if mode != 0o600:
                os.chmod(env_path, 0o600)
                print("changed")
                return 0
        print("unchanged")
        return 0

    parent = os.path.dirname(os.path.abspath(env_path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".env-upsert-", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, 0, 0)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(new_lines) + "\n")
        os.replace(tmp_path, env_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    print("changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
