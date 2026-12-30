#!/usr/bin/env python3
"""Move XConnect Xray references after validating the independently staged pair."""
import fcntl
import grp
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time

OLD = "/etc/caddy/tls/"
NEW = "/etc/xconnect/tls/"
FILES = [
    pathlib.Path("/usr/local/etc/xray/templates/xray.proxy.template.json"),
    pathlib.Path("/usr/local/etc/xray/templates/xray.tcp.template.json"),
    pathlib.Path("/usr/local/etc/xray/tcp-config.json"),
    pathlib.Path("/usr/local/etc/xray/config.json"),
]
SERVICE = "xconnect-proxy-xray.service"


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=60, **kwargs)


def replace_file(path, content, source):
    st = source.stat()
    fd, tmp = tempfile.mkstemp(prefix=".xconnect-tls-", dir=path.parent)
    try:
        os.fchown(fd, st.st_uid, st.st_gid)
        os.fchmod(fd, stat.S_IMODE(st.st_mode))
        with os.fdopen(fd, "wb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        shutil.copystat(source, tmp, follow_symlinks=False)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main():
    if os.geteuid() != 0:
        raise RuntimeError("root is required")
    with open("/run/xconnect-tls-path.lock", "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name in ("agent-proxy.crt", "agent-proxy.key"):
            source, target = pathlib.Path(OLD) / name, pathlib.Path(NEW) / name
            if not target.is_file():
                raise RuntimeError("staged TLS pair is missing")
            if source.exists() and (not source.is_file() or source.read_bytes() != target.read_bytes()):
                raise RuntimeError("staged TLS pair does not match source")
            run(["runuser", "-u", "xray", "--", "test", "-r", str(target)])
        key = pathlib.Path(NEW) / "agent-proxy.key"
        if subprocess.run(["runuser", "-u", "nobody", "--", "test", "-r", str(key)]).returncode == 0:
            raise RuntimeError("private key is readable by nobody")
        run(["systemctl", "is-active", "--quiet", SERVICE])
        originals = {}
        for path in FILES:
            if not path.exists():
                continue
            if path.is_symlink() or not path.is_file():
                raise RuntimeError("unexpected Xray configuration file")
            data = path.read_bytes()
            if OLD.encode() in data:
                originals[path] = data
        if not originals:
            print("unchanged")
            return
        config = FILES[-1]
        if config not in originals:
            raise RuntimeError("active Xray configuration has no expected source path")
        if not all((pathlib.Path(OLD) / name).is_file() for name in ("agent-proxy.crt", "agent-proxy.key")):
            raise RuntimeError("old TLS pair is unavailable during migration")
        backup_dir = pathlib.Path("/var/backups/xconnect-tls-path") / time.strftime("%Y%m%dT%H%M%S")
        backup_dir.mkdir(mode=0o700, parents=True)
        os.chmod(backup_dir.parent, 0o700)
        for index, (path, data) in enumerate(originals.items()):
            backup = backup_dir / str(index)
            backup.write_bytes(data)
            os.chmod(backup, 0o600)
        fd, candidate = tempfile.mkstemp(prefix="xray-tls-check-", suffix=".json", dir="/run")
        try:
            os.fchown(fd, 0, grp.getgrnam("xray").gr_gid)
            os.fchmod(fd, 0o640)
            with os.fdopen(fd, "wb") as output:
                output.write(originals[config].replace(OLD.encode(), NEW.encode()))
            result = subprocess.run(
                ["runuser", "-u", "xray", "--", "/usr/local/bin/xray", "run", "-test", "-config", candidate],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
            )
            if result.returncode:
                raise RuntimeError("Xray candidate validation failed")
        finally:
            os.unlink(candidate)
        changed = []
        try:
            for path, before in originals.items():
                if path.read_bytes() != before:
                    raise RuntimeError("Xray configuration changed concurrently")
                replace_file(path, before.replace(OLD.encode(), NEW.encode()), path)
                changed.append(path)
            run(["systemctl", "restart", SERVICE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            run(["systemctl", "is-active", "--quiet", SERVICE])
            if any(OLD.encode() in path.read_bytes() for path in changed):
                raise RuntimeError("old TLS references remain")
        except BaseException:
            for path in changed:
                replace_file(path, originals[path], path)
            subprocess.run(["systemctl", "restart", SERVICE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            raise
        print("changed")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("TLS path migration failed:", str(error), file=sys.stderr)
        sys.exit(1)
