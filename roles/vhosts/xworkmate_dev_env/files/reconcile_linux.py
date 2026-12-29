#!/usr/bin/env python3
"""ADR-03 zero-sudo user-scoped Linux reconciler for XWorkmate Dev Environment.

Strictly installs tools ONLY inside `mise_root`:
  - Never calls sudo/su/apt/dnf/yum/zypper/apk/pacman.
  - Never writes to /etc, /usr, /opt, /var, /bin, /sbin, /lib, or /root.
  - Requires verified 64-hex SHA-256 digests before downloading any binary archive.
  - Emits a single deterministic JSON summary on stdout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

CLOUD_WEB_MISE_ROOT_RE = re.compile(r"^/mnt/xworkmate/tenants/[^/]+/[^/]+/env/mise$")
FORBIDDEN_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var",
    "/opt",
    "/root",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
)
FORBIDDEN_MANAGERS = frozenset({"apt", "apt-get", "dnf", "yum", "zypper", "apk", "pacman"})
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
DAILY_BUILD_RE = re.compile(r"daily[-_]?build", re.IGNORECASE)


class ReconcileError(RuntimeError):
    """Raised when ADR-03 policy, checksum verification, or install fails."""


def _detect_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    raise ReconcileError(f"Unsupported Linux CPU architecture: {machine}")


def _validate_mise_root(mise_root_raw: str, edition: str, strict_cloud_web: bool) -> Path:
    if not mise_root_raw or not mise_root_raw.strip():
        raise ReconcileError("mise_root is required and cannot be empty")
    raw = mise_root_raw.strip()
    if not raw.startswith("/"):
        raise ReconcileError(f"mise_root must be an absolute path: {raw}")
    if ".." in Path(raw).parts:
        raise ReconcileError(f"mise_root must not contain path traversal segments: {raw}")
    normalized = os.path.normpath(raw)
    if normalized == "/":
        raise ReconcileError("mise_root cannot be /")
    for prefix in FORBIDDEN_PREFIXES:
        if normalized == prefix or normalized.startswith(prefix + "/"):
            raise ReconcileError(
                f"ADR-03 violation: mise_root '{normalized}' must not reside under '{prefix}'"
            )
    if edition == "cloud-web" and strict_cloud_web:
        if not CLOUD_WEB_MISE_ROOT_RE.match(normalized):
            raise ReconcileError(
                "ADR-03 violation: Cloud-Web mise_root must match "
                "/mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise"
            )
    return Path(normalized)


def _scoped_env(mise_root: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["XWORKMATE_DEV_ENV_MISE_ROOT"] = str(mise_root)
    env["MISE_DATA_DIR"] = str(mise_root / "data")
    env["MISE_CONFIG_DIR"] = str(mise_root / "config")
    env["MISE_CACHE_DIR"] = str(mise_root / "cache")
    env["MISE_STATE_DIR"] = str(mise_root / "state")
    env["PATH"] = f"{mise_root / 'shims'}:{mise_root / 'bin'}:{env.get('PATH', '')}"
    return env


def _locate_mise_binary(mise_root: Path, override: str) -> str | None:
    if override:
        candidate = Path(override)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    local_bin = mise_root / "bin" / "mise"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return shutil.which("mise")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_verified(url: str, expected_sha256: str, dest: Path) -> None:
    if not url.startswith("https://"):
        raise ReconcileError(f"Refusing non-HTTPS binary download URL: {url}")
    if DAILY_BUILD_RE.search(url):
        raise ReconcileError(f"Refusing dynamic daily-build URL: {url}")
    expected = expected_sha256.strip().lower()
    if not HEX_SHA256_RE.match(expected):
        raise ReconcileError(
            f"Refusing to download '{url}' without a verified 64-hex SHA-256 checksum "
            f"(got '{expected_sha256}')"
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "xworkmate-dev-env-reconciler/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # nosec B310
            status = getattr(resp, "status", 200)
            if status != 200:
                raise ReconcileError(f"Unexpected HTTP {status} downloading {url}")
            with dest.open("wb") as out:
                shutil.copyfileobj(resp, out)
    except urllib.error.HTTPError as exc:
        raise ReconcileError(f"HTTP {exc.code} downloading {url}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise ReconcileError(f"Network error downloading {url}: {exc.reason}") from exc

    actual = _sha256_file(dest)
    if actual != expected:
        dest.unlink(missing_ok=True)
        raise ReconcileError(
            f"SHA-256 mismatch for {url}: expected {expected}, got {actual}"
        )


def _extract_single_binary(archive_path: Path, binary_subpath: str, target_bin: Path) -> None:
    if archive_path.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as tf:
            member = None
            for candidate in tf.getmembers():
                if candidate.name == binary_subpath or candidate.name.endswith("/" + binary_subpath):
                    member = candidate
                    break
            if member is None or not member.isfile():
                raise ReconcileError(
                    f"Binary '{binary_subpath}' not found inside archive '{archive_path.name}'"
                )
            extracted = tf.extractfile(member)
            if extracted is None:
                raise ReconcileError(f"Failed to read '{member.name}' from archive")
            tmp_target = target_bin.with_suffix(".tmp")
            with tmp_target.open("wb") as out:
                shutil.copyfileobj(extracted, out)
            os.chmod(tmp_target, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
            tmp_target.replace(target_bin)
        return
    raise ReconcileError(f"Unsupported archive format for '{archive_path.name}'")


def _bootstrap_mise(
    mise_root: Path,
    version: str,
    url_template: str,
    sha_map: dict[str, str],
    arch: str,
) -> str:
    mise_arch = "x64" if arch == "amd64" else "arm64"
    url = url_template.format(version=version, mise_arch=mise_arch, arch=arch)
    expected = str(sha_map.get(arch, "")).strip()
    target = mise_root / "bin" / "mise"
    with tempfile.TemporaryDirectory(dir=str(mise_root / "tmp")) as tmpdir:
        archive = Path(tmpdir) / f"mise-{version}.tar.gz"
        _download_verified(url, expected, archive)
        _extract_single_binary(archive, "mise/bin/mise", target)
    return str(target)


def _query_mise_installed(mise_bin: str, env: dict[str, str]) -> dict[str, set[str]]:
    proc = subprocess.run(
        [mise_bin, "ls", "--json"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return {}
    installed: dict[str, set[str]] = {}
    if isinstance(payload, dict):
        for tool_name, entries in payload.items():
            if isinstance(entries, list):
                versions = {
                    str(item.get("version", "")).strip()
                    for item in entries
                    if isinstance(item, dict) and item.get("installed", True)
                }
                installed[str(tool_name)] = {v for v in versions if v}
    return installed


def _binary_url_for(spec: dict[str, Any], version: str, arch: str) -> str:
    docker_arch = "x86_64" if arch == "amd64" else "aarch64"
    url_template = str(spec.get("url_template", "")).strip()
    return url_template.format(version=version, arch=arch, docker_arch=docker_arch)


def reconcile(
    resolved: dict[str, Any],
    mise_root: Path,
    dry_run: bool,
    mise_bin_override: str,
    mise_version: str,
    mise_url_template: str,
    mise_sha_map: dict[str, str],
) -> dict[str, Any]:
    arch = _detect_arch()
    env = _scoped_env(mise_root)
    mise_bin = _locate_mise_binary(mise_root, mise_bin_override)
    installed_mise = _query_mise_installed(mise_bin, env) if mise_bin else {}

    actions: list[dict[str, Any]] = []
    installed: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []
    changed = False

    if not dry_run:
        for subdir, mode in (
            ("", 0o700),
            ("bin", 0o755),
            ("shims", 0o755),
            ("cache", 0o700),
            ("data", 0o700),
            ("config", 0o700),
            ("state", 0o700),
            ("tmp", 0o700),
            ("skills", 0o700),
            ("plugins", 0o700),
        ):
            target = mise_root / subdir if subdir else mise_root
            if not target.exists():
                target.mkdir(parents=True, mode=mode, exist_ok=True)
                changed = True

    tools = resolved.get("tools") or []
    for tool in tools:
        tool_id = str(tool["id"])
        version = str(tool["version"])
        binary_name = str(tool.get("binary", tool_id))
        spec = tool.get("platform") or {}
        manager = str(spec.get("manager", "")).strip().lower()

        if manager in FORBIDDEN_MANAGERS or spec.get("requires_sudo") is True:
            raise ReconcileError(
                f"ADR-03 violation for tool '{tool_id}': forbidden manager '{manager}' or requires_sudo=true"
            )
        if spec.get("user_scoped") is not True:
            raise ReconcileError(
                f"ADR-03 violation for tool '{tool_id}': user_scoped must be true"
            )

        if manager == "mise":
            mise_tool = str(spec["mise_tool"])
            existing_versions = installed_mise.get(mise_tool, set())
            if version in existing_versions:
                skipped.append(f"{tool_id}@{version}")
                actions.append(
                    {
                        "id": tool_id,
                        "manager": "mise",
                        "action": "noop",
                        "spec": f"{mise_tool}@{version}",
                        "reason": "already_installed_in_mise_root",
                    }
                )
                continue

            actions.append(
                {
                    "id": tool_id,
                    "manager": "mise",
                    "action": "plan_install" if dry_run else "install",
                    "spec": f"{mise_tool}@{version}",
                    "command": [
                        mise_bin or str(mise_root / "bin" / "mise"),
                        "install",
                        f"{mise_tool}@{version}",
                    ],
                }
            )
            if dry_run:
                continue

            if not mise_bin:
                mise_bin = _bootstrap_mise(
                    mise_root, mise_version, mise_url_template, mise_sha_map, arch
                )
                changed = True

            proc = subprocess.run(
                [mise_bin, "install", f"{mise_tool}@{version}"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    f"mise install {mise_tool}@{version} failed (rc={proc.returncode}): "
                    f"{(proc.stderr or proc.stdout).strip()[:400]}"
                )
                continue
            changed = True
            installed.append(f"{tool_id}@{version}")

        elif manager == "binary":
            scoped_bin = mise_root / "bin" / binary_name
            host_bin = shutil.which(binary_name)
            url = _binary_url_for(spec, version, arch)
            expected_sha = str((spec.get("sha256") or {}).get(arch, "")).strip()
            has_verified_sha = bool(HEX_SHA256_RE.match(expected_sha))

            if scoped_bin.is_file() and os.access(scoped_bin, os.X_OK):
                skipped.append(f"{tool_id}@{version}")
                actions.append(
                    {
                        "id": tool_id,
                        "manager": "binary",
                        "action": "noop",
                        "target": str(scoped_bin),
                        "reason": "already_installed_in_mise_root",
                    }
                )
                continue

            if host_bin and not has_verified_sha:
                skipped.append(f"{tool_id}@host")
                actions.append(
                    {
                        "id": tool_id,
                        "manager": "binary",
                        "action": "noop",
                        "target": host_bin,
                        "reason": "host_binary_present_and_catalog_sha256_unpinned",
                    }
                )
                continue

            actions.append(
                {
                    "id": tool_id,
                    "manager": "binary",
                    "action": "plan_download" if dry_run else "download_and_install",
                    "url": url,
                    "target": str(scoped_bin),
                    "sha256_pinned": has_verified_sha,
                }
            )
            if dry_run:
                if not has_verified_sha:
                    actions[-1]["warning"] = "sha256_override_required_before_apply"
                continue

            with tempfile.TemporaryDirectory(dir=str(mise_root / "tmp")) as tmpdir:
                archive_ext = str(spec.get("archive_format", "tar.gz"))
                archive_path = Path(tmpdir) / f"{tool_id}-{version}.{archive_ext}"
                _download_verified(url, expected_sha, archive_path)
                _extract_single_binary(
                    archive_path, str(spec["binary_subpath"]), scoped_bin
                )
            changed = True
            installed.append(f"{tool_id}@{version}")

        else:
            raise ReconcileError(
                f"Unsupported Linux tool manager '{manager}' for '{tool_id}'"
            )

    return {
        "ok": len(errors) == 0,
        "platform": "linux",
        "arch": arch,
        "mode": "user_scoped",
        "dry_run": dry_run,
        "changed": changed,
        "sudo_required": False,
        "mise_root": str(mise_root),
        "env_sh_path": str(mise_root / "env.sh"),
        "mise_binary": mise_bin,
        "actions": actions,
        "installed": installed,
        "skipped": skipped,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ADR-03 user-scoped Linux tool reconciler")
    parser.add_argument("--resolved-json", required=True, help="JSON output from resolve_catalog.py")
    parser.add_argument("--mise-root", required=True, help="User-scoped mise root directory")
    parser.add_argument("--edition", default="cloud-web", choices=("cloud-web", "local-linux"))
    parser.add_argument("--strict-cloud-web-path", action="store_true", default=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", dest="dry_run", action="store_true", default=True)
    mode.add_argument("--apply", dest="dry_run", action="store_false")
    parser.add_argument("--mise-bin", default="")
    parser.add_argument("--mise-version", default="v2025.3.10")
    parser.add_argument(
        "--mise-url-template",
        default="https://github.com/jdx/mise/releases/download/{version}/mise-{version}-linux-{mise_arch}.tar.gz",
    )
    parser.add_argument("--mise-sha256-json", default="{}")
    args = parser.parse_args(argv)

    try:
        mise_root = _validate_mise_root(
            args.mise_root, args.edition, args.strict_cloud_web_path
        )
        resolved = json.loads(args.resolved_json)
        mise_sha_map = json.loads(args.mise_sha256_json or "{}")
        result = reconcile(
            resolved=resolved,
            mise_root=mise_root,
            dry_run=bool(args.dry_run),
            mise_bin_override=args.mise_bin,
            mise_version=args.mise_version,
            mise_url_template=args.mise_url_template,
            mise_sha_map=mise_sha_map if isinstance(mise_sha_map, dict) else {},
        )
    except (ReconcileError, json.JSONDecodeError, OSError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "platform": "linux",
                    "sudo_required": False,
                    "error": str(exc),
                }
            ),
            file=sys.stderr,
        )
        return 2

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
