#!/usr/bin/env python3
"""Validate desired-env input and resolve tool entries from tool-catalog.yaml.

Outputs a deterministic JSON document consumed by Ansible tasks (`darwin.yml`,
`linux.yml`, `windows_manifest.yml`) so complex validation and mapping logic
lives in a testable script instead of inline Jinja/shell.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ALLOWED_PLATFORMS = ("darwin", "linux", "windows")
ALLOWED_VERSION_POLICIES = ("exact", "minor", "latest-stable")
FORBIDDEN_LINUX_MANAGERS = frozenset(
    {"apt", "apt-get", "dnf", "yum", "zypper", "apk", "pacman"}
)
FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "secret",
        "secrets",
        "token",
        "tokens",
        "password",
        "passwords",
        "apikey",
        "api_key",
        "api_secret",
        "private_key",
        "credential",
        "credentials",
        "env",
        "dotenv",
    }
)
UNNORMALIZED_PATH_RE = re.compile(r"(/Users/|/home/|C:\\Users\\)", re.IGNORECASE)
CREDENTIALED_URL_RE = re.compile(r"https?://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
DOTENV_ASSIGN_RE = re.compile(
    r"^[A-Z][A-Z0-9_]*(TOKEN|SECRET|KEY|PASSWORD|PASS|CREDENTIAL)\s*=",
    re.IGNORECASE,
)
DAILY_BUILD_RE = re.compile(r"daily[-_]?build", re.IGNORECASE)
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
VERSION_RE = re.compile(r"^v?[0-9]+(\.[0-9]+){0,3}([-+][A-Za-z0-9._-]+)?$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@/-]{0,127}$")


class CatalogError(ValueError):
    """Raised when catalog schema or desired-env input fails validation."""


def _load_yaml_or_json(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return json.loads(text)
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise CatalogError(
            f"PyYAML is required to read YAML file '{path}' when JSON input is not provided"
        ) from exc
    return yaml.safe_load(text)


def _scan_forbidden_values(obj: Any, path: str = "desired") -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_str = str(key)
            if key_str.lower() in FORBIDDEN_SECRET_KEYS:
                raise CatalogError(
                    f"Forbidden secret-bearing key '{key_str}' at {path}.{key_str}"
                )
            _scan_forbidden_values(value, f"{path}.{key_str}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_forbidden_values(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        if CREDENTIALED_URL_RE.search(obj):
            raise CatalogError(f"Credentialed URL rejected at {path}")
        if UNNORMALIZED_PATH_RE.search(obj):
            raise CatalogError(f"Unnormalized absolute user path rejected at {path}")
        if DOTENV_ASSIGN_RE.search(obj.strip()):
            raise CatalogError(f"Secret .env assignment rejected at {path}")


def _validate_catalog(catalog: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(catalog, dict) or catalog.get("schema_version") != 1:
        raise CatalogError("tool-catalog.yaml must be a mapping with schema_version: 1")
    tools = catalog.get("tools")
    if not isinstance(tools, dict) or not tools:
        raise CatalogError("tool-catalog.yaml must define a non-empty 'tools' mapping")

    policies = catalog.get("policies") or {}
    placeholder_prefix = str(
        policies.get("sha256_placeholder_prefix", "UNPINNED_SHA256_REQUIRED_BEFORE_APPLY")
    )

    for tool_id, entry in tools.items():
        if not isinstance(entry, dict):
            raise CatalogError(f"Tool '{tool_id}' must be a mapping")
        platforms = entry.get("platforms")
        if not isinstance(platforms, dict):
            raise CatalogError(f"Tool '{tool_id}' missing 'platforms' mapping")
        for plat in ALLOWED_PLATFORMS:
            spec = platforms.get(plat)
            if not isinstance(spec, dict):
                raise CatalogError(f"Tool '{tool_id}' missing platform '{plat}'")
            url_tpl = spec.get("url_template", "")
            if isinstance(url_tpl, str) and DAILY_BUILD_RE.search(url_tpl):
                raise CatalogError(
                    f"Tool '{tool_id}' platform '{plat}' uses forbidden daily-build URL"
                )
            if plat == "linux":
                manager = str(spec.get("manager", "")).strip().lower()
                if manager in FORBIDDEN_LINUX_MANAGERS:
                    raise CatalogError(
                        f"Tool '{tool_id}' linux manager '{manager}' violates ADR-03 zero-sudo policy"
                    )
                if spec.get("requires_sudo") is True:
                    raise CatalogError(
                        f"Tool '{tool_id}' linux requires_sudo=true violates ADR-03"
                    )
                if spec.get("user_scoped") is not True:
                    raise CatalogError(
                        f"Tool '{tool_id}' linux user_scoped must be true under ADR-03"
                    )
                if manager == "binary":
                    sha_map = spec.get("sha256")
                    if not isinstance(sha_map, dict) or not sha_map:
                        raise CatalogError(
                            f"Tool '{tool_id}' linux binary entry must declare sha256 map"
                        )
                    for arch, digest in sha_map.items():
                        digest_str = str(digest).strip()
                        if not (
                            HEX_SHA256_RE.match(digest_str)
                            or digest_str.startswith(placeholder_prefix)
                        ):
                            raise CatalogError(
                                f"Tool '{tool_id}' linux sha256[{arch}] is neither 64-hex nor explicit placeholder"
                            )
    return catalog


def _normalize_desired_tool(item: Any, catalog_tools: dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, str):
        tool_id = item.strip()
        policy = None
        requested_version = None
    elif isinstance(item, dict):
        allowed_keys = {"id", "versionPolicy", "version_policy", "version"}
        unknown = set(item.keys()) - allowed_keys
        if unknown:
            raise CatalogError(
                f"Unknown field(s) in desired tool entry: {sorted(unknown)}"
            )
        tool_id = str(item.get("id", "")).strip()
        policy = item.get("versionPolicy") or item.get("version_policy")
        requested_version = item.get("version")
    else:
        raise CatalogError(f"Unsupported desired tool entry type: {type(item).__name__}")

    if tool_id not in catalog_tools:
        raise CatalogError(f"Unknown tool ID '{tool_id}' (not in tool-catalog.yaml)")

    entry = catalog_tools[tool_id]
    resolved_policy = str(policy or entry.get("default_version_policy", "minor")).strip()
    if resolved_policy not in ALLOWED_VERSION_POLICIES:
        raise CatalogError(
            f"Tool '{tool_id}' has unsupported versionPolicy '{resolved_policy}'"
        )

    if requested_version is not None and str(requested_version).strip() != "":
        version_str = str(requested_version).strip()
        if not VERSION_RE.match(version_str):
            raise CatalogError(
                f"Tool '{tool_id}' has invalid version string '{version_str}'"
            )
    else:
        version_str = str(entry["version"]).strip()

    return {
        "id": tool_id,
        "binary": str(entry.get("binary", tool_id)),
        "category": str(entry.get("category", "cli")),
        "version_policy": resolved_policy,
        "version": version_str,
        "version_args": list(entry.get("version_args") or ["--version"]),
    }


def _normalize_named_list(
    items: Any, field: str, extra_keys: set[str] | None = None
) -> list[str]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise CatalogError(f"desired.{field} must be a list")
    allowed = {"id", "name", "version"} | (extra_keys or set())
    result: list[str] = []
    seen: set[str] = set()
    for raw in items:
        if isinstance(raw, dict):
            unknown = set(raw.keys()) - allowed
            if unknown:
                raise CatalogError(
                    f"Unknown field(s) in desired.{field} entry: {sorted(unknown)}"
                )
            name = str(raw.get("id") or raw.get("name") or "").strip()
        elif isinstance(raw, str):
            name = raw.strip()
        else:
            raise CatalogError(f"Unsupported desired.{field} entry type: {type(raw).__name__}")
        if not name or not SAFE_NAME_RE.match(name) or ".." in name:
            raise CatalogError(f"Invalid desired.{field} identifier '{name}'")
        if name not in seen:
            seen.add(name)
            result.append(name)
    return result


def resolve(
    catalog: dict[str, Any],
    desired: dict[str, Any],
    platform: str,
    sha256_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if platform not in ALLOWED_PLATFORMS:
        raise CatalogError(f"Unsupported platform '{platform}'")
    if not isinstance(desired, dict):
        raise CatalogError("desired must be a mapping")
    allowed_top = {
        "schemaVersion",
        "schema_version",
        "tools",
        "skills",
        "plugins",
        "secretRefs",
        "secret_refs",
    }
    unknown_top = set(desired.keys()) - allowed_top
    if unknown_top:
        raise CatalogError(f"Unknown field(s) in desired profile: {sorted(unknown_top)}")

    _scan_forbidden_values(desired)
    validated_catalog = _validate_catalog(catalog)
    catalog_tools = validated_catalog["tools"]

    raw_tools = desired.get("tools") or []
    if not isinstance(raw_tools, list):
        raise CatalogError("desired.tools must be a list")

    overrides = sha256_overrides if isinstance(sha256_overrides, dict) else {}
    resolved_tools: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw_tool in raw_tools:
        norm = _normalize_desired_tool(raw_tool, catalog_tools)
        if norm["id"] in seen_ids:
            continue
        seen_ids.add(norm["id"])
        plat_spec = dict(catalog_tools[norm["id"]]["platforms"][platform])
        tool_override = overrides.get(norm["id"])
        if platform == "linux" and isinstance(tool_override, dict):
            merged_sha = dict(plat_spec.get("sha256") or {})
            for arch, digest in tool_override.items():
                digest_str = str(digest).strip()
                if not HEX_SHA256_RE.match(digest_str):
                    raise CatalogError(
                        f"sha256_overrides.{norm['id']}.{arch} must be a 64-hex SHA-256 digest"
                    )
                merged_sha[str(arch)] = digest_str.lower()
            plat_spec["sha256"] = merged_sha
        norm["platform"] = plat_spec
        resolved_tools.append(norm)

    skills = _normalize_named_list(desired.get("skills"), "skills", {"source"})
    plugins = _normalize_named_list(desired.get("plugins"), "plugins", {"enabled"})

    secret_ref_names: list[str] = []
    for ref in desired.get("secretRefs") or desired.get("secret_refs") or []:
        if isinstance(ref, str):
            secret_ref_names.append(ref.strip())
        elif isinstance(ref, dict):
            allowed_ref_keys = {"key", "name", "vaultPath", "vault_path", "required"}
            unknown_ref = set(ref.keys()) - allowed_ref_keys
            if unknown_ref:
                raise CatalogError(
                    f"Forbidden/unknown field(s) in secretRefs entry: {sorted(unknown_ref)}"
                )
            key_name = str(ref.get("key") or ref.get("name") or "").strip()
            if not key_name:
                raise CatalogError("secretRefs entry missing key name")
            secret_ref_names.append(key_name)
        else:
            raise CatalogError("Invalid secretRefs entry")

    homebrew_packages = [
        t["platform"]["package"]
        for t in resolved_tools
        if platform == "darwin" and t["platform"].get("manager") == "homebrew"
    ]
    homebrew_casks = [
        t["platform"]["package"]
        for t in resolved_tools
        if platform == "darwin" and t["platform"].get("manager") == "homebrew_cask"
    ]
    mise_tools = [
        {
            "id": t["id"],
            "mise_tool": t["platform"]["mise_tool"],
            "version": t["version"],
            "version_policy": t["version_policy"],
            "binary": t["binary"],
        }
        for t in resolved_tools
        if t["platform"].get("manager") == "mise"
    ]
    binary_tools = [t for t in resolved_tools if t["platform"].get("manager") == "binary"]

    return {
        "schema_version": 1,
        "catalog_id": validated_catalog.get("catalog_id", "xworkmate-public-dev-tools"),
        "platform": platform,
        "sudo_required": False,
        "tools": resolved_tools,
        "skills": skills,
        "plugins": plugins,
        "secret_ref_keys": sorted(set(secret_ref_names)),
        "summary": {
            "tool_count": len(resolved_tools),
            "homebrew_packages": homebrew_packages,
            "homebrew_casks": homebrew_casks,
            "mise_tools": mise_tools,
            "binary_tools": [t["id"] for t in binary_tools],
            "skill_count": len(skills),
            "plugin_count": len(plugins),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve XWorkmate tool catalog entries")
    parser.add_argument("--catalog", required=True, help="Path to tool-catalog.yaml or JSON")
    parser.add_argument("--platform", required=True, choices=ALLOWED_PLATFORMS)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--desired-json", help="Desired profile as JSON string")
    group.add_argument("--desired-file", help="Path to desired profile YAML/JSON file")
    parser.add_argument(
        "--sha256-overrides-json",
        default="{}",
        help="Optional JSON mapping of tool_id -> arch -> sha256",
    )
    args = parser.parse_args(argv)

    try:
        catalog = _load_yaml_or_json(Path(args.catalog))
        if args.desired_json is not None:
            desired = json.loads(args.desired_json)
        else:
            desired = _load_yaml_or_json(Path(args.desired_file))
        overrides = json.loads(args.sha256_overrides_json or "{}")
        result = resolve(catalog, desired, args.platform, overrides)
    except (CatalogError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
