#!/usr/bin/env python3
"""Fail-closed SQL runner for roles/k8s_helm/accounts_database_identity.

Reads a single JSON request on stdin and executes an allowlisted SQL file
from this role's files/ directory via either direct `psql` or `kubectl exec -i`.
Secret values are NEVER passed in CLI argv, temp files, or JSON receipts.
"""
import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

FILES_DIR = Path(__file__).resolve().parent
ALLOWED_SCRIPTS = frozenset({
    "preflight.sql",
    "reconcile-identities.sql",
    "runtime-grants.sql",
    "rls-permissions.sql",
})
VAR_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
SECRET_VAR_KEYS = frozenset({"runtime_password", "auditor_password"})
FORBIDDEN_ARGV_SUBSTRINGS = ("password", "secret", "token", "dsn")
IDENT_RE = re.compile(r"^[A-Za-z0-9_.:@/-]{1,128}$")


def _validate_request(req):
    if not isinstance(req, dict):
        raise ValueError("request must be a JSON object")
    script = req.get("script")
    if script not in ALLOWED_SCRIPTS:
        raise ValueError(f"unsupported SQL script: {script!r}")
    transport = req.get("transport", "psql")
    if transport not in ("psql", "kubectl_exec"):
        raise ValueError(f"unsupported transport: {transport!r}")
    database = req.get("database", "")
    if not isinstance(database, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", database):
        raise ValueError("valid database name required")
    variables = req.get("variables") or {}
    if not isinstance(variables, dict):
        raise ValueError("variables must be an object")
    for k, v in variables.items():
        if not isinstance(k, str) or not VAR_NAME_RE.fullmatch(k):
            raise ValueError(f"invalid psql variable name: {k!r}")
        if any(bad in k.lower() for bad in FORBIDDEN_ARGV_SUBSTRINGS):
            raise ValueError(f"secret variable {k!r} must not be passed in CLI variables")
        if not isinstance(v, str) or "\x00" in v or "\n" in v or "\r" in v:
            raise ValueError(f"invalid value for psql variable {k!r}")
    secret_variables = req.get("secret_variables") or {}
    if not isinstance(secret_variables, dict):
        raise ValueError("secret_variables must be an object")
    for k, v in secret_variables.items():
        if k not in SECRET_VAR_KEYS:
            raise ValueError(f"unsupported secret variable: {k!r}")
        if not isinstance(v, str) or "\x00" in v:
            raise ValueError(f"invalid secret variable value for {k!r}")
    return script, transport, database, variables, secret_variables


def build_command_and_stdin(req):
    script, transport, database, variables, secret_variables = _validate_request(req)
    sql_path = (FILES_DIR / script).resolve()
    if sql_path.parent != FILES_DIR or not sql_path.is_file():
        raise ValueError("SQL script missing in role files directory")

    psql_bin = req.get("psql_bin", "psql")
    if not isinstance(psql_bin, str) or not IDENT_RE.fullmatch(psql_bin):
        raise ValueError("invalid psql_bin")

    psql_args = [psql_bin, "-X", "-v", "ON_ERROR_STOP=1"]
    if script != "preflight.sql":
        psql_args.append("-q")
    for key in sorted(variables):
        psql_args.extend(["-v", f"{key}={variables[key]}"])

    env = dict(os.environ)
    # Strip ambient SQL password env vars so stdin-only secret_variables is the sole authority.
    env.pop("ACCOUNTS_DB_RUNTIME_PASSWORD", None)
    env.pop("ACCOUNTS_DB_AUDITOR_PASSWORD", None)
    env["PGCONNECT_TIMEOUT"] = str(int(req.get("connect_timeout", 10)))

    if transport == "psql":
        host = req.get("host", "127.0.0.1")
        port = int(req.get("port", 5432))
        user = req.get("user", "postgres")
        sslmode = req.get("sslmode", "prefer")
        if not isinstance(host, str) or not host or "\x00" in host:
            raise ValueError("valid host required")
        if not (1 <= port <= 65535):
            raise ValueError("valid port required")
        if not isinstance(user, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", user):
            raise ValueError("valid user required")
        if sslmode not in ("disable", "allow", "prefer", "require", "verify-ca", "verify-full"):
            raise ValueError("invalid sslmode")
        argv = psql_args + ["-h", host, "-p", str(port), "-U", user, "-d", database, "-f", "-"]
        env["PGSSLMODE"] = sslmode
        admin_pw = req.get("admin_password") or ""
        if admin_pw:
            env["PGPASSWORD"] = admin_pw
    else:
        kubectl_bin = req.get("kubectl_bin", "kubectl")
        namespace = req.get("namespace", "")
        pod = req.get("pod", "")
        container = req.get("container", "")
        kubeconfig = req.get("kubeconfig", "")
        user = req.get("user", "postgres")
        if not isinstance(kubectl_bin, str) or not IDENT_RE.fullmatch(kubectl_bin):
            raise ValueError("invalid kubectl_bin")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", namespace):
            raise ValueError("valid kubectl namespace required")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", pod):
            raise ValueError("valid kubectl pod required")
        if container and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", container):
            raise ValueError("invalid kubectl container")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", user):
            raise ValueError("valid user required")
        argv = [kubectl_bin]
        if kubeconfig:
            argv.extend(["--kubeconfig", kubeconfig])
        argv.extend(["exec", "-i", "-n", namespace, pod])
        if container:
            argv.extend(["-c", container])
        argv.append("--")
        argv.extend(psql_args + ["-U", user, "-d", database, "-f", "-"])

    # Stream secret variables strictly over stdin as base64 psql variables so they
    # never appear in argv, temp files, or process listings.
    prefix_lines = []
    for key in sorted(secret_variables):
        val = secret_variables[key]
        if val:
            b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
            prefix_lines.append(f"\\set {key}_b64 '{b64}'")
    sql_body = sql_path.read_text(encoding="utf-8")
    stdin_payload = ("\n".join(prefix_lines) + "\n" if prefix_lines else "") + sql_body
    return argv, stdin_payload, env


def _redact(text, secrets):
    out = text or ""
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[REDACTED]")
            b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            out = out.replace(b64, "[REDACTED]")
    return out


def run(req):
    argv, stdin_payload, env = build_command_and_stdin(req)
    secrets = [req.get("admin_password") or ""]
    secrets.extend((req.get("secret_variables") or {}).values())
    timeout = int(req.get("timeout_seconds", 60))
    proc = subprocess.run(
        argv,
        input=stdin_payload,
        text=True,
        capture_output=True,
        env=env,
        timeout=timeout,
        check=False,
    )
    receipt = {
        "script": req["script"],
        "transport": req.get("transport", "psql"),
        "database": req["database"],
        "returncode": proc.returncode,
        "status": "ok" if proc.returncode == 0 else "failed",
    }
    if req["script"] == "preflight.sql" and proc.returncode == 0:
        receipt["preflight_output"] = _redact(proc.stdout, secrets)
    if proc.returncode != 0:
        receipt["error"] = _redact((proc.stderr or proc.stdout).strip(), secrets)[:2000]
    return receipt, proc.returncode


def main():
    try:
        req = json.load(sys.stdin)
        receipt, code = run(req)
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}, sort_keys=True))
        sys.exit(1)
    print(json.dumps(receipt, sort_keys=True))
    sys.exit(code)


if __name__ == "__main__":
    main()
