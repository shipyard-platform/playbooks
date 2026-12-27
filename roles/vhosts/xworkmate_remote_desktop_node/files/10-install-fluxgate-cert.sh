#!/usr/bin/env bash
set -euo pipefail

# Atomically install renewed Let's Encrypt cert/key into Fluxgate TLS directory.
if [[ -z "${RENEWED_LINEAGE:-}" ]]; then
  echo "RENEWED_LINEAGE is not set" >&2
  exit 1
fi

TLS_DIR="/etc/fluxgate/tls"
install -d -m 0755 "${TLS_DIR}"
install -o root -g root -m 0644 "${RENEWED_LINEAGE}/fullchain.pem" "${TLS_DIR}/server.crt"
install -o root -g root -m 0600 "${RENEWED_LINEAGE}/privkey.pem" "${TLS_DIR}/server.key"
