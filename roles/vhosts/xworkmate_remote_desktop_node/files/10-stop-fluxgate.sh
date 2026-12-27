#!/usr/bin/env bash
set -euo pipefail

# Stop Fluxgate briefly so Certbot standalone HTTP-01 can bind TCP :80.
if systemctl is-active --quiet fluxgate.service; then
  systemctl stop fluxgate.service
fi
