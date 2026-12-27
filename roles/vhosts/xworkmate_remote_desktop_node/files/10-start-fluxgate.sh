#!/usr/bin/env bash
set -euo pipefail

# Validate Fluxgatefile before starting or hot-reloading Fluxgate after cert renewal.
/usr/local/bin/fluxgate validate --config /etc/fluxgate/Fluxgatefile
if systemctl is-active --quiet fluxgate.service; then
  systemctl reload fluxgate.service
else
  systemctl start fluxgate.service
fi
