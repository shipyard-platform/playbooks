#!/usr/bin/env bash
set -euo pipefail

DISPLAY_NUM="${XRD_DISPLAY:-:1}"
SCREEN_GEOM="${XRD_XVFB_GEOMETRY:-1280x720x24}"

Xvfb "${DISPLAY_NUM}" -screen 0 "${SCREEN_GEOM}" -ac +extension GLX +render -noreset -nolisten tcp &
XVFB_PID=$!

cleanup() {
  if kill -0 "${XVFB_PID}" 2>/dev/null; then
    kill -TERM "${XVFB_PID}" 2>/dev/null || true
    wait "${XVFB_PID}" 2>/dev/null || true
  fi
}
trap cleanup TERM INT EXIT

for _ in $(seq 1 30); do
  if DISPLAY="${DISPLAY_NUM}" xdpyinfo >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

DISPLAY="${DISPLAY_NUM}" xdpyinfo >/dev/null 2>&1
export DISPLAY="${DISPLAY_NUM}"
exec openbox
