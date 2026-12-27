#!/usr/bin/env bash
set -euo pipefail

# Download, verify SHA256SUMS, and atomically install xworkmate-bridge binary.
if [[ $# -ne 3 ]]; then
  echo "usage: $0 <archive_url> <checksums_url> <dest_path>" >&2
  exit 2
fi

ARCHIVE_URL="$1"
CHECKSUMS_URL="$2"
DEST_PATH="$3"
ARCHIVE_NAME="$(basename "${ARCHIVE_URL}")"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

curl -fsSL --retry 3 --max-time 120 -o "${TMP_DIR}/${ARCHIVE_NAME}" "${ARCHIVE_URL}"
curl -fsSL --retry 3 --max-time 60 -o "${TMP_DIR}/SHA256SUMS" "${CHECKSUMS_URL}"

(
  cd "${TMP_DIR}"
  grep "  ${ARCHIVE_NAME}$" SHA256SUMS | sha256sum -c -
)

tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "${TMP_DIR}"
if [[ ! -f "${TMP_DIR}/bin/xworkmate-go-core" ]]; then
  echo "expected bin/xworkmate-go-core inside ${ARCHIVE_NAME}" >&2
  exit 1
fi

install -o root -g root -m 0755 "${TMP_DIR}/bin/xworkmate-go-core" "${DEST_PATH}"
