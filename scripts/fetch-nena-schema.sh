#!/usr/bin/env bash
# Fetch NENA's published EIDO (STA-021) and EIDO Conveyance (STA-024) schemas
# into ./vendor-nena, pinned by commit and checked by SHA-256. The files are
# not committed here: NENA's repositories declare no license (docs/GAPS.md,
# G-01 and G-37).
#
# Usage: scripts/fetch-nena-schema.sh [--with-sample]
set -euo pipefail

commit=1ea5750ba2ef4ea3ec5726222e8bf571d68b1d32
base="https://raw.githubusercontent.com/NENA911/EIDO-JSON/${commit}"
schema_sha=33d7261c3b7ae73facfca18268c2774455e1167d2f7c3c627ebb62b5a5789512
sample_sha=4f98a553e6e095e25c96a377a068c18ea87fe1674c65199f9a2f7afe0d5bf57d

ws_commit=518ad6c6e9ce0f0fe20a3c54548af39abe34b2c0
ws_url="https://raw.githubusercontent.com/NENA911/WebSocket-Subscribe-Notify/${ws_commit}/schema/websocket.yaml"
ws_sha=8d257503d899f939acf251075b1879cfd52bfdd590e00afcfe475c5377e392cf

id_commit=20f2994febb1cb5dd1103f9b4fa603632e1348cc
id_url="https://raw.githubusercontent.com/NENA911/EIDO-Conveyance-Incident-Data-API/${id_commit}/Schema/incidentdata.yaml"
id_sha=7c4efd0d0bb53e00bfcb549bba5dbc5703e2a722d49be00303ceb901c3e215bd

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest="${root}/vendor-nena"
mkdir -p "${dest}"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    echo "error: sha256sum or shasum is required to verify fetched NENA schemas" >&2
    exit 1
  fi
}

fetch() { # url, destination, expected sha256
  local tmp
  tmp="$(mktemp)"
  curl --fail --silent --show-error --location --max-time 60 \
    --retry 3 --retry-delay 2 --retry-all-errors -o "${tmp}" "$1"
  local got
  got="$(sha256_file "${tmp}")"
  if [[ "${got}" != "$3" ]]; then
    rm -f "${tmp}"
    echo "checksum mismatch for $1: expected $3, got ${got}" >&2
    exit 1
  fi
  mv "${tmp}" "$2"
  echo "fetched $(basename "$2")  sha256 ${got}"
}

fetch "${base}/Schema/openapi.yaml" "${dest}/openapi.yaml" "${schema_sha}"
fetch "${ws_url}" "${dest}/sta024-websocket.yaml" "${ws_sha}"
fetch "${id_url}" "${dest}/sta024-incidentdata.yaml" "${id_sha}"
if [[ "${1:-}" == "--with-sample" ]]; then
  fetch "${base}/Samples/Sample%20call%20transfer%20EIDO.json" \
    "${dest}/sample-call-transfer.json" "${sample_sha}"
fi
printf "EIDO-JSON=%s\nWebSocket-Subscribe-Notify=%s\nEIDO-Conveyance-Incident-Data-API=%s\n" \
  "${commit}" "${ws_commit}" "${id_commit}" > "${dest}/COMMIT"
