#!/usr/bin/env bash
# Confirm scripts/emit.sh and README.md name the same Muro version as
# MURO_VERSION (CI sets it from the workflow pin).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="${MURO_VERSION:?MURO_VERSION is unset}"
emit=$(cat "${ROOT}/scripts/emit.sh")
readme=$(cat "${ROOT}/README.md")
case "${emit}" in
  *"Muro compiler (${VER} or later)"*) ;;
  *)
    echo "scripts/emit.sh does not pin Muro ${VER}" >&2
    exit 1
    ;;
esac
case "${readme}" in
  *"Muro \`${VER}\` or later"*) ;;
  *)
    echo "README.md does not pin Muro ${VER}" >&2
    exit 1
    ;;
esac
echo "Muro pin ${VER} matches scripts/emit.sh and README.md"
