#!/usr/bin/env bash
set -euo pipefail

SOURCE="${1:-.}"
OUTPUT_DIR="${2:-reports/before}"
PREFIX="${3:-gitleaks}"
NO_GIT_FLAG="${4:-}"
GITLEAKS_VERSION="8.30.1"

mkdir -p "$OUTPUT_DIR"
JSON_OUT="${OUTPUT_DIR}/${PREFIX}.json"

ARGS=(detect --source "$SOURCE" --config .gitleaks.toml --report-format json --report-path "$JSON_OUT" --redact=100 --verbose)
if [[ "$NO_GIT_FLAG" == "--no-git" ]]; then
  ARGS+=(--no-git)
fi

if command -v gitleaks >/dev/null 2>&1; then
  echo "Running local Gitleaks..."
  gitleaks "${ARGS[@]}"
else
  echo "Local Gitleaks not found; running via Docker (ghcr.io/gitleaks/gitleaks:v${GITLEAKS_VERSION})..."
  docker run --rm -v "${PWD}:/repo" -w /repo "ghcr.io/gitleaks/gitleaks:v${GITLEAKS_VERSION}" "${ARGS[@]}"
fi

echo "Saved REDACTED JSON report: ${JSON_OUT}"
