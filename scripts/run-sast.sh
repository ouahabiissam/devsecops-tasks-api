#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-src/}"
OUTPUT_DIR="${2:-reports/before}"
PREFIX="${3:-semgrep}"
FAIL_FLAG=""
if [[ "${4:-}" == "--error" ]]; then
  FAIL_FLAG="--error"
fi

mkdir -p "$OUTPUT_DIR"
JSON_OUT="${OUTPUT_DIR}/${PREFIX}.json"
TXT_OUT="${OUTPUT_DIR}/${PREFIX}.txt"

# Note: `p/spring` returns HTTP 404 on the Semgrep Registry; `p/java`, `p/owasp-top-ten`, and `p/security-audit` cover Java/Spring rules.
RULES=(--config p/java --config p/owasp-top-ten --config p/security-audit)
SEMGREP_IMAGE="semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40" # 1.189.0

if command -v semgrep >/dev/null 2>&1; then
  echo "Running local Semgrep on ${TARGET}..."
  semgrep scan --metrics=off $FAIL_FLAG "${RULES[@]}" --json -o "$JSON_OUT" "$TARGET"
  semgrep scan --metrics=off $FAIL_FLAG "${RULES[@]}" --text "$TARGET" 2>&1 | tee "$TXT_OUT"
else
  echo "Local Semgrep not found; running via Docker (${SEMGREP_IMAGE}) on ${TARGET}..."
  docker run --rm -v "${PWD}:/src" -w /src "$SEMGREP_IMAGE" \
    semgrep scan --metrics=off $FAIL_FLAG "${RULES[@]}" --json -o "$JSON_OUT" "$TARGET"
  docker run --rm -v "${PWD}:/src" -w /src "$SEMGREP_IMAGE" \
    semgrep scan --metrics=off $FAIL_FLAG "${RULES[@]}" --text "$TARGET" 2>&1 | tee "$TXT_OUT"
fi

echo "Saved JSON report: ${JSON_OUT}"
echo "Saved text report: ${TXT_OUT}"
