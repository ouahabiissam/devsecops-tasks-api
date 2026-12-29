#!/usr/bin/env bash
set -euo pipefail

ARTIFACT_PATH="${1:?Usage: $0 <path-to-jar> [owner/repo] [output-dir] [--test-tamper]}"
REPO="${2:-ouahabiissam/devsecops-tasks-api}"
OUTPUT_DIR="${3:-reports/after}"
TEST_TAMPER="${4:-}"

if [[ ! -f "$ARTIFACT_PATH" ]]; then
  echo "ERROR: Artifact file not found: ${ARTIFACT_PATH}" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"
VALID_OUT="${OUTPUT_DIR}/attestation-verified.json"
TAMPER_OUT="${OUTPUT_DIR}/attestation-tampered-fail.txt"

ORIG_HASH="$(sha256sum "$ARTIFACT_PATH" | awk '{print $1}')"
echo "=== 1. Genuine Artifact SHA-256 ==="
echo "File:   ${ARTIFACT_PATH}"
echo "SHA256: ${ORIG_HASH}"

echo "=== 2. Verifying Genuine Artifact Provenance (${REPO}) ==="
gh attestation verify "$ARTIFACT_PATH" --repo "$REPO" --format json | tee "$VALID_OUT" >/dev/null
echo "PASS: Genuine artifact verified! Saved: ${VALID_OUT}"

if [[ "$TEST_TAMPER" == "--test-tamper" ]]; then
  TMP_FILE="$(mktemp)"
  trap 'rm -f "$TMP_FILE"' EXIT
  cp "$ARTIFACT_PATH" "$TMP_FILE"
  echo "TAMPERED_LAB_BYTE" >> "$TMP_FILE"
  TAMPER_HASH="$(sha256sum "$TMP_FILE" | awk '{print $1}')"
  echo "=== 3. Tampered Artifact Negative Test ==="
  echo "Tampered SHA256: ${TAMPER_HASH}"

  set +e
  OUT="$(gh attestation verify "$TMP_FILE" --repo "$REPO" 2>&1)"
  CODE=$?
  set -e
  {
    echo "Original SHA256: ${ORIG_HASH}"
    echo "Tampered SHA256: ${TAMPER_HASH}"
    echo "Exit code:       ${CODE}"
    echo "--- Output ---"
    echo "$OUT"
  } | tee "$TAMPER_OUT"

  if [[ "$CODE" -eq 0 ]]; then
    echo "UNEXPECTED: Tampered artifact passed verification!" >&2
    exit 1
  fi
  echo "PASS (expected rejection): Tampered copy FAILED verification (exit ${CODE})."
fi
