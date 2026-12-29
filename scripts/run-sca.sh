#!/usr/bin/env bash
set -euo pipefail

OUTPUT_DIR="${1:-reports/before}"
FAIL_FLAG=""
if [[ "${2:-}" == "--fail" ]]; then
  FAIL_FLAG="--exit-code 1"
fi
TRIVY_VERSION="0.77.0"

mkdir -p "$OUTPUT_DIR"
TREE_OUT="${OUTPUT_DIR}/maven-dependency-tree.txt"
JSON_OUT="${OUTPUT_DIR}/trivy-fs.json"
TXT_OUT="${OUTPUT_DIR}/trivy-fs.txt"
FIXABLE_OUT="${OUTPUT_DIR}/trivy-fs-high-critical-fixable.txt"

echo "Generating Maven dependency tree -> ${TREE_OUT}"
mvn -B -q dependency:tree -DoutputFile="$TREE_OUT"

if command -v trivy >/dev/null 2>&1; then
  trivy fs --scanners vuln --format json -o "$JSON_OUT" .
  trivy fs --scanners vuln --format table . | tee "$TXT_OUT"
  trivy fs --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format table $FAIL_FLAG . | tee "$FIXABLE_OUT"
else
  docker run --rm -v "${PWD}:/src" -w /src "aquasec/trivy:${TRIVY_VERSION}" fs --scanners vuln --format json -o "$JSON_OUT" .
  docker run --rm -v "${PWD}:/src" -w /src "aquasec/trivy:${TRIVY_VERSION}" fs --scanners vuln --format table . | tee "$TXT_OUT"
  docker run --rm -v "${PWD}:/src" -w /src "aquasec/trivy:${TRIVY_VERSION}" fs --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format table $FAIL_FLAG . | tee "$FIXABLE_OUT"
fi

echo "Saved reports: ${TREE_OUT}, ${JSON_OUT}, ${TXT_OUT}, ${FIXABLE_OUT}"
