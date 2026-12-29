#!/usr/bin/env bash
set -euo pipefail

OUTPUT_DIR="${1:-reports/after}"
IMAGE_TAG="${2:-}"
SYFT_VERSION="1.58.0"
TRIVY_VERSION="0.77.0"

mkdir -p "$OUTPUT_DIR"
SBOM_APP="${OUTPUT_DIR}/sbom-app.cdx.json"
TRIVY_JSON="${OUTPUT_DIR}/trivy-sbom.json"
TRIVY_TXT="${OUTPUT_DIR}/trivy-sbom.txt"

echo "Building latest JAR..."
mvn -B clean package -DskipTests

if command -v syft >/dev/null 2>&1; then
  syft . -o "cyclonedx-json=${SBOM_APP}"
else
  docker run --rm -v "${PWD}:/src" -w /src "anchore/syft:v${SYFT_VERSION}" . -o "cyclonedx-json=${SBOM_APP}"
fi

if command -v trivy >/dev/null 2>&1; then
  trivy sbom --format json -o "$TRIVY_JSON" "$SBOM_APP"
  trivy sbom --format table "$SBOM_APP" | tee "$TRIVY_TXT"
else
  docker run --rm -v "${PWD}:/src" -w /src "aquasec/trivy:${TRIVY_VERSION}" sbom --format json -o "$TRIVY_JSON" "$SBOM_APP"
  docker run --rm -v "${PWD}:/src" -w /src "aquasec/trivy:${TRIVY_VERSION}" sbom --format table "$SBOM_APP" | tee "$TRIVY_TXT"
fi

if [[ -n "$IMAGE_TAG" ]]; then
  SBOM_IMG="${OUTPUT_DIR}/sbom-image.cdx.json"
  syft "$IMAGE_TAG" -o "cyclonedx-json=${SBOM_IMG}"
  echo "Saved image SBOM: ${SBOM_IMG}"
fi

echo "Saved SBOM: ${SBOM_APP}"
echo "Saved Trivy SBOM reports: ${TRIVY_JSON}, ${TRIVY_TXT}"
