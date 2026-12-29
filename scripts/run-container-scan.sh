#!/usr/bin/env bash
set -euo pipefail

DOCKERFILE="${1:-Dockerfile}"
IMAGE_TAG="${2:-tasks-api:hardened}"
OUTPUT_DIR="${3:-reports/after}"
PREFIX="${4:-hardened}"
FAIL_FLAG="${5:-}"

mkdir -p "$OUTPUT_DIR"
TRIVY_IMG_JSON="${OUTPUT_DIR}/trivy-image-${PREFIX}.json"
TRIVY_IMG_TXT="${OUTPUT_DIR}/trivy-image-${PREFIX}.txt"
TRIVY_CFG_JSON="${OUTPUT_DIR}/trivy-dockerfile-${PREFIX}.json"
TRIVY_CFG_TXT="${OUTPUT_DIR}/trivy-dockerfile-${PREFIX}.txt"
SBOM_IMG_JSON="${OUTPUT_DIR}/sbom-image.cdx.json"
TRIVY_SBOM_OUT="${OUTPUT_DIR}/trivy-sbom-image.json"

echo "Building ${IMAGE_TAG} from ${DOCKERFILE}..."
docker build -f "$DOCKERFILE" -t "$IMAGE_TAG" .

echo "Running Trivy config scan..."
trivy config --format json -o "$TRIVY_CFG_JSON" "$DOCKERFILE"
trivy config --format table "$DOCKERFILE" | tee "$TRIVY_CFG_TXT"

echo "Running Trivy image scan..."
trivy image --format json -o "$TRIVY_IMG_JSON" "$IMAGE_TAG"
trivy image --format table "$IMAGE_TAG" | tee "$TRIVY_IMG_TXT"

if command -v syft >/dev/null 2>&1; then
  echo "Generating CycloneDX container image SBOM..."
  syft "$IMAGE_TAG" -o "cyclonedx-json=${SBOM_IMG_JSON}"
  trivy sbom --format json -o "$TRIVY_SBOM_OUT" "$SBOM_IMG_JSON"
fi

if [[ "$FAIL_FLAG" == "--fail" ]]; then
  trivy config --severity HIGH,CRITICAL --exit-code 1 "$DOCKERFILE"
  trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$IMAGE_TAG"
fi

docker images "$IMAGE_TAG"
