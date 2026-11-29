#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd)"
: "${MATRIX_ROW:?Set MATRIX_ROW to a reviewed client configuration}"
OUTPUT="${PRIVATE_PKI_OUTPUT:-$ROOT/artifacts/private-pki-${MATRIX_ROW}-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUTPUT/provenance"
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl python3 python3-venv >/tmp/private-pki-apt.log 2>&1
cp /tmp/private-pki-apt.log "$OUTPUT/provenance/"
FIXTURE_OPENSSL="${PRIVATE_PKI_OPENSSL:-/opt/fixture-openssl/bin/openssl}"
fixture_version="$("$FIXTURE_OPENSSL" version 2>/dev/null || true)"
if [[ "$fixture_version" != 'OpenSSL 3.5.7 '* ]]; then
 apt-get install -y --no-install-recommends build-essential perl >/tmp/private-pki-build-apt.log 2>&1
 cp /tmp/private-pki-build-apt.log "$OUTPUT/provenance/"
 bash "$SCRIPT_DIR/build_openssl.sh" "$OUTPUT/toolchain"
 FIXTURE_OPENSSL="$OUTPUT/toolchain/bin/openssl"
fi
cd "$ROOT"
if [[ "$MATRIX_ROW" == python* ]]; then
 VENV="${PRIVATE_PKI_VENV:-/tmp/private-pki-client-${MATRIX_ROW}}"
 python3 -m venv "$VENV"
 "$VENV/bin/pip" install --only-binary=:all: --require-hashes -r reproducibility/runtime-matrix-v2/requirements.lock >"$OUTPUT/provenance/pip-install.log" 2>&1
 "$VENV/bin/pip" freeze >"$OUTPUT/provenance/pip-freeze.txt"
 "$VENV/bin/python" reproducibility/private-pki-lab/runner.py --row "$MATRIX_ROW" --client python-sdk --python "$VENV/bin/python" --openssl "$FIXTURE_OPENSSL" --output "$OUTPUT/results"
elif [[ "$MATRIX_ROW" == go* ]]; then
 cd "$ROOT/reproducibility/runtime-matrix-v2"
 go version >"$OUTPUT/provenance/go-version.txt"
 go mod verify >"$OUTPUT/provenance/go-mod-verify.txt"
 GOTOOLCHAIN=local go build -buildvcs=false -trimpath -o "/tmp/private-pki-go-${MATRIX_ROW}" .
 go version -m "/tmp/private-pki-go-${MATRIX_ROW}" >"$OUTPUT/provenance/go-build-info.txt"
 sha256sum "/tmp/private-pki-go-${MATRIX_ROW}" >"$OUTPUT/provenance/go-binary.sha256"
 cd "$ROOT"
 python3 reproducibility/private-pki-lab/runner.py --row "$MATRIX_ROW" --client go-sdk --go-binary "/tmp/private-pki-go-${MATRIX_ROW}" --openssl "$FIXTURE_OPENSSL" --output "$OUTPUT/results"
elif [[ "$MATRIX_ROW" == jdk* ]]; then
 java -XshowSettings:properties -version >"$OUTPUT/provenance/java-settings.txt" 2>&1
 python3 reproducibility/private-pki-lab/runner.py --row "$MATRIX_ROW" --client jdk-transport --openssl "$FIXTURE_OPENSSL" --output "$OUTPUT/results"
elif [[ "$MATRIX_ROW" == node* ]]; then
 node --version >"$OUTPUT/provenance/node-version.txt"
 python3 reproducibility/private-pki-lab/runner.py --row "$MATRIX_ROW" --client node-transport --openssl "$FIXTURE_OPENSSL" --output "$OUTPUT/results"
else
 echo "Unknown MATRIX_ROW: $MATRIX_ROW" >&2; exit 2
fi
python3 reproducibility/private-pki-lab/validate_output.py "$OUTPUT/results" >"$OUTPUT/provenance/validation.json"
printf 'Owned private-PKI result: %s\n' "$OUTPUT"
