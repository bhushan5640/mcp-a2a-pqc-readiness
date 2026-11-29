#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd)"
: "${MATRIX_ROW:?Set MATRIX_ROW to a reviewed matrix row}"
mkdir -p "$ROOT/artifacts/provenance"
exec > >(tee -a "$ROOT/artifacts/provenance/bootstrap-output.txt") 2>&1
trap 'bootstrap_status=$?; printf "bootstrap_failed line=%s exit=%s\n" "$LINENO" "$bootstrap_status" >&2; exit "$bootstrap_status"' ERR
runner_scope=()
if [[ "${RUNTIME_PUBLIC:-0}" == 1 ]]; then
 runner_scope+=(--public)
fi
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl build-essential perl python3 python3-venv tcpdump tshark git >/tmp/bootstrap-apt.log 2>&1
cp /tmp/bootstrap-apt.log "$ROOT/artifacts/provenance/"
# A static fixture OpenSSL is distinct from the subject's native libssl.
cd /tmp
curl --fail --location --proto '=https' --max-time 120 https://www.openssl.org/source/openssl-3.5.7.tar.gz -o openssl.tar.gz
curl --fail --location --proto '=https' --max-time 30 https://www.openssl.org/source/openssl-3.5.7.tar.gz.sha256 -o openssl.sha256
python3 - <<'PY'
import pathlib,re
h=re.findall(r'(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])',pathlib.Path('openssl.sha256').read_text());assert len(h)==1
pathlib.Path('SHA256SUMS').write_text(h[0].lower()+'  openssl.tar.gz\n')
PY
sha256sum -c SHA256SUMS
cp SHA256SUMS "$ROOT/artifacts/provenance/openssl-source.SHA256SUMS"
tar -xzf openssl.tar.gz
cd openssl-3.5.7
./Configure --prefix=/opt/fixture-openssl --openssldir=/usr/lib/ssl no-shared >"$ROOT/artifacts/provenance/openssl-configure.log" 2>&1
make -j2 build_sw >"$ROOT/artifacts/provenance/openssl-build.log" 2>&1
make install_sw >"$ROOT/artifacts/provenance/openssl-install.log" 2>&1
sha256sum /opt/fixture-openssl/bin/openssl >"$ROOT/artifacts/provenance/openssl-binary.sha256"
cd "$ROOT"
if [[ "$MATRIX_ROW" == python* ]]; then
 python3 -m venv /opt/client
 /opt/client/bin/pip install --only-binary=:all: --require-hashes -r reproducibility/runtime-matrix-v2/requirements.lock >"$ROOT/artifacts/provenance/pip-install.log" 2>&1
 /opt/client/bin/pip freeze >"$ROOT/artifacts/provenance/pip-freeze.txt"
 /opt/client/bin/pip --version >"$ROOT/artifacts/provenance/pip-version.txt"
 if /opt/client/bin/pip help inspect >/dev/null 2>&1; then
  /opt/client/bin/pip inspect >"$ROOT/artifacts/provenance/pip-inspect.json"
 else
  /opt/client/bin/pip list --format=json >"$ROOT/artifacts/provenance/pip-list.json"
 fi
 /opt/client/bin/python reproducibility/runtime-matrix-v2/runner.py --row "$MATRIX_ROW" --client mcp --openssl /opt/fixture-openssl/bin/openssl --output artifacts/mcp "${runner_scope[@]}"
 /opt/client/bin/python reproducibility/runtime-matrix-v2/runner.py --row "$MATRIX_ROW" --client a2a --openssl /opt/fixture-openssl/bin/openssl --output artifacts/a2a "${runner_scope[@]}"
elif [[ "$MATRIX_ROW" == go* ]]; then
 cd "$ROOT/reproducibility/runtime-matrix-v2"
 go version >"$ROOT/artifacts/provenance/go-version.txt"
 go env GOROOT GOVERSION GOOS GOARCH GOTOOLCHAIN GOFIPS140 >"$ROOT/artifacts/provenance/go-env.txt"
 go mod verify >"$ROOT/artifacts/provenance/go-mod-verify.txt"
 GOTOOLCHAIN=local go build -buildvcs=false -trimpath -o /opt/go-client . >"$ROOT/artifacts/provenance/go-build.txt" 2>&1
 go version -m /opt/go-client >"$ROOT/artifacts/provenance/go-build-info.txt"
 sha256sum /opt/go-client >"$ROOT/artifacts/provenance/go-binary.sha256"
 cd "$ROOT"
 python3 reproducibility/runtime-matrix-v2/runner.py --row "$MATRIX_ROW" --openssl /opt/fixture-openssl/bin/openssl --go-binary /opt/go-client --output artifacts/mcp "${runner_scope[@]}"
else
 java -XshowSettings:properties -version >"$ROOT/artifacts/provenance/java-settings.txt" 2>&1
 sha256sum "$(readlink -f "$(command -v java)")" >"$ROOT/artifacts/provenance/java-binary.sha256"
 python3 reproducibility/runtime-matrix-v2/runner.py --row jdk --openssl /opt/fixture-openssl/bin/openssl --output artifacts/mcp "${runner_scope[@]}"
fi
