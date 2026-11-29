#!/usr/bin/env bash
# Build on the oldest client runner (Ubuntu22/glibc2.35), cache only public toolchain.
set -euo pipefail
target="$1"
mkdir -p "$target/provenance"
if [[ -x "$target/bin/openssl" ]]; then
 [[ "$("$target/bin/openssl" version)" == 'OpenSSL 3.5.7 '* ]]
 "$target/bin/openssl" version -a >"$target/provenance/version.txt"
 sha256sum "$target/bin/openssl" >"$target/provenance/openssl-binary.sha256"
 exit 0
fi
build_dir="$(mktemp -d)"
trap 'rm -rf "$build_dir"' EXIT
cd "$build_dir"
curl --fail --location --proto '=https' --max-time 120 https://www.openssl.org/source/openssl-3.5.7.tar.gz -o openssl-3.5.7.tar.gz
printf '%s\n' 'a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8  openssl-3.5.7.tar.gz' >SHA256SUMS
sha256sum -c SHA256SUMS
cp SHA256SUMS "$target/provenance/openssl-source.SHA256SUMS"
tar -xzf openssl-3.5.7.tar.gz
cd openssl-3.5.7
./Configure --prefix="$target" --openssldir=/usr/lib/ssl no-shared >"$target/provenance/configure.log" 2>&1
make -j2 build_sw >"$target/provenance/build.log" 2>&1
make install_sw >"$target/provenance/install.log" 2>&1
[[ "$("$target/bin/openssl" version)" == 'OpenSSL 3.5.7 '* ]]
"$target/bin/openssl" version -a >"$target/provenance/version.txt"
sha256sum "$target/bin/openssl" >"$target/provenance/openssl-binary.sha256"
