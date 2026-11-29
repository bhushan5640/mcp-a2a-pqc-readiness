#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
cd "$PACKAGE_DIR"
export DEBIAN_FRONTEND=noninteractive
mkdir -p artifacts/provenance
exec > >(tee -a artifacts/provenance/bootstrap-output.txt) 2>&1
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl build-essential perl python3 tcpdump tshark >/tmp/java-v3-apt.log 2>&1
cp /tmp/java-v3-apt.log artifacts/provenance/
python3 - <<'PY'
import hashlib,json,pathlib,subprocess,tarfile
config=json.loads(pathlib.Path('reproducibility/java-v3/config.json').read_text())
for name,runtime in config['runtimes'].items():
    archive=pathlib.Path('/tmp/'+name+'.tar.gz')
    subprocess.run(['curl','--fail','--location','--proto','=https','--max-time','180',runtime['archive_url'],'-o',str(archive)],check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=runtime['archive_sha256']:raise RuntimeError('JDK archive checksum mismatch')
    dest=pathlib.Path('/opt/'+name);dest.mkdir(exist_ok=True)
    with tarfile.open(archive) as tar:
        members=tar.getmembers();top=members[0].name.split('/')[0]
        tar.extractall('/tmp/java-v3-'+name,filter='tar')
    subprocess.run(['cp','-a','/tmp/java-v3-'+name+'/'+top+'/.',str(dest)],check=True)
    pathlib.Path('artifacts/provenance/'+name+'-archive.sha256').write_text(runtime['archive_sha256']+'  '+runtime['archive_url']+'\n')
PY
# Independent fixture server: do not replace/configure either subject JSSE.
cd /tmp
curl --fail --location --proto '=https' --max-time 180 https://www.openssl.org/source/openssl-3.5.7.tar.gz -o java-v3-openssl.tar.gz
printf '%s  %s\n' a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8 java-v3-openssl.tar.gz | sha256sum -c -
tar -xzf java-v3-openssl.tar.gz
cd openssl-3.5.7
./Configure --prefix=/opt/fixture-openssl --openssldir=/usr/lib/ssl no-shared >$PACKAGE_DIR/artifacts/provenance/openssl-configure.log 2>&1
make -j2 build_sw >$PACKAGE_DIR/artifacts/provenance/openssl-build.log 2>&1
make install_sw >$PACKAGE_DIR/artifacts/provenance/openssl-install.log 2>&1
cd "$PACKAGE_DIR"
sha256sum /opt/fixture-openssl/bin/openssl >artifacts/provenance/openssl-binary.sha256
for runtime in jdk25 jdk27; do
 export JAVA_HOME="/opt/$runtime"
 export PATH="$JAVA_HOME/bin:$PATH"
 java -XshowSettings:properties -version >"artifacts/provenance/$runtime-settings.txt" 2>&1
 sha256sum "$JAVA_HOME/bin/java" "$JAVA_HOME/lib/modules" >"artifacts/provenance/$runtime-binaries.sha256"
 cp "$JAVA_HOME/release" "artifacts/provenance/$runtime-release.txt"
 # Both runtimes must pass before either public panel is attempted.
 python3 reproducibility/java-v3/runner.py --runtime "$runtime" --openssl /opt/fixture-openssl/bin/openssl --output "artifacts/$runtime-owned"
done
if [[ "${JAVA_V3_PUBLIC:-0}" == 1 ]]; then
 for runtime in jdk25 jdk27; do
  export JAVA_HOME="/opt/$runtime"
  export PATH="$JAVA_HOME/bin:$PATH"
  python3 reproducibility/java-v3/runner.py --runtime "$runtime" --openssl /opt/fixture-openssl/bin/openssl --output "artifacts/$runtime-public" --public
 done
fi
