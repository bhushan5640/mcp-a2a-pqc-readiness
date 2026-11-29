#!/usr/bin/env python3
"""Run the frozen v2 Java transport with pinned JDKs; keep v2 evidence untouched."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / 'reproducibility/java-v3/config.json'


def load_baseline():
    config = json.loads(CONFIG.read_text())
    for path, expected in config['frozen_source_sha256'].items():
        actual = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
        if actual != expected:
            raise RuntimeError(f'frozen source mismatch: {path}')
    spec = importlib.util.spec_from_file_location('java_v3_frozen_baseline', ROOT / 'reproducibility/runtime-matrix-v2/runner.py')
    baseline = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(baseline)
    return baseline, config


def run(a):
    baseline, config = load_baseline()
    if a.public and os.getenv('JAVA_V3_PUBLIC') != '1':
        raise RuntimeError('public collection requires --public and JAVA_V3_PUBLIC=1 in an authorized direct measurement environment')
    runtime = config['runtimes'][a.runtime]
    baseline_capture = baseline.capture

    def capture(cmd, out, name):
        row = baseline_capture(cmd, out, name)
        # Reuse exact transport, request bytes, trust and capture path. Add freshness
        # audit without interpreting offered groups as completed negotiation.
        trace = baseline.command(['tshark', '-r', str(out / (name + '.handshakes.pcapng')),
            '-Y', 'tls.handshake.type == 2 && tls.handshake.extension.type == 41',
            '-T', 'fields', '-e', 'tcp.stream'])
        if trace.returncode:
            raise RuntimeError('ServerHello PSK audit decode failed')
        row['serverhello_psk_selection_absent'] = not trace.stdout.strip()
        row['runtime_id'] = a.runtime
        row['release_stage'] = runtime['release_stage']
        row['sdk'] = None
        row['application_complete'] = None
        row['application_outcome'] = ('HTTP_' + str(row['status']) + '_without_SDK_validation') if 'status' in row else 'no_HTTP_response'
        row['http_transport_request_budget'] = 1
        if row.get('tls'):
            if row['java'] != runtime['runtime_version'] or row['vendor'] != runtime['vendor']:
                raise RuntimeError('runtime build/vendor does not match pin')
            if not row['tls_provider'].startswith('SunJSSE version ' + runtime['provider_version']):
                raise RuntimeError('unexpected TLS provider')
            if row['tls']['version'] != 'TLSv1.3' or not row['serverhello_psk_selection_absent']:
                raise RuntimeError('verified connection is not fresh TLS1.3')
        return row

    baseline.capture = capture
    a.output.mkdir(parents=True, exist_ok=True)
    provenance = dict(runtime_id=a.runtime, runtime_pin=runtime,
        baseline_config_sha256=hashlib.sha256(CONFIG.read_bytes()).hexdigest(),
        runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        public_authorized=a.public, transport_scope='frozen v2 java.net.http.HttpClient; MCP-shaped server/discover; no official Java MCP SDK')
    (a.output / 'java-v3-provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
    sys.argv = ['runner.py', '--row', 'jdk', '--client', 'mcp', '--openssl', a.openssl, '--output', str(a.output)]
    if a.public:
        sys.argv.append('--public')
    baseline.main()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--runtime', choices=['jdk25', 'jdk27'], required=True)
    p.add_argument('--openssl', required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--public', action='store_true', help='explicitly authorized GHA only; default is owned controls')
    run(p.parse_args())


if __name__ == '__main__':
    main()
