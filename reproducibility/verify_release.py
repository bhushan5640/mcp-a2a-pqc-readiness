#!/usr/bin/env python3
"""Verify released file hashes and selected dataset relationships, without network access."""
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(name):
    return json.loads((ROOT / name).read_text())


def read_csv(name):
    with (ROOT / name).open(newline='') as stream:
        return list(csv.DictReader(stream))


def main():
    manifest = read_json('MANIFEST.json')
    names = set()
    for entry in manifest['files']:
        relative = Path(entry['path'])
        require(not relative.is_absolute() and '..' not in relative.parts, 'Unsafe manifest path')
        require(entry['path'] not in names, 'Duplicate manifest entry')
        names.add(entry['path'])
        path = ROOT / relative
        require(not path.is_symlink(), f'Symlink: {relative}')
        payload = path.read_bytes()
        require(len(payload) == entry['bytes'], f'Size mismatch: {relative}')
        require(hashlib.sha256(payload).hexdigest() == entry['sha256'], f'Hash mismatch: {relative}')

    census = read_json('data/mcp-census-2026-10/summary.json')
    profiles = {row['profile']: row for row in census['tls_profiles']}
    for row in profiles.values():
        require(row['hybrid'] + row['classical'] + row['other_group'] + row['unknown_group'] == row['verified'], 'TLS verified partition')
        require(row['verified'] + row['unknown_or_not_verified'] == row['eligible'] == 4739, 'TLS eligible partition')
    reference = profiles['reference-default']
    require((reference['hybrid'], reference['classical'], reference['verified']) == (3221, 1088, 4309), 'Reference headline changed')
    table = {row['profile']: row for row in read_csv('data/mcp-census-2026-10/tls-profiles.csv')}
    for profile, row in profiles.items():
        for key in ['eligible', 'verified', 'hybrid', 'classical', 'unknown_or_not_verified']:
            require(int(table[profile][key]) == row[key], f'CSV/JSON mismatch: {profile}/{key}')
    pairs = next(row for row in census['resource_issuer_discordance']
                 if row['profile'] == 'reference-default' and row['unit'] == 'directed_resource_issuer_authority_pair')
    require(pairs['comparable'] == 330 and pairs['resource_classical_issuer_hybrid'] + pairs['resource_hybrid_issuer_classical'] == 51, 'Authorization contrast')
    auth = census['authorization']
    require(auth['unique_exact_issuer_match_as_documents_with_any_signing_field_value'] + auth['unique_exact_issuer_match_as_documents_without_signing_field_value'] == auth['unique_exact_issuer_match_as_documents'] == 1493, 'AS metadata partition')
    require(sum(census['certificates']['leaf_public_key_algorithm_counts'].values()) == reference['verified'], 'Certificate denominator')

    frame = read_json('data/agent-cards-2026-10/summary.json')
    require(frame['parsed_hosts_before_control_exclusion'] - frame['same_body_catchall_excluded'] == frame['retained_hosts'] == 1039, 'Card-frame denominator')
    require(frame['raw_jcs_valid_hosts'] + frame['invalid_hosts'] + frame['no_resolved_key_hosts'] == frame['signed_retained_hosts'] == 26, 'Signed-host partition')
    require(sum(frame['retained_control_classes'].values()) == 1039 and frame['retained_flagged_controls'] == 283, 'Card controls')
    require(sum(frame['signature_entries_by_algorithm'].values()) == frame['retained_signature_entries'], 'Signature-entry partition')
    require(frame['raw_jcs_valid_hosts'] == 7 and frame['sdk_projection_valid_additional_hosts'] == 0, 'Signature representation counts')

    java = read_csv('data/java-v3-paired-observations.csv')
    counts = Counter((row['runtime'], row['negotiated_group']) for row in java)
    require(len(java) == 20 and counts == {('jdk25', 'X25519'): 10, ('jdk27', 'X25519'): 4, ('jdk27', 'X25519MLKEM768'): 6}, 'Paired Java counts')
    pki = read_csv('data/private-pki-client-matrix.csv')
    require(len(pki) == 20 and len({row['client_configuration'] for row in pki}) == 5, 'Private-PKI dimensions')
    require(sum(row['outcome'] == 'verified_TLS_and_application_success' for row in pki) == 14, 'Private-PKI successes')
    require(len(read_csv('data/signature-policy-lab-reference.csv')) == 11, 'Policy-lab reference cases')
    print(json.dumps({'status': 'pass', 'manifest_files_verified': len(names),
                      'checks': ['file hashes', 'MCP census partitions and CSV/JSON agreement',
                                 'authorization denominators', 'Agent Card populations',
                                 'paired Java counts', 'private-PKI matrix', 'policy-lab case count'],
                      'scope': 'Offline integrity and arithmetic; no raw-data replay or live measurement'}, indent=2))


if __name__ == '__main__':
    main()
