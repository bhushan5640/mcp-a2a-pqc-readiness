#!/usr/bin/env python3
"""Reject missing controls, unobserved algorithms and accidental key artifacts."""
import argparse,json,pathlib,re
from runner import rejection_reason
p=argparse.ArgumentParser();p.add_argument('output',type=pathlib.Path);a=p.parse_args()
meta=json.loads((a.output/'metadata.json').read_text());rows=json.loads((a.output/'results.json').read_text())
assert meta['classical_control_gate_pass'] and meta['ephemeral_key_directory_removed']
assert len({(r['profile'],r['case']) for r in rows})==len(rows)
assert {r['profile'] for r in rows}=={'classical','mldsa-leaf','mldsa-issuer','mldsa-all'}
for profile in ('classical','mldsa-leaf','mldsa-issuer','mldsa-all'):
 positive=next(r for r in rows if r['profile']==profile and r['case']=='positive')
 # Verified application success with missing/wrong trace fields is an observer
 # failure, never an unsupported-client result that can silently pass the job.
 if positive.get('tls',{}).get('certificate_verified') or positive.get('application_complete'):
  assert positive['control_pass'],'verified TLS/application requires complete calibrated trace and matching fixture'
 if not positive['control_pass']:
  assert positive.get('error') and not positive.get('application_complete')
  assert positive['failure_classification']!='observation_or_application_failure'
 if positive['control_pass']:
  assert positive['fixture']['headers']['mcp-method']=='server/discover'
  assert positive['provider_trace']['selected_serverhello_key_exchange']==['ecdh_x25519 (29)']
  expected='mldsa65 (0x0905)' if profile in ('mldsa-leaf','mldsa-all') else 'ecdsa_secp256r1_sha256 (0x0403)'
  assert positive['provider_trace']['certificate_verify_signature_algorithms']==[expected]
  negatives=[r for r in rows if r['profile']==profile and r['case']!='positive']
  assert {r['case'] for r in negatives}=={'hostname','untrusted','expired'}
  assert all(r['control_pass'] for r in negatives)
  assert all(rejection_reason(r) for r in negatives),'client must expose the expected validation failure, not merely any error'
for f in a.output.rglob('*'):
 if f.is_file():
  assert f.suffix in ('.json','.pem','.der','.txt'),str(f)
  assert not re.search(br'-----BEGIN (?:[A-Z0-9 -]* )?PRIVATE KEY-----',f.read_bytes()),str(f)
print(json.dumps({'validated':str(a.output),'rows':len(rows),'classical_controls':'pass','ephemeral_keys_removed':True,'artifact_private_key_scan':'pass'}))
