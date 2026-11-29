#!/usr/bin/env python3
"""Verify aggregate arithmetic offline; does not recreate excluded source data."""
import json
from pathlib import Path
p=Path(__file__).resolve().parents[2]/'data/as-signing-algorithm-aggregates-v3.json'
d=json.loads(p.read_text()); n=d['scope']['exact_issuer_document_count']
assert n==104 and d['scope']['unique_expected_issuer_uri_string_count']==80
for name,r in d['field_results'].items():
 c=r['state_counts_mutually_exclusive']; assert sum(c.values())==n
 assert r['documents_with_field_present']==n-c['missing_unknown']
 assert all(0<=v<=n for v in r['algorithm_value_document_counts_verbatim'].values())
 assert not r['ML_DSA_like_value_document_counts_verbatim']
u=d['core_field_union_document_counts']
assert u['with_any_algorithm_label']+u['with_none_of_four_inspected_fields']==n
assert u['with_PQ_signature_algorithm_label']==0
print('AS aggregate arithmetic verified; raw-document reanalysis is outside this export')
