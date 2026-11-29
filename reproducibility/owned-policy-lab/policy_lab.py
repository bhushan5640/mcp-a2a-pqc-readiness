#!/usr/bin/env python3
"""Reproduce an owned A2A signature-policy lab; no network access is used."""
from __future__ import annotations

import base64
import copy
import importlib.metadata as metadata
import json
from pathlib import Path
import argparse

import jwt
from a2a.types import AgentCard, AgentCardSignature
from a2a.utils import signing
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from google.protobuf.json_format import ParseDict


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("policy-lab-results.json"))
    args = parser.parse_args()

    classical = ed25519.Ed25519PrivateKey.generate()
    pq = mldsa.MLDSA65PrivateKey.generate()
    public_keys = {"classical-lab-key": classical.public_key(), "pq-lab-key": pq.public_key()}
    card = ParseDict({
        "name": "Owned mixed-signature laboratory fixture",
        "description": "Synthetic A2A identity fixture; no deployed service.",
        "version": "1.0.0",
        "supportedInterfaces": [{"url": "https://agent.example.invalid/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": False},
        "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "lab", "name": "Lab", "description": "Never invoked", "tags": ["fixture"]}],
    }, AgentCard())
    payload = signing._canonicalize_agent_card(card).encode()

    def make_signature(alg, kid, key):
        protected = b64(json.dumps({"alg": alg, "kid": kid, "typ": "JOSE"}, separators=(",", ":"), sort_keys=True).encode())
        message = (protected + "." + b64(payload)).encode("ascii")
        return AgentCardSignature(protected=protected, signature=b64(key.sign(message)))

    c = make_signature("EdDSA", "classical-lab-key", classical)
    p = make_signature("ML-DSA-65", "pq-lab-key", pq)

    def corrupt(sig):
        changed = copy.deepcopy(sig)
        raw = bytearray(unb64(sig.signature)); raw[0] ^= 1
        changed.signature = b64(bytes(raw))
        return changed

    variants = {
        "classical_only_valid": [c], "pq_only_valid": [p],
        "both_valid_classical_first": [c, p], "both_valid_pq_first": [p, c],
        "classical_valid_pq_invalid": [c, corrupt(p)],
        "pq_valid_classical_invalid": [corrupt(c), p],
        "both_invalid": [corrupt(c), corrupt(p)], "all_signatures_stripped": [],
        "pq_signature_stripped": [c], "classical_signature_stripped": [p],
        "payload_tampered": [c, p],
    }
    sdk_policies = {
        "sdk_allow_classical": ["EdDSA"],
        "sdk_allow_classical_and_pq": ["EdDSA", "ML-DSA-65"],
        "sdk_allow_pq_only": ["ML-DSA-65"],
    }

    def key_provider(kid, jku):
        if jku is not None or kid not in public_keys:
            raise jwt.exceptions.InvalidKeyError("Untrusted key reference")
        return public_keys[kid].public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    expected_sdk = {"classical_only_valid", "both_valid_classical_first", "both_valid_pq_first", "classical_valid_pq_invalid", "pq_signature_stripped"}
    rows = []
    for name, signatures in variants.items():
        fixture = copy.deepcopy(card)
        fixture.signatures.extend(signatures)
        if name == "payload_tampered":
            fixture.description = "Altered after signing"
        current_payload = signing._canonicalize_agent_card(fixture).encode()
        legs = []
        for signature in fixture.signatures:
            header = json.loads(unb64(signature.protected))
            message = (signature.protected + "." + b64(current_payload)).encode("ascii")
            try:
                public_keys[header["kid"]].verify(unb64(signature.signature), message)
                valid = True
            except InvalidSignature:
                valid = False
            legs.append({"alg": header["alg"], "valid": valid})
        valid_algs = {x["alg"] for x in legs if x["valid"]}
        row = {
            "case": name,
            "individual_mathematical_checks": legs,
            "local_any_supported_valid": bool(valid_algs),
            "local_require_pq": "ML-DSA-65" in valid_algs,
            "local_require_both": {"EdDSA", "ML-DSA-65"} <= valid_algs,
        }
        for policy, allowlist in sdk_policies.items():
            try:
                signing.create_signature_verifier(key_provider, allowlist)(fixture)
                row[policy] = True
            except Exception:
                row[policy] = False
        assert row["sdk_allow_classical"] == (name in expected_sdk), name
        assert row["sdk_allow_classical_and_pq"] == (name in expected_sdk), name
        assert not row["sdk_allow_pq_only"], name
        rows.append(row)

    result = {
        "study_type": "owned_local_lab_not_public_deployment_observation",
        "versions": {p: metadata.version(p) for p in ["a2a-sdk", "PyJWT", "cryptography", "protobuf", "pydantic"]},
        "canonicalization": "Pinned A2A SDK canonicalizer; the same bytes are used for SDK and local policy checks.",
        "scope": "Ephemeral Ed25519 and ML-DSA-65 keys; no external keys, network requests, services, tokens, tasks, or tool calls.",
        "policy_note": "Any-valid-signature OR acceptance is an intentional policy choice, not itself a vulnerability. The SDK allowlist does not implement ML-DSA verification.",
        "rows": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"cases": len(rows), "sdk_accepted_when_classical_allowed": sum(r["sdk_allow_classical"] for r in rows), "output": str(args.output)}))


if __name__ == "__main__":
    main()
