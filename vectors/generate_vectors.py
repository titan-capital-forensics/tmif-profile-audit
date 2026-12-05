#!/usr/bin/env python3
"""Generate deterministic RFC 8949 CBOR / RFC 9052 Ed25519 COSE_Sign1 conformance vectors (v2.0.0)."""

import hashlib
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUT_DIR = Path(__file__).resolve().parent
OUT_JSON = OUT_DIR / "tmif_conformance_vectors.json"
OUT_SUMS = OUT_DIR / "SHA256SUMS"


class CborTag:
    def __init__(self, tag: int, value):
        self.tag = tag
        self.value = value


def _encode_head(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n < 256:
        return bytes([m | 24, n])
    if n < 65536:
        return bytes([m | 25]) + struct.pack(">H", n)
    if n < 4294967296:
        return bytes([m | 26]) + struct.pack(">I", n)
    return bytes([m | 27]) + struct.pack(">Q", n)


def cbor_encode(obj) -> bytes:
    """Deterministic RFC 8949 canonical CBOR encoder."""
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        if obj >= 0:
            return _encode_head(0, obj)
        return _encode_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _encode_head(2, len(obj)) + obj
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return _encode_head(3, len(b)) + b
    if isinstance(obj, list):
        return _encode_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in obj.items()]
        items.sort(key=lambda kv: (len(kv[0]), kv[0]))
        return _encode_head(5, len(items)) + b"".join(k + v for k, v in items)
    if isinstance(obj, CborTag):
        return _encode_head(6, obj.tag) + cbor_encode(obj.value)
    raise TypeError(f"Unsupported CBOR type: {type(obj)}")


def test_key(role_name: str) -> tuple[Ed25519PrivateKey, str, bytes]:
    """Deterministic non-secret test seed for reproducible conformance fixtures only."""
    seed = hashlib.sha256(f"tmif-profile-audit-test-seed:{role_name}".encode()).digest()
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    kid = hashlib.sha256(pk_bytes).digest()[:8]
    return sk, pk_bytes.hex(), kid


def sign_cose_sign1(
    role_name: str,
    content_type: str,
    iss: str,
    sub: str,
    iat: int,
    cti: bytes,
    payload: dict,
) -> dict:
    sk, pk_hex, kid = test_key(role_name)
    protected_map = {
        1: -8,  # EdDSA
        3: content_type,
        4: kid,  # RFC 9943 / RFC 9052 explicit kid
        15: {1: iss, 2: sub, 6: iat, 7: cti},  # cwt_claims (RFC 9597)
    }
    protected_bstr = cbor_encode(protected_map)
    payload_bstr = cbor_encode(payload)
    sig_structure = cbor_encode(["Signature1", protected_bstr, b"", payload_bstr])
    sig = sk.sign(sig_structure)
    cose_bytes = cbor_encode(CborTag(18, [protected_bstr, {}, payload_bstr, sig]))
    return {
        "signer_role": role_name,
        "pub_key_hex": pk_hex,
        "kid_hex": kid.hex(),
        "iss": iss,
        "sub": sub,
        "iat": iat,
        "cti_hex": cti.hex(),
        "content_type": content_type,
        "payload_cbor_hex": payload_bstr.hex(),
        "payload_sha256": hashlib.sha256(payload_bstr).hexdigest(),
        "cose_sign1_cbor_hex": cose_bytes.hex(),
        "cose_sign1_sha256": hashlib.sha256(cose_bytes).hexdigest(),
    }


def sign_test_log_receipt(
    target_cti: bytes,
    stmt_cose_bytes: bytes,
    tree_size: int,
    leaf_index: int,
) -> dict:
    """Synthetic test-log COSE Receipt fixture (distinct from producer Signed Statements)."""
    receipt_cti = hashlib.sha256(b"receipt:" + target_cti).digest()[:16]
    leaf_digest = hashlib.sha256(stmt_cose_bytes).digest()
    sibling_hash = hashlib.sha256(b"tmif-test-merkle-sibling-0:" + target_cti).digest()
    return sign_cose_sign1(
        "ts-log-operator",
        "application/scitt-receipt+cbor",
        "did:example:scitt-ts-log",
        f"urn:scitt:receipt:{target_cti.hex()}",
        1796400050,
        receipt_cti,
        {
            1: target_cti,
            2: leaf_digest,
            3: tree_size,
            4: leaf_index,
            5: [sibling_hash],
        },
    )


def sign_witness_checkpoint(witness_id: str, tree_size: int, root_hash: bytes) -> dict:
    sk, pk_hex, kid = test_key(witness_id)
    payload = {1: tree_size, 2: root_hash, 3: witness_id}
    protected_bstr = cbor_encode({1: -8, 4: kid})
    payload_bstr = cbor_encode(payload)
    sig_structure = cbor_encode(["Signature1", protected_bstr, b"", payload_bstr])
    sig = sk.sign(sig_structure)
    cose_bytes = cbor_encode(CborTag(18, [protected_bstr, {}, payload_bstr, sig]))
    return {
        "witness_id": witness_id,
        "pub_key_hex": pk_hex,
        "kid_hex": kid.hex(),
        "tree_size": tree_size,
        "root_hash_hex": root_hash.hex(),
        "cose_sign1_cbor_hex": cose_bytes.hex(),
    }


def main() -> None:
    d_genuine = hashlib.sha256(b"genuine-tee-firmware-v1.0.0").digest()
    d_source_commit = hashlib.sha256(b"git-commit-tree-tee-fw-v1.0.0").digest()
    d_tampered = hashlib.sha256(b"tampered-tee-firmware-v1.0.0").digest()
    d_hotfix = hashlib.sha256(b"genuine-tee-firmware-v1.0.1").digest()
    cti_prov_1 = hashlib.sha256(b"cti:prov:1").digest()[:16]
    cti_reb_1 = hashlib.sha256(b"cti:reb:1").digest()[:16]
    cti_reb_2 = hashlib.sha256(b"cti:reb:2").digest()[:16]
    cti_other = hashlib.sha256(b"cti:prov:other").digest()[:16]
    cti_orig_ca = hashlib.sha256(b"cti:prov:orig-ca").digest()[:16]
    cti_hotfix = hashlib.sha256(b"cti:prov:hotfix").digest()[:16]
    cti_sys_1 = hashlib.sha256(b"cti:sys:1").digest()[:16]

    prov_v1 = sign_cose_sign1(
        "producer-tee",
        "application/scitt-tmif-provenance+cbor",
        "did:example:tee-vendor",
        "urn:tmif:artifact:tee-fw",
        1796400000,
        cti_prov_1,
        {
            1: 1,
            2: "urn:tmif:artifact:tee-fw",
            3: "1.0.0",
            4: "firmware",
            5: [{1: -16, 2: d_genuine}],
            6: 4,  # public-source
            7: {1: 3},  # pre-deployment
            8: {1: 2, 2: "https://git.example/tee-fw", 3: {1: -16, 2: d_source_commit}},
        },
    )

    prov_other = sign_cose_sign1(
        "producer-other",
        "application/scitt-tmif-provenance+cbor",
        "did:example:other-vendor",
        "urn:tmif:artifact:other-fw",
        1796400010,
        cti_other,
        {
            1: 1,
            2: "urn:tmif:artifact:other-fw",
            3: "1.0.0",
            4: "firmware",
            5: [{1: -16, 2: d_tampered}],
            6: 1,
            7: {1: 1},
        },
    )

    receipt_v1 = sign_test_log_receipt(
        cti_prov_1,
        bytes.fromhex(prov_v1["cose_sign1_cbor_hex"]),
        tree_size=100,
        leaf_index=12,
    )
    receipt_other = sign_test_log_receipt(
        cti_other,
        bytes.fromhex(prov_other["cose_sign1_cbor_hex"]),
        tree_size=42,
        leaf_index=7,
    )

    # V1 & V2: reproducible_build requires payload key 4 (source-commit-digest)
    reb_valid = sign_cose_sign1(
        "rebuilder-independent",
        "application/scitt-tmif-rebuild+cbor",
        "did:example:independent-rebuilder",
        "urn:tmif:artifact:tee-fw",
        1796400100,
        cti_reb_1,
        {
            1: 1,
            2: cti_prov_1,
            3: "reproducible_build",
            4: {1: -16, 2: d_source_commit},
            6: [{1: -16, 2: d_genuine}],
            7: True,
            8: "https://rebuilder.example/env/1",
        },
    )

    reb_mismatch = sign_cose_sign1(
        "rebuilder-independent",
        "application/scitt-tmif-rebuild+cbor",
        "did:example:independent-rebuilder",
        "urn:tmif:artifact:tee-fw",
        1796400200,
        cti_reb_2,
        {
            1: 1,
            2: cti_prov_1,
            3: "reproducible_build",
            4: {1: -16, 2: d_source_commit},
            6: [{1: -16, 2: d_tampered}],
            7: True,  # Self-contradictory: claims match_confirmed=True despite mismatched digest
            8: "https://rebuilder.example/env/1",
        },
    )

    # V3: Cross-draft SCITT <-> RATS role & receipt drift (verified directly from embedded COSE Receipt bytes)
    rats_node_drift = {
        1: "urn:tmif:component:host-vmm",
        2: "1.0.0",
        3: 5,  # untrusted-host (present in RATS L849, absent in SCITT L648-652)
        5: {1: 2, 2: 4, 3: 3, 5: 2, 6: 2},
        8: [bytes.fromhex(receipt_other["cose_sign1_cbor_hex"])],  # receipt bound to cti_other != cti_prov_1
    }
    rats_node_drift_cbor = cbor_encode(rats_node_drift)

    # V4: 2-of-4 Split-View with 0 equivocating witnesses
    root_a = hashlib.sha256(b"tree-head-branch-A").digest()
    root_b = hashlib.sha256(b"tree-head-branch-B").digest()
    quorum_a = [
        sign_witness_checkpoint("witness-0", 10, root_a),
        sign_witness_checkpoint("witness-1", 10, root_a),
    ]
    quorum_b = [
        sign_witness_checkpoint("witness-2", 10, root_b),
        sign_witness_checkpoint("witness-3", 10, root_b),
    ]

    # V5: Hotfix content-addressed sub mismatch + unauthorized iss supersession
    prov_orig_ca = sign_cose_sign1(
        "producer-tee",
        "application/scitt-tmif-provenance+cbor",
        "did:example:tee-vendor",
        f"urn:hash:sha256:{d_genuine.hex()}",
        1796400000,
        cti_orig_ca,
        {
            1: 1,
            2: f"urn:hash:sha256:{d_genuine.hex()}",
            3: "1.0.0",
            4: "firmware",
            5: [{1: -16, 2: d_genuine}],
            6: 4,
            7: {1: 3},
        },
    )
    prov_hotfix_rogue = sign_cose_sign1(
        "rogue-issuer",
        "application/scitt-tmif-provenance+cbor",
        "did:example:rogue-issuer",
        f"urn:hash:sha256:{d_hotfix.hex()}",
        1796400500,
        cti_hotfix,
        {
            1: 1,
            2: f"urn:hash:sha256:{d_hotfix.hex()}",
            3: "1.0.1",
            4: "firmware",
            5: [{1: -16, 2: d_hotfix}],
            6: 4,
            7: {1: 3},
            12: cti_orig_ca,
        },
    )

    # V6: Positive cross-draft enum & receipt roundtrip (proper test-log COSE Receipt in key 4; no shadow JSON fields)
    sys_manifest_v6 = sign_cose_sign1(
        "producer-tee",
        "application/scitt-tmif-system+cbor",
        "did:example:tee-vendor",
        "urn:tmif:system:confidential-gw",
        1796400600,
        cti_sys_1,
        {
            1: 1,
            2: "urn:tmif:system:confidential-gw",
            3: "1.0.0",
            4: 1,
            5: [
                {
                    1: "tee-fw",
                    2: "foundational_tcb",
                    3: cti_prov_1,
                    4: bytes.fromhex(receipt_v1["cose_sign1_cbor_hex"]),
                }
            ],
        },
    )
    rats_claims_v6 = {
        1: 1,  # foundational-tcb
        2: {1: 2, 2: 4, 3: 3, 5: 2, 6: 2},
        6: [f"urn:scitt:cti:{cti_prov_1.hex()}"],
    }

    # V7: Cross-draft hash algorithm registry collision (Named Info 1 vs COSE -16) & unconstrained time-rfc3339
    rats_digest_v7 = {
        1: 1,  # Named Information 1=sha-256 collides with COSE 1=A128GCM
        2: d_genuine.hex(),  # hex tstr instead of canonical bstr
    }
    rats_timestamps_v7 = {
        4: "2026-12-05T00:00:00Z",
        5: "2026-99-99",  # passes time-rfc3339 = tstr in -00, fails RFC 3339 validation
    }

    # V8: Foundational TCB opacity bypass via string-aliased role + omitted total_tcb_node_count hiding recursive submodule
    rats_endorsement_v8 = {
        1: "0.3.0",
        2: "urn:tmif:system:multi-node-tee",
        3: "1.0.0",
        4: "2026-12-05T00:00:00Z",
        5: "2027-01-05T00:00:00Z",
        # key 7 (total_tcb_node_count) intentionally omitted (optional ? in -00)
        8: [
            {
                1: "urn:tmif:comp:vm-fw",
                2: "1.0.0",
                3: "foundational_tcb",  # SCITT snake_case string valid under RATS open / tstr
                5: {1: 2, 2: 0, 3: 0, 5: 0, 6: 0},  # artifact-visibility = 0 (opaque firmware)
                9: [
                    {
                        1: "urn:tmif:comp:gpu-worker",
                        2: "1.0.0",
                        3: 3,  # application-logic
                        5: {1: 0, 2: 0, 3: 0, 5: 0, 6: 0},
                    }
                ],
            },
            {
                1: "urn:tmif:comp:host-os",
                2: "1.0.0",
                3: 5,  # untrusted-host
                5: {1: 0, 2: 0, 3: 0, 5: 0, 6: 0},
            },
        ],
    }

    # V9: Table 1 non-monotonicity (L5=6 without L3) + mixed JC<T,I> CBOR keys + integer-only EAR -70002
    tv_v9 = {1: 2, 2: 3, 3: 2, 4: 86400, 5: 3, 6: 4}
    mixed_jc_v9 = {
        "tmif_version": "0.3.0",
        2: "urn:tmif:system:mixed-jc",
        "system_version": "1.0.0",
        4: "2026-12-05T00:00:00Z",
        "valid_until": "2027-01-05T00:00:00Z",
        8: [
            {
                "component_identifier": "urn:tmif:comp:mixed-node",
                2: "1.0.0",
                "component_role": 2,
                5: tv_v9,
            }
        ],
    }
    ear_appraisal_v9 = {
        -70002: {
            1: True,
            2: True,
            3: tv_v9,
            4: 6,  # claims L5 (code 6) despite vis=3 (not public_source) and timing=2 (not pre_deployment)
            5: 6,
            8: "mechanically_verified",
        }
    }

    bundle = {
        "schema_version": "2.0.0",
        "description": "TMIF dual-draft conformance vectors (draft-laurie-scitt-tmif-profile-00 & draft-laurie-rats-tmif-00)",
        "vectors": [
            {
                "id": "V1_VALID_REBUILD_MATCH",
                "expected_00": "ACCEPT",
                "expected_01": "ACCEPT",
                "cddl_rule": "scitt-independent-rebuild",
                "provenance": prov_v1,
                "rebuild": reb_valid,
            },
            {
                "id": "V2_SELF_CONTRADICTORY_MATCH_CONFIRMED",
                "expected_00": "ACCEPT",
                "expected_01": "REJECT",
                "expected_reason": "MATCH_CONFIRMED_DIGEST_MISMATCH",
                "cddl_rule": "scitt-independent-rebuild",
                "provenance": prov_v1,
                "rebuild": reb_mismatch,
            },
            {
                "id": "V3_CROSS_DRAFT_ROLE_AND_RECEIPT_DRIFT",
                "expected_00": "ACCEPT",
                "expected_01": "REJECT",
                "expected_reason": "UNMAPPED_COMPONENT_ROLE_AND_RECEIPT_CTI_MISMATCH",
                "cddl_rule": "tmif-component-node",
                "scitt_provenance": prov_v1,
                "ts_log_pub_key_hex": receipt_other["pub_key_hex"],
                "rats_component_node_cbor_hex": rats_node_drift_cbor.hex(),
            },
            {
                "id": "V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION",
                "expected_00": "ACCEPT",
                "expected_01": "REJECT",
                "expected_reason": "QUORUM_NON_INTERSECTING_2K_LE_N",
                "n_witnesses": 4,
                "k_threshold": 2,
                "f_byzantine": 0,
                "quorum_a": quorum_a,
                "quorum_b": quorum_b,
            },
            {
                "id": "V5_HOTFIX_CONTENT_SUB_AND_UNAUTH_ISS",
                "expected_00": "ACCEPT",
                "expected_01": "REJECT",
                "expected_reason": "SUPERSESSION_SUB_AND_ISS_MISMATCH",
                "cddl_rule": "scitt-artifact-provenance",
                "original": prov_orig_ca,
                "hotfix": prov_hotfix_rogue,
            },
            {
                "id": "V6_CROSS_DRAFT_ENUM_ROUNDTRIP",
                "expected_00": "ACCEPT",
                "expected_01": "ACCEPT",
                "cddl_rule": "scitt-system-manifest",
                "provenance": prov_v1,
                "ts_log_pub_key_hex": receipt_v1["pub_key_hex"],
                "system_manifest": sys_manifest_v6,
                "rats_component_claims_cbor_hex": cbor_encode(rats_claims_v6).hex(),
            },
            {
                "id": "V7_CROSS_DRAFT_ALG_AND_DIGEST_COLLISION",
                "expected_00": "ACCEPT",
                "expected_01": "REJECT",
                "expected_reason": "HASH_ALG_REGISTRY_COLLISION_AND_RFC3339_INVALID",
                "scitt_provenance": prov_v1,
                "rats_digest_entry_cbor_hex": cbor_encode(rats_digest_v7).hex(),
                "rats_endorsement_timestamp_cbor_hex": cbor_encode(rats_timestamps_v7).hex(),
            },
            {
                "id": "V8_OPACITY_BYPASS_AND_TCB_COUNT_DRIFT",
                "expected_00": "ACCEPT",
                "expected_01": "REJECT",
                "expected_reason": "MISSING_TCB_COUNT_OPAQUE_ALIAS_AND_UNATTESTED_SUBMODULE",
                "rats_endorsement_cbor_hex": cbor_encode(rats_endorsement_v8).hex(),
                "attested_component_ids": [
                    "urn:tmif:comp:vm-fw",
                    "urn:tmif:comp:host-os",
                ],
            },
            {
                "id": "V9_EAR_JWT_KEY_AND_DERIVED_TIER_L5_BYPASS",
                "expected_00": "ACCEPT",
                "expected_01": "REJECT",
                "expected_reason": "NON_MONOTONIC_L5_MIXED_JC_KEYS_AND_EAR_INT_ONLY",
                "transparency_vector_cbor_hex": cbor_encode(tv_v9).hex(),
                "mixed_jc_endorsement_cbor_hex": cbor_encode(mixed_jc_v9).hex(),
                "ear_appraisal_cbor_hex": cbor_encode(ear_appraisal_v9).hex(),
            },
        ],
    }

    raw_bytes = (json.dumps(bundle, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    OUT_JSON.write_bytes(raw_bytes)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    OUT_SUMS.write_bytes(f"{digest}  vectors/tmif_conformance_vectors.json\n".encode())
    print(f"Generated {OUT_JSON} ({len(bundle['vectors'])} vectors, sha256={digest[:16]}...)")


if __name__ == "__main__":
    main()
