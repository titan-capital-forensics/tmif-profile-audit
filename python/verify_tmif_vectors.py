#!/usr/bin/env python3
"""Strict CBOR / Ed25519 COSE_Sign1 verifier for TMIF dual-draft conformance vectors (v2.0.0)."""

import hashlib
import json
import re
import struct
import sys
from datetime import datetime
from pathlib import Path

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as exc:
    raise SystemExit(
        "ERROR: 'cryptography' is required for fail-closed Ed25519 COSE_Sign1 verification "
        f"(import failed: {exc})"
    ) from exc

ROOT = Path(__file__).resolve().parent.parent
VECTORS_PATH = ROOT / "vectors" / "tmif_conformance_vectors.json"
SUMS_PATH = ROOT / "vectors" / "SHA256SUMS"
MAP_PATH = ROOT / "cddl" / "dual_draft_mapping_table.json"

EXPECTED_VECTOR_IDS = (
    "V1_VALID_REBUILD_MATCH",
    "V2_SELF_CONTRADICTORY_MATCH_CONFIRMED",
    "V3_CROSS_DRAFT_ROLE_AND_RECEIPT_DRIFT",
    "V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION",
    "V5_HOTFIX_CONTENT_SUB_AND_UNAUTH_ISS",
    "V6_CROSS_DRAFT_ENUM_ROUNDTRIP",
    "V7_CROSS_DRAFT_ALG_AND_DIGEST_COLLISION",
    "V8_OPACITY_BYPASS_AND_TCB_COUNT_DRIFT",
    "V9_EAR_JWT_KEY_AND_DERIVED_TIER_L5_BYPASS",
)

RFC3339_UTC_RE = re.compile(
    r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)
def is_valid_rfc3339_utc(val: object) -> bool:
    if not isinstance(val, str) or not RFC3339_UTC_RE.match(val):
        return False
    try:
        datetime.fromisoformat(val)
    except ValueError:
        return False
    return True
# COSE Hash Algorithms (RFC 9054 / IANA COSE Algorithms)
VALID_COSE_HASH_ALGS = {-16, -43, -44}  # SHA-256, SHA-384, SHA-512
CORE_ROLE_ALIAS_MAP = {
    "foundational_tcb": 1,
    "foundational-tcb": 1,
    "isolation_guardrail": 2,
    "isolation-guardrail": 2,
    "application_logic": 3,
    "application-logic": 3,
    "opaque_data_payload": 4,
    "opaque-data-payload": 4,
    "untrusted_host": 5,
    "untrusted-host": 5,
    "federated_remote_service": 6,
    "federated-remote-service": 6,
}


def _require_len(buf: bytes, pos: int, needed: int) -> None:
    if pos + needed > len(buf):
        raise ValueError(f"Truncated CBOR: need {needed} bytes at offset {pos}, len={len(buf)}")


def _read_uint(buf: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        _require_len(buf, pos, 1)
        val = buf[pos]
        if val < 24:
            raise ValueError(f"Non-canonical overlong CBOR uint (ai=24, val={val})")
        return val, pos + 1
    if ai == 25:
        _require_len(buf, pos, 2)
        val = struct.unpack(">H", buf[pos : pos + 2])[0]
        if val < 256:
            raise ValueError(f"Non-canonical overlong CBOR uint (ai=25, val={val})")
        return val, pos + 2
    if ai == 26:
        _require_len(buf, pos, 4)
        val = struct.unpack(">I", buf[pos : pos + 4])[0]
        if val < 65536:
            raise ValueError(f"Non-canonical overlong CBOR uint (ai=26, val={val})")
        return val, pos + 4
    if ai == 27:
        _require_len(buf, pos, 8)
        val = struct.unpack(">Q", buf[pos : pos + 8])[0]
        if val < 4294967296:
            raise ValueError(f"Non-canonical overlong CBOR uint (ai=27, val={val})")
        return val, pos + 8
    raise ValueError(f"Unsupported CBOR additional info: {ai}")


def cbor_decode_at(buf: bytes, pos: int = 0) -> tuple[object, int]:
    """Bounds-checked RFC 8949 deterministic CBOR decoder rejecting duplicate map keys."""
    _require_len(buf, pos, 1)
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F
    if major == 0:
        val, pos = _read_uint(buf, pos, ai)
        return val, pos
    if major == 1:
        val, pos = _read_uint(buf, pos, ai)
        return -1 - val, pos
    if major == 2:
        ln, pos = _read_uint(buf, pos, ai)
        _require_len(buf, pos, ln)
        return buf[pos : pos + ln], pos + ln
    if major == 3:
        ln, pos = _read_uint(buf, pos, ai)
        _require_len(buf, pos, ln)
        return buf[pos : pos + ln].decode("utf-8"), pos + ln
    if major == 4:
        ln, pos = _read_uint(buf, pos, ai)
        arr = []
        for _ in range(ln):
            item, pos = cbor_decode_at(buf, pos)
            arr.append(item)
        return arr, pos
    if major == 5:
        ln, pos = _read_uint(buf, pos, ai)
        mp = {}
        prev_key_order: tuple[int, bytes] | None = None
        for _ in range(ln):
            k_start = pos
            k, pos = cbor_decode_at(buf, pos)
            raw_k = buf[k_start:pos]
            key_order = (len(raw_k), raw_k)
            if k in mp:
                raise ValueError(f"Duplicate CBOR map key: {k!r}")
            if prev_key_order is not None and key_order <= prev_key_order:
                raise ValueError("Non-canonical CBOR map key order")
            prev_key_order = key_order
            v, pos = cbor_decode_at(buf, pos)
            mp[k] = v
        return mp, pos
    if major == 6:
        tag, pos = _read_uint(buf, pos, ai)
        val, pos = cbor_decode_at(buf, pos)
        return ("CBOR_TAG", tag, val), pos
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
    raise ValueError(f"Unsupported CBOR major={major}, ai={ai}")


def cbor_decode(buf: bytes) -> object:
    val, end = cbor_decode_at(buf, 0)
    if end != len(buf):
        raise ValueError(f"Trailing bytes in CBOR: {end} != {len(buf)}")
    return val


def _enc_head(major: int, n: int) -> bytes:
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


def encode_sig_structure(protected_bstr: bytes, payload_bstr: bytes) -> bytes:
    """RFC 9052 Sig_structure = ['Signature1', protected_bstr, b'', payload_bstr]."""
    items = [
        _enc_head(3, 10) + b"Signature1",
        _enc_head(2, len(protected_bstr)) + protected_bstr,
        _enc_head(2, 0),
        _enc_head(2, len(payload_bstr)) + payload_bstr,
    ]
    return _enc_head(4, 4) + b"".join(items)


def verify_cose_sign1_raw(
    raw: bytes,
    pub_key_hex: str,
    require_scitt_headers: bool = True,
) -> tuple[dict, dict, bytes]:
    """Strictly validate CBOR Tag 18, headers, kid, Ed25519 signature, and decoded payload."""
    decoded = cbor_decode(raw)
    if not (isinstance(decoded, tuple) and decoded[0] == "CBOR_TAG" and decoded[1] == 18):
        raise ValueError("Expected CBOR Tag 18 (COSE_Sign1)")
    arr = decoded[2]
    if not isinstance(arr, list) or len(arr) != 4:
        raise ValueError("Expected 4-element COSE_Sign1 array")
    protected_bstr, unprot, payload_bstr, sig = arr
    if not isinstance(protected_bstr, bytes) or len(protected_bstr) == 0:
        raise ValueError("COSE_Sign1 protected header must be non-empty bstr")
    if not isinstance(unprot, dict):
        raise TypeError("COSE_Sign1 unprotected header must be CBOR map")
    if not isinstance(payload_bstr, bytes):
        raise TypeError("COSE_Sign1 payload must be bstr")
    if not isinstance(sig, bytes) or len(sig) != 64:
        raise TypeError("COSE_Sign1 signature must be 64-byte bstr")

    protected_hdr = cbor_decode(protected_bstr)
    if not isinstance(protected_hdr, dict):
        raise TypeError("COSE_Sign1 protected header must decode to CBOR map")
    if protected_hdr.get(1) != -8:
        raise ValueError(f"Expected EdDSA alg (-8), got {protected_hdr.get(1)!r}")
    if 2 in protected_hdr:
        crit = protected_hdr[2]
        if not isinstance(crit, list) or not crit:
            raise ValueError("COSE crit (label 2) must be a non-empty array")
        for lbl in crit:
            if (
                not isinstance(lbl, (int, str))
                or isinstance(lbl, bool)
                or lbl not in protected_hdr
                or lbl not in {1, 2, 3, 4, 15}
            ):
                raise ValueError(f"Unsupported or missing critical COSE header: {lbl!r}")

    pk_bytes = bytes.fromhex(pub_key_hex)
    if len(pk_bytes) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    expected_kid = hashlib.sha256(pk_bytes).digest()[:8]
    if protected_hdr.get(4) != expected_kid:
        raise ValueError("Missing or mismatched RFC 9943/9052 protected kid (label 4)")

    pk = Ed25519PublicKey.from_public_bytes(pk_bytes)
    pk.verify(sig, encode_sig_structure(protected_bstr, payload_bstr))

    payload = cbor_decode(payload_bstr)
    if not isinstance(payload, dict):
        raise TypeError("COSE_Sign1 payload must decode to CBOR map")

    if require_scitt_headers:
        ctype = protected_hdr.get(3)
        if not isinstance(ctype, str) or not ctype:
            raise ValueError("SCITT Signed Statement missing content_type (label 3)")
        cwt = protected_hdr.get(15)
        if not isinstance(cwt, dict):
            raise ValueError("SCITT Signed Statement missing cwt_claims (label 15)")
        if not isinstance(cwt.get(1), str) or not cwt[1]:
            raise ValueError("cwt_claims missing non-empty iss (1)")
        if not isinstance(cwt.get(2), str) or not cwt[2]:
            raise ValueError("cwt_claims missing non-empty sub (2)")
        if not isinstance(cwt.get(6), int) or isinstance(cwt.get(6), bool):
            raise ValueError("cwt_claims missing integer iat (6)")
        if not isinstance(cwt.get(7), bytes) or not cwt[7]:
            raise ValueError("cwt_claims missing non-empty cti (7)")

    return protected_hdr, payload, payload_bstr


def verify_cose_sign1(
    stmt: dict,
    expected_content_type: str | None = None,
) -> tuple[dict, dict, bytes]:
    raw = bytes.fromhex(stmt["cose_sign1_cbor_hex"])
    if hashlib.sha256(raw).hexdigest() != stmt["cose_sign1_sha256"]:
        raise ValueError("COSE_Sign1 SHA-256 mismatch")
    hdr, payload, payload_bstr = verify_cose_sign1_raw(
        raw, stmt["pub_key_hex"], require_scitt_headers=True
    )
    if expected_content_type is not None and hdr.get(3) != expected_content_type:
        raise ValueError(
            f"Expected content_type {expected_content_type!r}, got {hdr.get(3)!r}"
        )
    if hashlib.sha256(payload_bstr).hexdigest() != stmt["payload_sha256"]:
        raise ValueError("Payload SHA-256 mismatch")
    return hdr, payload, payload_bstr


def verify_witness_branch(checkpoints: list[dict]) -> tuple[set[bytes], int, bytes]:
    """Verify every witness checkpoint in a branch, enforcing identical root & distinct keys."""
    if not checkpoints:
        raise ValueError("Witness branch must not be empty")
    distinct_keys: set[bytes] = set()
    distinct_ids: set[str] = set()
    agreed_tree_size: int | None = None
    agreed_root: bytes | None = None

    for cp in checkpoints:
        raw = bytes.fromhex(cp["cose_sign1_cbor_hex"])
        _, payload, _ = verify_cose_sign1_raw(
            raw, cp["pub_key_hex"], require_scitt_headers=False
        )
        tree_size = payload.get(1)
        root_hash = payload.get(2)
        witness_id = payload.get(3)
        if not isinstance(tree_size, int) or isinstance(tree_size, bool):
            raise TypeError("Witness checkpoint missing integer tree_size (1)")
        if not isinstance(root_hash, bytes) or len(root_hash) != 32:
            raise ValueError("Witness checkpoint missing 32-byte root_hash (2)")
        if not isinstance(witness_id, str) or not witness_id:
            raise ValueError("Witness checkpoint missing non-empty witness_id (3)")

        if agreed_tree_size is None:
            agreed_tree_size = tree_size
            agreed_root = root_hash
        elif tree_size != agreed_tree_size or root_hash != agreed_root:
            raise ValueError("Witnesses in same branch signed conflicting checkpoints")

        distinct_keys.add(bytes.fromhex(cp["pub_key_hex"]))
        distinct_ids.add(witness_id)

    assert agreed_tree_size is not None and agreed_root is not None
    if len(distinct_keys) != len(distinct_ids):
        raise ValueError("Witness key/operator count mismatch within branch")
    return distinct_keys, agreed_tree_size, agreed_root


def _collect_tcb_nodes(components: list[dict]) -> list[dict]:
    nodes: list[dict] = []
    for comp in components:
        nodes.append(comp)
        subs = comp.get(9)
        if isinstance(subs, list):
            nodes.extend(_collect_tcb_nodes(subs))
    return nodes


def _compute_table1_tier(tv: dict) -> int:
    log_a = tv[1]
    vis = tv[2]
    timing = tv[3]
    repro = tv[5]
    rigor = tv[6]
    l1a = log_a >= 1 and vis >= 1
    l1b = log_a == 2 and vis >= 1
    l2 = l1b and (vis >= 3 or (vis == 2 and rigor >= 2))
    l3 = l1b and vis == 4 and timing >= 2
    l4_build = l3 and timing == 3 and repro == 2
    l4_record = l1b and vis >= 3 and timing >= 2 and repro == 3
    l5 = (l4_build or l4_record) and rigor >= 4
    if l5:
        return 6
    if l4_build or l4_record:
        return 5
    if l3:
        return 4
    if l2:
        return 3
    if l1b:
        return 2
    if l1a:
        return 1
    return 0


def evaluate_vector(vec: dict, mapping: dict) -> tuple[str, str]:
    vid = vec["id"]
    role_map = mapping["component_role_mapping"]["forward_map_scitt_to_rats"]
    valid_rats_roles = set(role_map.values())
    vis_map = mapping["visibility_mode_mapping"]["map"]
    tim_map = mapping["timing_mode_mapping"]["map"]

    if vid in ("V1_VALID_REBUILD_MATCH", "V2_SELF_CONTRADICTORY_MATCH_CONFIRMED"):
        prov_hdr, prov, _ = verify_cose_sign1(
            vec["provenance"], "application/scitt-tmif-provenance+cbor"
        )
        _, reb, _ = verify_cose_sign1(
            vec["rebuild"], "application/scitt-tmif-rebuild+cbor"
        )
        prov_cti = prov_hdr[15][7]
        src_commit_ok = True
        if reb.get(3) == "reproducible_build":
            prov_src = prov.get(8, {}).get(3)
            src_commit_ok = isinstance(reb.get(4), dict) and reb.get(4) == prov_src
        verdict_00 = (
            "ACCEPT"
            if (reb.get(2) == prov_cti and isinstance(reb.get(7), bool) and src_commit_ok)
            else "REJECT"
        )
        digests_equal = (
            isinstance(prov.get(5), list)
            and len(prov[5]) > 0
            and isinstance(reb.get(6), list)
            and len(reb[6]) > 0
            and reb[6] == prov[5]
        )
        verdict_01 = (
            "ACCEPT"
            if (verdict_00 == "ACCEPT" and (not reb[7] or digests_equal))
            else "REJECT"
        )
        return verdict_00, verdict_01

    if vid == "V3_CROSS_DRAFT_ROLE_AND_RECEIPT_DRIFT":
        prov_hdr, _, _ = verify_cose_sign1(
            vec["scitt_provenance"], "application/scitt-tmif-provenance+cbor"
        )
        prov_cti = prov_hdr[15][7]
        node = cbor_decode(bytes.fromhex(vec["rats_component_node_cbor_hex"]))
        receipts = node.get(8)
        if not isinstance(receipts, list) or not receipts or not isinstance(receipts[0], bytes):
            raise ValueError("V3 missing embedded COSE Receipt bytes in node key 8")
        rec_hdr, rec_pay, _ = verify_cose_sign1_raw(
            receipts[0], vec["ts_log_pub_key_hex"], require_scitt_headers=True
        )
        if rec_hdr.get(3) != "application/scitt-receipt+cbor":
            raise ValueError("V3 embedded receipt wrong content_type")
        role_ok = node.get(3) in valid_rats_roles
        receipt_cti_ok = rec_pay.get(1) == prov_cti
        return "ACCEPT", ("ACCEPT" if (role_ok and receipt_cti_ok) else "REJECT")

    if vid == "V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION":
        n, k, f = vec["n_witnesses"], vec["k_threshold"], vec["f_byzantine"]
        if (
            not (type(n) is int and type(k) is int and type(f) is int)
            or n <= 0
            or k <= 0
            or f < 0
            or k > n
            or f >= k
        ):
            return "REJECT", "REJECT"
        try:
            keys_a, sz_a, root_a = verify_witness_branch(vec["quorum_a"])
            keys_b, sz_b, root_b = verify_witness_branch(vec["quorum_b"])
        except (ValueError, TypeError, InvalidSignature):
            return "REJECT", "REJECT"
        equivocators = len(keys_a & keys_b)
        total_distinct = len(keys_a | keys_b)
        quorums_valid = (
            total_distinct <= n
            and len(keys_a) >= k
            and len(keys_b) >= k
            and sz_a == sz_b
            and root_a != root_b
            and equivocators <= f
        )
        verdict_00 = "ACCEPT" if quorums_valid else "REJECT"
        verdict_01 = "ACCEPT" if (quorums_valid and (2 * k - n > f)) else "REJECT"
        return verdict_00, verdict_01

    if vid == "V5_HOTFIX_CONTENT_SUB_AND_UNAUTH_ISS":
        orig_hdr, _, _ = verify_cose_sign1(
            vec["original"], "application/scitt-tmif-provenance+cbor"
        )
        hot_hdr, hot_pay, _ = verify_cose_sign1(
            vec["hotfix"], "application/scitt-tmif-provenance+cbor"
        )
        orig_iss = orig_hdr[15].get(1)
        orig_sub = orig_hdr[15].get(2)
        orig_cti = orig_hdr[15].get(7)
        hot_iss = hot_hdr[15].get(1)
        hot_sub = hot_hdr[15].get(2)
        hot_sup = hot_pay.get(12)
        claims_present = all(
            isinstance(x, (str, bytes)) and len(x) > 0
            for x in (orig_iss, orig_sub, orig_cti, hot_iss, hot_sub, hot_sup)
        )
        sub_ok = claims_present and orig_sub == hot_sub
        iss_ok = claims_present and orig_iss == hot_iss
        cti_linked = claims_present and hot_sup == orig_cti
        return "ACCEPT", ("ACCEPT" if (sub_ok and iss_ok and cti_linked) else "REJECT")

    if vid == "V6_CROSS_DRAFT_ENUM_ROUNDTRIP":
        prov_hdr, prov, _ = verify_cose_sign1(
            vec["provenance"], "application/scitt-tmif-provenance+cbor"
        )
        _, sys_m, _ = verify_cose_sign1(
            vec["system_manifest"], "application/scitt-tmif-system+cbor"
        )
        prov_cti = prov_hdr[15][7]
        comp0 = sys_m[5][0]
        rec_hdr, rec_pay, _ = verify_cose_sign1_raw(
            comp0[4], vec["ts_log_pub_key_hex"], require_scitt_headers=True
        )
        if rec_hdr.get(3) != "application/scitt-receipt+cbor":
            raise ValueError("V6 manifest component key 4 must be a COSE Receipt")
        prov_cose_sha256 = hashlib.sha256(
            bytes.fromhex(vec["provenance"]["cose_sign1_cbor_hex"])
        ).digest()
        receipt_ok = (
            comp0[3] == prov_cti
            and rec_pay.get(1) == prov_cti
            and rec_pay.get(2) == prov_cose_sha256
        )
        rats_c = cbor_decode(bytes.fromhex(vec["rats_component_claims_cbor_hex"]))
        rats_cti_ok = rats_c.get(6) == [f"urn:scitt:cti:{prov_cti.hex()}"]
        role_ok = role_map.get(comp0[2]) == rats_c.get(1)
        prov_vis = str(prov.get(6))
        prov_tim = str(prov.get(7, {}).get(1))
        vis_ok = (
            prov_vis in vis_map
            and rats_c.get(2, {}).get(2) == vis_map[prov_vis]["rats_id"]
        )
        tim_ok = (
            prov_tim in tim_map
            and rats_c.get(2, {}).get(3) == tim_map[prov_tim]["rats_id"]
        )
        ok_01 = receipt_ok and rats_cti_ok and role_ok and vis_ok and tim_ok
        return "ACCEPT", ("ACCEPT" if ok_01 else "REJECT")

    if vid == "V7_CROSS_DRAFT_ALG_AND_DIGEST_COLLISION":
        _, prov, _ = verify_cose_sign1(
            vec["scitt_provenance"], "application/scitt-tmif-provenance+cbor"
        )
        rats_dig = cbor_decode(bytes.fromhex(vec["rats_digest_entry_cbor_hex"]))
        rats_ts = cbor_decode(bytes.fromhex(vec["rats_endorsement_timestamp_cbor_hex"]))
        verdict_00 = (
            "ACCEPT"
            if (
                isinstance(rats_dig.get(1), (int, str))
                and isinstance(rats_dig.get(2), (bytes, str))
                and isinstance(rats_ts.get(4), str)
                and isinstance(rats_ts.get(5), str)
            )
            else "REJECT"
        )
        scitt_alg = prov[5][0][1]
        alg_ok = rats_dig.get(1) in VALID_COSE_HASH_ALGS and rats_dig.get(1) == scitt_alg
        val_bstr_ok = isinstance(rats_dig.get(2), bytes)
        ts_ok = is_valid_rfc3339_utc(rats_ts.get(4)) and is_valid_rfc3339_utc(rats_ts.get(5))
        verdict_01 = "ACCEPT" if (alg_ok and val_bstr_ok and ts_ok) else "REJECT"
        return verdict_00, verdict_01

    if vid == "V8_OPACITY_BYPASS_AND_TCB_COUNT_DRIFT":
        end = cbor_decode(bytes.fromhex(vec["rats_endorsement_cbor_hex"]))
        attested = set(vec["attested_component_ids"])
        top_comps = end[8]
        # -00 naive: matches integer role==1 only, counts top-level when total_tcb_node_count omitted
        naive_ftcb_transparent = all(
            c[5][2] >= 1 for c in top_comps if c.get(3) == 1
        )
        naive_tcb_count = end.get(7, len(top_comps))
        naive_all_attested = (
            len(top_comps) == naive_tcb_count
            and all(c[1] in attested for c in top_comps)
        )
        verdict_00 = "ACCEPT" if (naive_ftcb_transparent and naive_all_attested) else "REJECT"

        # -01 strict: mandatory total_tcb_node_count, canonicalize string roles, traverse submodules
        has_tcb_count = isinstance(end.get(7), int) and not isinstance(end.get(7), bool)
        all_nodes = _collect_tcb_nodes(top_comps)
        strict_ftcb_ok = True
        tcb_nodes = []
        for n in all_nodes:
            r = n.get(3)
            canon_r = CORE_ROLE_ALIAS_MAP.get(r, r) if isinstance(r, str) else r
            if canon_r == 1 and n[5][2] == 0:
                strict_ftcb_ok = False
            if canon_r != 5:
                tcb_nodes.append(n)
        strict_complete = (
            has_tcb_count
            and end.get(7) == len(tcb_nodes)
            and all(n[1] in attested for n in tcb_nodes)
        )
        verdict_01 = "ACCEPT" if (strict_ftcb_ok and strict_complete) else "REJECT"
        return verdict_00, verdict_01

    if vid == "V9_EAR_JWT_KEY_AND_DERIVED_TIER_L5_BYPASS":
        tv = cbor_decode(bytes.fromhex(vec["transparency_vector_cbor_hex"]))
        mixed = cbor_decode(bytes.fromhex(vec["mixed_jc_endorsement_cbor_hex"]))
        ear = cbor_decode(bytes.fromhex(vec["ear_appraisal_cbor_hex"]))
        req_end_keys = (
            ("tmif_version", 1),
            ("system_identifier", 2),
            ("system_version", 3),
            ("issued_at", 4),
            ("valid_until", 5),
            ("components", 8),
        )
        mixed_complete = isinstance(mixed, dict) and all(
            (k_str in mixed or k_int in mixed) for k_str, k_int in req_end_keys
        )
        computed_tier = _compute_table1_tier(tv)
        verdict_00 = (
            "ACCEPT"
            if (computed_tier == 6 and mixed_complete and -70002 in ear)
            else "REJECT"
        )

        # -01 strict: monotonic build-ladder tiers (L5 => L4_build => L3), complete endorsement,
        #             homogeneous CBOR map keys, and dual-format key registration for EAR extension
        l3_ok = tv[1] == 2 and tv[2] == 4 and tv[3] >= 2
        l4_build_ok = l3_ok and tv[3] == 3 and tv[5] == 2
        l5_build_ok = l4_build_ok and tv[6] == 4
        monotonic_ok = (
            computed_tier < 4
            or (computed_tier == 4 and l3_ok)
            or (computed_tier == 5 and l4_build_ok)
            or (computed_tier == 6 and l5_build_ok)
        )
        key_types = {type(k) for k in mixed}
        homogeneous_keys_ok = len(key_types) <= 1
        ear_dual_key_ok = "ear_tmif_appraisal" in ear
        verdict_01 = (
            "ACCEPT"
            if (mixed_complete and monotonic_ok and homogeneous_keys_ok and ear_dual_key_ok)
            else "REJECT"
        )
        return verdict_00, verdict_01

    raise ValueError(f"Unknown vector id: {vid}")


def check_vectors() -> int:
    expected_sum = SUMS_PATH.read_text(encoding="utf-8").split()[0]
    bundle_bytes = VECTORS_PATH.read_bytes()
    actual_sum = hashlib.sha256(bundle_bytes).hexdigest()
    if expected_sum != actual_sum:
        raise RuntimeError(f"SHA256SUMS mismatch: {expected_sum} != {actual_sum}")

    bundle = json.loads(bundle_bytes.decode("utf-8"))
    mapping = json.loads(MAP_PATH.read_text(encoding="utf-8"))

    seen_ids = [v["id"] for v in bundle["vectors"]]
    if len(seen_ids) != len(EXPECTED_VECTOR_IDS) or set(seen_ids) != set(EXPECTED_VECTOR_IDS):
        raise RuntimeError(
            f"Vector ID set mismatch: got {seen_ids}, expected {list(EXPECTED_VECTOR_IDS)}"
        )

    passed = 0
    total = 0
    for vec in bundle["vectors"]:
        verdict_00, verdict_01 = evaluate_vector(vec, mapping)
        total += 2
        ok_00 = verdict_00 == vec["expected_00"]
        ok_01 = verdict_01 == vec["expected_01"]
        if ok_00:
            passed += 1
        if ok_01:
            passed += 1
        print(
            f"  [{vec['id']}] -00={verdict_00} (exp {vec['expected_00']}) | "
            f"-01={verdict_01} (exp {vec['expected_01']}) -> "
            f"{'PASS' if (ok_00 and ok_01) else 'FAIL'}"
        )

    print(f"Summary: {passed}/{total} vector assertions PASS | sha256=OK | ed25519=VERIFIED")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(check_vectors())
