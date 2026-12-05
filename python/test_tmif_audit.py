"""Pytest suite for tmif-profile-audit (CDDL, Z3 SMT, CBOR/COSE vectors, negative security tests)."""

import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "vectors"))

import generate_vectors as gv
import verify_tmif_vectors as vv


def test_cddl_diff_counts_and_dry_run_patches() -> None:
    scitt_00 = (ROOT / "cddl" / "scitt_tmif_00_verbatim.cddl").read_text(encoding="utf-8")
    scitt_01 = (ROOT / "cddl" / "scitt_tmif_01_rfc8610.cddl").read_text(encoding="utf-8")
    rats_00 = (ROOT / "cddl" / "rats_tmif_00_verbatim.cddl").read_text(encoding="utf-8")
    rats_01 = (ROOT / "cddl" / "rats_tmif_01_rfc8610.cddl").read_text(encoding="utf-8")

    # SCITT verbatim has 80 &(k:v): map-member errors and 0 =>; patched flips them cleanly + adds stubs
    assert len(re.findall(r"&\([^)]+:\s*-?\d+\)\s*:", scitt_00)) == 80
    assert len(re.findall(r"&\([^)]+:\s*-?\d+\)\s*:", scitt_01)) == 0
    assert len(re.findall(r"&\([^)]+:\s*-?\d+\)\s*=>", scitt_01)) == 80
    assert "$$provenance-extension //= ()" in scitt_01
    assert "$$system-manifest-extension //= ()" in scitt_01

    # RATS verbatim has 31 &(k:v): errors + 2 preexisting => (L831, L1090) + JC<...>: errors
    assert len(re.findall(r"&\([^)]+:\s*-?\d+\)\s*:", rats_00)) == 31
    assert len(re.findall(r"&\([^)]+:\s*-?\d+\)\s*=>", rats_00)) == 2
    assert len(re.findall(r"&\([^)]+:\s*-?\d+\)\s*:", rats_01)) == 0
    assert len(re.findall(r"&\([^)]+:\s*-?\d+\)\s*=>", rats_01)) == 33
    assert len(re.findall(r"JC<[^>]+>\s*:", rats_00)) > 0
    assert len(re.findall(r"JC<[^>]+>\s*:", rats_01)) == 0

    assert "scitt-channel-binding-claim" in scitt_01
    assert "rats-channel-binding-claim" in rats_01

    for patch_name in ("scitt_tmif_cddl.patch", "rats_tmif_cddl.patch"):
        res = subprocess.run(
            ["patch", "--dry-run", "--batch", "-p0", "-i", patch_name],
            cwd=str(ROOT / "cddl"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr + res.stdout


def test_extract_cddl_fails_cleanly_on_missing_dir() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        res = subprocess.run(
            [sys.executable, str(ROOT / "cddl" / "extract_and_diff_cddl.py"), "--recon-dir", tmpdir],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0
        assert "Missing draft source file(s)" in res.stderr


def test_dual_draft_mapping_table() -> None:
    tbl = json.loads((ROOT / "cddl" / "dual_draft_mapping_table.json").read_text(encoding="utf-8"))
    assert tbl["schema_version"] == "2.0.0"
    roles = tbl["component_role_mapping"]["forward_map_scitt_to_rats"]
    assert roles["foundational_tcb"] == 1
    assert roles["federated_remote_service"] == 6
    assert 5 not in roles.values()
    assert tbl["component_role_mapping"]["unmapped_in_scitt"][0]["rats_id"] == 5
    assert "CoMID Measurement Values Map" in tbl["upstream_corim_ear_iana_alignment"]["corim_registry_title_actual"]
    assert tbl["table1_tier_monotonicity_gap"]["non_monotonic_witness"]["artifact_visibility"] == 3


def test_z3_invariants() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "formal" / "z3_tmif_invariants.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "6/6 PASS" in proc.stdout


def test_vector_verifier_normal_and_optimized() -> None:
    for flags in ([], ["-O"]):
        proc = subprocess.run(
            [sys.executable, *flags, str(ROOT / "python" / "verify_tmif_vectors.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr + proc.stdout
        assert "18/18 vector assertions PASS" in proc.stdout
        assert "ed25519=VERIFIED" in proc.stdout


def test_cbor_and_cose_negative_cases() -> None:
    # 1. Trailing bytes rejected
    with pytest.raises(ValueError, match="Trailing bytes"):
        vv.cbor_decode(b"\xa1\x01\x01\x00")

    # 2. Truncated CBOR rejected
    with pytest.raises(ValueError, match="Truncated CBOR"):
        vv.cbor_decode(b"\x19\x01")

    # 3. Duplicate CBOR map keys rejected
    with pytest.raises(ValueError, match="Duplicate CBOR map key"):
        vv.cbor_decode(b"\xa2\x01\x01\x01\x02")

    # 4. Tampered signature & non-map unprotected header rejected
    bundle = json.loads((ROOT / "vectors" / "tmif_conformance_vectors.json").read_text(encoding="utf-8"))
    by_id = {v["id"]: v for v in bundle["vectors"]}
    prov = by_id["V1_VALID_REBUILD_MATCH"]["provenance"]
    raw = bytearray(bytes.fromhex(prov["cose_sign1_cbor_hex"]))
    raw[-1] ^= 0xFF
    with pytest.raises(InvalidSignature):
        vv.verify_cose_sign1_raw(bytes(raw), prov["pub_key_hex"], require_scitt_headers=True)

    # Non-map unprotected header
    sk, pk_hex, kid = gv.test_key("neg-unprot")
    prot = gv.cbor_encode({1: -8, 3: "application/scitt-tmif-provenance+cbor", 4: kid, 15: {1: "a", 2: "b", 6: 1, 7: b"x"}})
    pay = gv.cbor_encode({1: 1})
    sig = sk.sign(gv.cbor_encode(["Signature1", prot, b"", pay]))
    bad_cose = gv.cbor_encode(gv.CborTag(18, [prot, [1], pay, sig]))
    with pytest.raises(TypeError, match="unprotected header must be CBOR map"):
        vv.verify_cose_sign1_raw(bad_cose, pk_hex, require_scitt_headers=True)

    # 5. Missing critical header label rejected
    prot_crit = gv.cbor_encode(
        {1: -8, 2: [99], 3: "application/scitt-tmif-provenance+cbor", 4: kid, 15: {1: "a", 2: "b", 6: 1, 7: b"x"}}
    )
    sig_crit = sk.sign(gv.cbor_encode(["Signature1", prot_crit, b"", pay]))
    bad_crit = gv.cbor_encode(gv.CborTag(18, [prot_crit, {}, pay, sig_crit]))
    with pytest.raises(ValueError, match="Unsupported or missing critical COSE header"):
        vv.verify_cose_sign1_raw(bad_crit, pk_hex, require_scitt_headers=True)


def test_v3_v4_v5_v6_negative_regressions() -> None:
    bundle = json.loads((ROOT / "vectors" / "tmif_conformance_vectors.json").read_text(encoding="utf-8"))
    mapping = json.loads((ROOT / "cddl" / "dual_draft_mapping_table.json").read_text(encoding="utf-8"))
    by_id = {v["id"]: v for v in bundle["vectors"]}

    # V4: k=3 with only 2 checkpoints per branch must REJECT on BOTH -00 and -01
    v4 = copy.deepcopy(by_id["V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION"])
    v4["k_threshold"] = 3
    assert vv.evaluate_vector(v4, mapping) == ("REJECT", "REJECT")

    # V4: Duplicate checkpoint in quorum_a must REJECT on BOTH -00 and -01
    v4_dup = copy.deepcopy(by_id["V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION"])
    v4_dup["quorum_a"][1] = copy.deepcopy(v4_dup["quorum_a"][0])
    assert vv.evaluate_vector(v4_dup, mapping) == ("REJECT", "REJECT")

    # V3: Even if role is fixed to 1, embedded receipt still points to cti_other -> REJECT
    v3 = copy.deepcopy(by_id["V3_CROSS_DRAFT_ROLE_AND_RECEIPT_DRIFT"])
    node = vv.cbor_decode(bytes.fromhex(v3["rats_component_node_cbor_hex"]))
    node[3] = 1
    v3["rats_component_node_cbor_hex"] = gv.cbor_encode(node).hex()
    assert vv.evaluate_vector(v3, mapping) == ("ACCEPT", "REJECT")

    # V6: Corrupted RATS CTI reference causes -01 REJECT
    v6 = copy.deepcopy(by_id["V6_CROSS_DRAFT_ENUM_ROUNDTRIP"])
    claims = vv.cbor_decode(bytes.fromhex(v6["rats_component_claims_cbor_hex"]))
    claims[6] = ["urn:scitt:cti:0000"]
    v6["rats_component_claims_cbor_hex"] = gv.cbor_encode(claims).hex()
    assert vv.evaluate_vector(v6, mapping) == ("ACCEPT", "REJECT")

    # V4: n_witnesses=3 with 4 distinct witnesses across branches must REJECT on BOTH
    v4_n3 = copy.deepcopy(by_id["V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION"])
    v4_n3["n_witnesses"] = 3
    assert vv.evaluate_vector(v4_n3, mapping) == ("REJECT", "REJECT")

    # V4: boolean k_threshold must REJECT on BOTH
    v4_bool = copy.deepcopy(by_id["V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION"])
    v4_bool["k_threshold"] = True
    assert vv.evaluate_vector(v4_bool, mapping) == ("REJECT", "REJECT")

    # V7: calendar validation rejects 2026-02-30 and non-str
    assert vv.is_valid_rfc3339_utc("2026-02-30T00:00:00Z") is False
    assert vv.is_valid_rfc3339_utc("2026-12-05T00:00:00Z") is True
    assert vv.is_valid_rfc3339_utc(12345) is False

    # V4: mixed-case hex duplicate key & k > n rejected
    v4_hex = copy.deepcopy(by_id["V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION"])
    v4_hex["quorum_a"][1]["pub_key_hex"] = v4_hex["quorum_a"][0]["pub_key_hex"].upper()
    assert vv.evaluate_vector(v4_hex, mapping) == ("REJECT", "REJECT")

    v4_kn = copy.deepcopy(by_id["V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION"])
    v4_kn["k_threshold"] = 5
    assert vv.evaluate_vector(v4_kn, mapping) == ("REJECT", "REJECT")

    # Statement content_type mismatch rejected
    with pytest.raises(ValueError, match="Expected content_type"):
        vv.verify_cose_sign1(
            by_id["V1_VALID_REBUILD_MATCH"]["provenance"],
            expected_content_type="application/scitt-tmif-audit+cbor",
        )
