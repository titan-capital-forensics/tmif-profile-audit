#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use ciborium::value::Value;
use ed25519_compact::{PublicKey, Signature};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const EXPECTED_VECTOR_IDS: [&str; 9] = [
    "V1_VALID_REBUILD_MATCH",
    "V2_SELF_CONTRADICTORY_MATCH_CONFIRMED",
    "V3_CROSS_DRAFT_ROLE_AND_RECEIPT_DRIFT",
    "V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION",
    "V5_HOTFIX_CONTENT_SUB_AND_UNAUTH_ISS",
    "V6_CROSS_DRAFT_ENUM_ROUNDTRIP",
    "V7_CROSS_DRAFT_ALG_AND_DIGEST_COLLISION",
    "V8_OPACITY_BYPASS_AND_TCB_COUNT_DRIFT",
    "V9_EAR_JWT_KEY_AND_DERIVED_TIER_L5_BYPASS",
];

#[derive(Deserialize)]
struct VectorBundle {
    vectors: Vec<VectorEntry>,
}

#[derive(Deserialize)]
struct VectorEntry {
    id: String,
    expected_00: String,
    expected_01: String,
    #[serde(default)]
    cddl_rule: Option<String>,
    #[serde(default)]
    provenance: Option<SignedStmt>,
    #[serde(default)]
    rebuild: Option<SignedStmt>,
    #[serde(default)]
    scitt_provenance: Option<SignedStmt>,
    #[serde(default)]
    ts_log_pub_key_hex: Option<String>,
    #[serde(default)]
    rats_component_node_cbor_hex: Option<String>,
    #[serde(default)]
    n_witnesses: Option<i64>,
    #[serde(default)]
    k_threshold: Option<i64>,
    #[serde(default)]
    f_byzantine: Option<i64>,
    #[serde(default)]
    quorum_a: Option<Vec<WitnessCheckpoint>>,
    #[serde(default)]
    quorum_b: Option<Vec<WitnessCheckpoint>>,
    #[serde(default)]
    original: Option<SignedStmt>,
    #[serde(default)]
    hotfix: Option<SignedStmt>,
    #[serde(default)]
    system_manifest: Option<SignedStmt>,
    #[serde(default)]
    rats_component_claims_cbor_hex: Option<String>,
    #[serde(default)]
    rats_digest_entry_cbor_hex: Option<String>,
    #[serde(default)]
    rats_endorsement_timestamp_cbor_hex: Option<String>,
    #[serde(default)]
    rats_endorsement_cbor_hex: Option<String>,
    #[serde(default)]
    attested_component_ids: Option<Vec<String>>,
    #[serde(default)]
    transparency_vector_cbor_hex: Option<String>,
    #[serde(default)]
    mixed_jc_endorsement_cbor_hex: Option<String>,
    #[serde(default)]
    ear_appraisal_cbor_hex: Option<String>,
}

#[derive(Deserialize)]
struct SignedStmt {
    pub_key_hex: String,
    payload_sha256: String,
    cose_sign1_cbor_hex: String,
    cose_sign1_sha256: String,
}

#[derive(Deserialize)]
struct WitnessCheckpoint {
    pub_key_hex: String,
    cose_sign1_cbor_hex: String,
}

#[derive(Deserialize)]
struct MappingTable {
    component_role_mapping: RoleMappingSection,
    visibility_mode_mapping: ModeMappingSection,
    timing_mode_mapping: ModeMappingSection,
}

#[derive(Deserialize)]
struct RoleMappingSection {
    forward_map_scitt_to_rats: BTreeMap<String, i64>,
}

#[derive(Deserialize)]
struct ModeMappingSection {
    map: BTreeMap<String, ModeEntry>,
}

#[derive(Deserialize)]
struct ModeEntry {
    rats_id: i64,
}

fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("rust crate must live under repo root")
        .to_path_buf()
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256_bytes(bytes))
}

fn encode_cbor(val: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(val, &mut out).map_err(|e| format!("CBOR encode error: {e}"))?;
    Ok(out)
}

fn reject_duplicate_map_keys(val: &Value) -> Result<(), String> {
    match val {
        Value::Array(items) => {
            for item in items {
                reject_duplicate_map_keys(item)?;
            }
        }
        Value::Map(entries) => {
            let mut seen = HashSet::with_capacity(entries.len());
            for (k, v) in entries {
                let k_enc = encode_cbor(k)?;
                if !seen.insert(k_enc) {
                    return Err(format!("Duplicate CBOR map key: {k:?}"));
                }
                reject_duplicate_map_keys(k)?;
                reject_duplicate_map_keys(v)?;
            }
        }
        Value::Tag(_, inner) => reject_duplicate_map_keys(inner)?,
        _ => {}
    }
    Ok(())
}

fn decode_cbor(bytes: &[u8]) -> Result<Value, String> {
    let mut cursor = bytes;
    let val: Value =
        ciborium::de::from_reader(&mut cursor).map_err(|e| format!("CBOR decode error: {e}"))?;
    if !cursor.is_empty() {
        return Err(format!(
            "Trailing bytes in CBOR: {} remaining",
            cursor.len()
        ));
    }
    reject_duplicate_map_keys(&val)?;
    Ok(val)
}

fn cbor_map_get(val: &Value, key_int: i128) -> Option<&Value> {
    if let Value::Map(entries) = val {
        for (k, v) in entries {
            if let Value::Integer(ki) = k {
                if i128::from(*ki) == key_int {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn cbor_map_get_str<'a>(val: &'a Value, key_str: &str) -> Option<&'a Value> {
    if let Value::Map(entries) = val {
        for (k, v) in entries {
            if let Value::Text(ks) = k {
                if ks == key_str {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn cbor_as_i64(val: &Value) -> Option<i64> {
    if let Value::Integer(i) = val {
        i64::try_from(i128::from(*i)).ok()
    } else {
        None
    }
}

fn verify_cose_sign1_bytes(
    cose_bytes: &[u8],
    pub_key_hex: &str,
    require_scitt_headers: bool,
) -> Result<(Value, Value, Vec<u8>), String> {
    let val = decode_cbor(cose_bytes)?;
    let inner = match val {
        Value::Tag(18, boxed) => *boxed,
        _ => return Err("Expected CBOR Tag 18 (COSE_Sign1)".to_string()),
    };
    let arr = match inner {
        Value::Array(items) if items.len() == 4 => items,
        _ => return Err("Expected 4-element COSE_Sign1 array".to_string()),
    };
    let protected_bstr = match &arr[0] {
        Value::Bytes(b) if !b.is_empty() => b.clone(),
        _ => return Err("COSE_Sign1 protected header must be non-empty bstr".to_string()),
    };
    if !matches!(&arr[1], Value::Map(_)) {
        return Err("COSE_Sign1 unprotected header must be CBOR map".to_string());
    }
    let payload_bstr = match &arr[2] {
        Value::Bytes(b) => b.clone(),
        _ => return Err("COSE_Sign1 payload must be bstr".to_string()),
    };
    let sig_bstr = match &arr[3] {
        Value::Bytes(b) => b.clone(),
        _ => return Err("COSE_Sign1 signature must be bstr".to_string()),
    };

    let protected_val = decode_cbor(&protected_bstr)?;
    if !matches!(protected_val, Value::Map(_)) {
        return Err("COSE_Sign1 protected header must decode to CBOR map".to_string());
    }
    if cbor_map_get(&protected_val, 1).and_then(cbor_as_i64) != Some(-8) {
        return Err("Expected EdDSA alg (-8) in protected header".to_string());
    }
    if let Some(crit_val) = cbor_map_get(&protected_val, 2) {
        let items = match crit_val {
            Value::Array(arr) if !arr.is_empty() => arr,
            _ => return Err("COSE crit (label 2) must be a non-empty array".to_string()),
        };
        for item in items {
            let lbl = cbor_as_i64(item)
                .ok_or_else(|| "Unsupported critical COSE header label".to_string())?;
            if !matches!(lbl, 1 | 2 | 3 | 4 | 15) || cbor_map_get(&protected_val, i128::from(lbl)).is_none() {
                return Err(format!("Unsupported or missing critical COSE header: {lbl}"));
            }
        }
    }

    let pk_bytes: [u8; 32] = hex::decode(pub_key_hex)
        .map_err(|e| format!("Invalid pubkey hex: {e}"))?
        .try_into()
        .map_err(|_| "Ed25519 pubkey must be 32 bytes".to_string())?;
    let expected_kid = sha256_bytes(&pk_bytes)[..8].to_vec();
    if cbor_map_get(&protected_val, 4) != Some(&Value::Bytes(expected_kid)) {
        return Err("Missing or mismatched RFC 9943/9052 protected kid (label 4)".to_string());
    }

    let sig_bytes: [u8; 64] = sig_bstr
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes".to_string())?;
    let sig_structure = Value::Array(vec![
        Value::Text("Signature1".to_string()),
        Value::Bytes(protected_bstr),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload_bstr.clone()),
    ]);
    let tbs = encode_cbor(&sig_structure)?;

    let pk = PublicKey::from_slice(&pk_bytes).map_err(|e| format!("Bad Ed25519 key: {e}"))?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|e| format!("Bad Ed25519 sig: {e}"))?;
    pk.verify(&tbs, &sig)
        .map_err(|e| format!("Ed25519 verify failed: {e}"))?;

    let payload_val = decode_cbor(&payload_bstr)?;
    if !matches!(payload_val, Value::Map(_)) {
        return Err("COSE_Sign1 payload must decode to CBOR map".to_string());
    }

    if require_scitt_headers {
        match cbor_map_get(&protected_val, 3) {
            Some(Value::Text(s)) if !s.is_empty() => {}
            _ => return Err("SCITT Signed Statement missing content_type (3)".to_string()),
        }
        let cwt = cbor_map_get(&protected_val, 15)
            .ok_or_else(|| "SCITT Signed Statement missing cwt_claims (15)".to_string())?;
        if !matches!(cbor_map_get(cwt, 1), Some(Value::Text(s)) if !s.is_empty()) {
            return Err("cwt_claims missing non-empty iss (1)".to_string());
        }
        if !matches!(cbor_map_get(cwt, 2), Some(Value::Text(s)) if !s.is_empty()) {
            return Err("cwt_claims missing non-empty sub (2)".to_string());
        }
        if !matches!(cbor_map_get(cwt, 6), Some(Value::Integer(_))) {
            return Err("cwt_claims missing integer iat (6)".to_string());
        }
        if !matches!(cbor_map_get(cwt, 7), Some(Value::Bytes(b)) if !b.is_empty()) {
            return Err("cwt_claims missing non-empty cti (7)".to_string());
        }
    }

    Ok((protected_val, payload_val, payload_bstr))
}

fn verify_stmt(
    stmt: &SignedStmt,
    expected_content_type: Option<&str>,
) -> Result<(Value, Value, Vec<u8>), String> {
    let cose_bytes = hex::decode(&stmt.cose_sign1_cbor_hex).map_err(|e| e.to_string())?;
    if sha256_hex(&cose_bytes) != stmt.cose_sign1_sha256 {
        return Err("COSE_Sign1 SHA-256 mismatch".to_string());
    }
    let (hdr, payload, payload_bstr) = verify_cose_sign1_bytes(&cose_bytes, &stmt.pub_key_hex, true)?;
    if let Some(exp_ct) = expected_content_type {
        if !matches!(cbor_map_get(&hdr, 3), Some(Value::Text(ct)) if ct == exp_ct) {
            return Err(format!("Expected content_type '{exp_ct}'"));
        }
    }
    if sha256_hex(&payload_bstr) != stmt.payload_sha256 {
        return Err("Payload SHA-256 mismatch".to_string());
    }
    Ok((hdr, payload, payload_bstr))
}

type WitnessBranchResult = (HashSet<[u8; 32]>, i64, Vec<u8>);

fn verify_witness_branch(checkpoints: &[WitnessCheckpoint]) -> Result<WitnessBranchResult, String> {
    if checkpoints.is_empty() {
        return Err("Witness branch must not be empty".to_string());
    }
    let mut keys: HashSet<[u8; 32]> = HashSet::new();
    let mut witness_ids = HashSet::new();
    let mut agreed_tree: Option<(i64, Vec<u8>)> = None;

    for cp in checkpoints {
        let b = hex::decode(&cp.cose_sign1_cbor_hex).map_err(|e| e.to_string())?;
        let (_, payload, _) = verify_cose_sign1_bytes(&b, &cp.pub_key_hex, false)?;
        let pk_bytes: [u8; 32] = hex::decode(&cp.pub_key_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "Witness pubkey must be 32 bytes".to_string())?;
        let tree_size = cbor_map_get(&payload, 1)
            .and_then(cbor_as_i64)
            .ok_or_else(|| "Witness checkpoint missing integer tree_size (1)".to_string())?;
        let root_hash = match cbor_map_get(&payload, 2) {
            Some(Value::Bytes(r)) if r.len() == 32 => r.clone(),
            _ => return Err("Witness checkpoint missing 32-byte root_hash (2)".to_string()),
        };
        let witness_id = match cbor_map_get(&payload, 3) {
            Some(Value::Text(w)) if !w.is_empty() => w.clone(),
            _ => return Err("Witness checkpoint missing witness_id (3)".to_string()),
        };

        match &agreed_tree {
            None => agreed_tree = Some((tree_size, root_hash)),
            Some((ts, rh)) if *ts == tree_size && *rh == root_hash => {}
            _ => return Err("Witnesses in same branch signed conflicting checkpoints".to_string()),
        }
        keys.insert(pk_bytes);
        witness_ids.insert(witness_id);
    }

    if keys.len() != witness_ids.len() {
        return Err("Witness key/operator count mismatch within branch".to_string());
    }
    let (tree_size, root_hash) = agreed_tree.expect("non-empty branch");
    Ok((keys, tree_size, root_hash))
}

fn is_valid_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digits = |idxs: &[usize]| idxs.iter().all(|&i| b[i].is_ascii_digit());
    if !digits(&[0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]) {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let year: u32 = s[0..4].parse().unwrap_or(0);
    let month: u32 = s[5..7].parse().unwrap_or(0);
    let day: u32 = s[8..10].parse().unwrap_or(0);
    let hour: u32 = s[11..13].parse().unwrap_or(99);
    let min: u32 = s[14..16].parse().unwrap_or(99);
    let sec: u32 = s[17..19].parse().unwrap_or(99);
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    };
    if max_day == 0 || day == 0 || day > max_day || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 {
            return false;
        }
        rest = &after_dot[frac_len..];
    }
    if rest == "Z" {
        return true;
    }
    if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let rb = rest.as_bytes();
        if rb[3] != b':'
            || !rb[1].is_ascii_digit()
            || !rb[2].is_ascii_digit()
            || !rb[4].is_ascii_digit()
            || !rb[5].is_ascii_digit()
        {
            return false;
        }
        let oh: u32 = rest[1..3].parse().unwrap_or(99);
        let om: u32 = rest[4..6].parse().unwrap_or(99);
        return oh <= 23 && om <= 59;
    }
    false
}

fn collect_tcb_nodes<'a>(comps: &'a [Value], out: &mut Vec<&'a Value>) {
    for c in comps {
        out.push(c);
        if let Some(Value::Array(subs)) = cbor_map_get(c, 9) {
            collect_tcb_nodes(subs, out);
        }
    }
}

fn canonical_role_int(val: &Value) -> Option<i64> {
    match val {
        Value::Integer(i) => i64::try_from(i128::from(*i)).ok(),
        Value::Text(s) => match s.as_str() {
            "foundational_tcb" | "foundational-tcb" => Some(1),
            "isolation_guardrail" | "isolation-guardrail" => Some(2),
            "application_logic" | "application-logic" => Some(3),
            "opaque_data_payload" | "opaque-data-payload" => Some(4),
            "untrusted_host" | "untrusted-host" => Some(5),
            "federated_remote_service" | "federated-remote-service" => Some(6),
            _ => None,
        },
        _ => None,
    }
}

fn compute_table1_tier(tv: &Value) -> Result<i64, String> {
    let log_a = cbor_map_get(tv, 1).and_then(cbor_as_i64).ok_or("missing tv.log_assurance")?;
    let vis = cbor_map_get(tv, 2).and_then(cbor_as_i64).ok_or("missing tv.artifact_visibility")?;
    let timing = cbor_map_get(tv, 3).and_then(cbor_as_i64).ok_or("missing tv.disclosure_timing")?;
    let repro = cbor_map_get(tv, 5).and_then(cbor_as_i64).ok_or("missing tv.refval_reproducibility")?;
    let rigor = cbor_map_get(tv, 6).and_then(cbor_as_i64).ok_or("missing tv.verification_rigor")?;

    let l1a = log_a >= 1 && vis >= 1;
    let l1b = log_a == 2 && vis >= 1;
    let l2 = l1b && (vis >= 3 || (vis == 2 && rigor >= 2));
    let l3 = l1b && vis == 4 && timing >= 2;
    let l4_build = l3 && timing == 3 && repro == 2;
    let l4_record = l1b && vis >= 3 && timing >= 2 && repro == 3;
    let l5 = (l4_build || l4_record) && rigor >= 4;

    Ok(if l5 {
        6
    } else if l4_build || l4_record {
        5
    } else if l3 {
        4
    } else if l2 {
        3
    } else if l1b {
        2
    } else if l1a {
        1
    } else {
        0
    })
}

fn count_provenance_member_keys(cddl_src: &str) -> Result<(usize, usize), String> {
    let ast = cddl::parser::cddl_from_str(cddl_src, false)?;
    for rule in ast.rules {
        if let cddl::ast::Rule::Type { rule: tr, .. } = rule {
            if tr.name.ident == "scitt-artifact-provenance" {
                for tc in tr.value.type_choices {
                    if let cddl::ast::Type2::Map { group, .. } = tc.type1.type2 {
                        let mut with_key = 0usize;
                        let mut without_key = 0usize;
                        for gc in group.group_choices {
                            for (ge, _) in gc.group_entries {
                                if let cddl::ast::GroupEntry::ValueMemberKey { ge: vmk, .. } = ge {
                                    if vmk.member_key.is_some() {
                                        with_key += 1;
                                    } else {
                                        without_key += 1;
                                    }
                                }
                            }
                        }
                        return Ok((with_key, without_key));
                    }
                }
            }
        }
    }
    Err("scitt-artifact-provenance rule not found".to_string())
}

fn run_cddl_gate(root: &Path) -> Result<(), String> {
    let cddl_dir = root.join("cddl");
    let scitt_00 = fs::read_to_string(cddl_dir.join("scitt_tmif_00_verbatim.cddl")).map_err(|e| e.to_string())?;
    let rats_00 = fs::read_to_string(cddl_dir.join("rats_tmif_00_verbatim.cddl")).map_err(|e| e.to_string())?;
    let scitt_01 = fs::read_to_string(cddl_dir.join("scitt_tmif_01_rfc8610.cddl")).map_err(|e| e.to_string())?;
    let rats_01 = fs::read_to_string(cddl_dir.join("rats_tmif_01_rfc8610.cddl")).map_err(|e| e.to_string())?;

    let _ = cddl::parser::cddl_from_str(&rats_00, false)
        .map_err(|e| format!("Unexpected parse error on rats_00: {e}"))?;
    let (k00, nokey00) = count_provenance_member_keys(&scitt_00)?;
    let (k01, nokey01) = count_provenance_member_keys(&scitt_01)?;
    if nokey00 == 0 || nokey01 != 0 || k01 == 0 {
        return Err(format!(
            "Unexpected AST key counts: -00=({k00} keyed, {nokey00} keyless) vs -01=({k01} keyed, {nokey01} keyless)"
        ));
    }

    let valid_cbor = hex::decode("a10101").map_err(|e| e.to_string())?;
    let wrong_cbor = hex::decode("a1016a57524f4e475f54595045").map_err(|e| e.to_string())?;
    let colon_schema = "root = { &(schema-version: 1): 1 }";
    let arrow_schema = "root = { &(schema-version: 1) => 1 }";
    let colon_wrong_res = cddl::validator::validate_cbor_from_slice(colon_schema, &wrong_cbor, None);
    let arrow_ok_res = cddl::validator::validate_cbor_from_slice(arrow_schema, &valid_cbor, None);
    let arrow_wrong_res = cddl::validator::validate_cbor_from_slice(arrow_schema, &wrong_cbor, None);
    if arrow_ok_res.is_err() || arrow_wrong_res.is_ok() {
        return Err("Patched arrow schema failed CBOR validation sanity check".to_string());
    }

    cddl::parser::cddl_from_str(&scitt_01, true)
        .map_err(|e| format!("Patched scitt_tmif_01_rfc8610.cddl parse failed: {e}"))?;
    cddl::parser::cddl_from_str(&rats_01, true)
        .map_err(|e| format!("Patched rats_tmif_01_rfc8610.cddl parse failed: {e}"))?;
    let combined = format!("{scitt_01}\n{rats_01}");
    cddl::parser::cddl_from_str(&combined, true)
        .map_err(|e| format!("Combined SCITT+RATS -01 CDDL parse failed: {e}"))?;

    println!(
        "  [CDDL-GATE] -00 AST: keyed={k00}, keyless={nokey00} | -01 AST: keyed={k01}, keyless={nokey01} | wrong_cbor_on_colon={:?} | wrong_cbor_on_arrow=REJECTED | combined(-01)=PASS",
        colon_wrong_res.is_ok()
    );
    Ok(())
}

fn validate_cbor_with_rule(combined_cddl: &str, rule_name: &str, cbor_bytes: &[u8]) -> Result<(), String> {
    let wrapped = format!("tmif-root = {rule_name}\n{combined_cddl}");
    cddl::validator::validate_cbor_from_slice(&wrapped, cbor_bytes, None)
        .map(|_| ())
        .map_err(|e| format!("CDDL CBOR validation failed for rule '{rule_name}': {e}"))
}

fn evaluate_vector(
    vec: &VectorEntry,
    combined_cddl: &str,
    mapping: &MappingTable,
    cddl_validated: &mut usize,
) -> Result<(&'static str, &'static str), String> {
    let valid_rats_roles: HashSet<i64> = mapping
        .component_role_mapping
        .forward_map_scitt_to_rats
        .values()
        .copied()
        .collect();

    match vec.id.as_str() {
        "V1_VALID_REBUILD_MATCH" | "V2_SELF_CONTRADICTORY_MATCH_CONFIRMED" => {
            let prov = vec.provenance.as_ref().ok_or("missing provenance")?;
            let reb = vec.rebuild.as_ref().ok_or("missing rebuild")?;
            let (prov_hdr, prov_pay, prov_b) =
                verify_stmt(prov, Some("application/scitt-tmif-provenance+cbor"))?;
            let (_, reb_pay, reb_b) =
                verify_stmt(reb, Some("application/scitt-tmif-rebuild+cbor"))?;
            validate_cbor_with_rule(combined_cddl, "scitt-artifact-provenance", &prov_b)?;
            validate_cbor_with_rule(
                combined_cddl,
                vec.cddl_rule.as_deref().unwrap_or("scitt-independent-rebuild"),
                &reb_b,
            )?;
            *cddl_validated += 2;

            let prov_cti = cbor_map_get(&prov_hdr, 15)
                .and_then(|c| cbor_map_get(c, 7))
                .ok_or("missing signed provenance cti")?;
            let target_cti_ok = cbor_map_get(&reb_pay, 2) == Some(prov_cti);
            let src_commit_ok = if matches!(cbor_map_get(&reb_pay, 3), Some(Value::Text(m)) if m == "reproducible_build") {
                let prov_src = cbor_map_get(&prov_pay, 8).and_then(|b| cbor_map_get(b, 3));
                cbor_map_get(&reb_pay, 4).is_some() && cbor_map_get(&reb_pay, 4) == prov_src
            } else {
                true
            };
            let match_confirmed = matches!(cbor_map_get(&reb_pay, 7), Some(Value::Bool(true)));
            let v00 = if target_cti_ok && matches!(cbor_map_get(&reb_pay, 7), Some(Value::Bool(_))) && src_commit_ok {
                "ACCEPT"
            } else {
                "REJECT"
            };
            let digests_match = match (cbor_map_get(&reb_pay, 6), cbor_map_get(&prov_pay, 5)) {
                (Some(Value::Array(ra)), Some(Value::Array(pa))) if !ra.is_empty() && !pa.is_empty() => ra == pa,
                _ => false,
            };
            let v01 = if v00 == "ACCEPT" && (!match_confirmed || digests_match) {
                "ACCEPT"
            } else {
                "REJECT"
            };
            Ok((v00, v01))
        }
        "V3_CROSS_DRAFT_ROLE_AND_RECEIPT_DRIFT" => {
            let prov = vec.scitt_provenance.as_ref().ok_or("missing scitt_provenance")?;
            let (prov_hdr, _, prov_b) =
                verify_stmt(prov, Some("application/scitt-tmif-provenance+cbor"))?;
            validate_cbor_with_rule(combined_cddl, "scitt-artifact-provenance", &prov_b)?;
            let prov_cti = cbor_map_get(&prov_hdr, 15)
                .and_then(|c| cbor_map_get(c, 7))
                .ok_or("missing signed provenance cti")?;
            let node_b = hex::decode(
                vec.rats_component_node_cbor_hex
                    .as_deref()
                    .ok_or("missing rats_component_node_cbor_hex")?,
            )
            .map_err(|e| e.to_string())?;
            let node_val = decode_cbor(&node_b)?;
            if !matches!(cbor_map_get(&node_val, 1), Some(Value::Text(s)) if !s.is_empty())
                || !matches!(cbor_map_get(&node_val, 2), Some(Value::Text(s)) if !s.is_empty())
                || cbor_map_get(&node_val, 3).is_none()
            {
                return Err("V3 node missing required component_identifier/version/role".to_string());
            }
            let vec_val = cbor_map_get(&node_val, 5).ok_or("missing transparency_vector (key 5)")?;
            let vec_b = encode_cbor(vec_val)?;
            validate_cbor_with_rule(combined_cddl, "transparency-vector-map", &vec_b)?;
            *cddl_validated += 2;

            let ts_pk = vec.ts_log_pub_key_hex.as_deref().ok_or("missing ts_log_pub_key_hex")?;
            let rec_bytes = match cbor_map_get(&node_val, 8) {
                Some(Value::Array(arr)) => match arr.first() {
                    Some(Value::Bytes(b)) => b,
                    _ => return Err("V3 node key 8 must contain CBOR receipt bytes".to_string()),
                },
                _ => return Err("V3 missing node key 8 (supply_chain_receipts)".to_string()),
            };
            let (rec_hdr, rec_pay, _) = verify_cose_sign1_bytes(rec_bytes, ts_pk, true)?;
            if !matches!(cbor_map_get(&rec_hdr, 3), Some(Value::Text(ct)) if ct == "application/scitt-receipt+cbor") {
                return Err("V3 embedded receipt wrong content_type".to_string());
            }
            let role_ok = cbor_map_get(&node_val, 3)
                .and_then(cbor_as_i64)
                .map(|r| valid_rats_roles.contains(&r))
                .unwrap_or(false);
            let receipt_ok = cbor_map_get(&rec_pay, 1) == Some(prov_cti);
            Ok(("ACCEPT", if role_ok && receipt_ok { "ACCEPT" } else { "REJECT" }))
        }
        "V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION" => {
            let qa = vec.quorum_a.as_ref().ok_or("missing quorum_a")?;
            let qb = vec.quorum_b.as_ref().ok_or("missing quorum_b")?;
            let n = vec.n_witnesses.unwrap_or(0);
            let k = vec.k_threshold.unwrap_or(0);
            let f = vec.f_byzantine.unwrap_or(0);
            if n <= 0 || k <= 0 || f < 0 || k > n || f >= k {
                return Ok(("REJECT", "REJECT"));
            }
            let Ok((keys_a, sz_a, root_a)) = verify_witness_branch(qa) else {
                return Ok(("REJECT", "REJECT"));
            };
            let Ok((keys_b, sz_b, root_b)) = verify_witness_branch(qb) else {
                return Ok(("REJECT", "REJECT"));
            };
            let equivocators = keys_a.intersection(&keys_b).count() as i64;
            let total_distinct = keys_a.union(&keys_b).count() as i64;
            let quorums_valid = total_distinct <= n
                && (keys_a.len() as i64) >= k
                && (keys_b.len() as i64) >= k
                && sz_a == sz_b
                && root_a != root_b
                && equivocators <= f;
            let v00 = if quorums_valid { "ACCEPT" } else { "REJECT" };
            let v01 = if quorums_valid && (2 * k - n > f) {
                "ACCEPT"
            } else {
                "REJECT"
            };
            Ok((v00, v01))
        }
        "V5_HOTFIX_CONTENT_SUB_AND_UNAUTH_ISS" => {
            let orig = vec.original.as_ref().ok_or("missing original")?;
            let hot = vec.hotfix.as_ref().ok_or("missing hotfix")?;
            let (orig_hdr, _, orig_b) =
                verify_stmt(orig, Some("application/scitt-tmif-provenance+cbor"))?;
            let (hot_hdr, hot_pay, hot_b) =
                verify_stmt(hot, Some("application/scitt-tmif-provenance+cbor"))?;
            validate_cbor_with_rule(combined_cddl, "scitt-artifact-provenance", &orig_b)?;
            validate_cbor_with_rule(combined_cddl, "scitt-artifact-provenance", &hot_b)?;
            *cddl_validated += 2;

            let orig_cwt = cbor_map_get(&orig_hdr, 15).ok_or("missing orig cwt")?;
            let hot_cwt = cbor_map_get(&hot_hdr, 15).ok_or("missing hot cwt")?;
            let (Some(orig_iss), Some(orig_sub), Some(orig_cti), Some(hot_iss), Some(hot_sub), Some(hot_sup)) = (
                cbor_map_get(orig_cwt, 1),
                cbor_map_get(orig_cwt, 2),
                cbor_map_get(orig_cwt, 7),
                cbor_map_get(hot_cwt, 1),
                cbor_map_get(hot_cwt, 2),
                cbor_map_get(&hot_pay, 12),
            ) else {
                return Ok(("ACCEPT", "REJECT"));
            };
            let sub_ok = orig_sub == hot_sub;
            let iss_ok = orig_iss == hot_iss;
            let cti_linked = hot_sup == orig_cti;
            Ok(("ACCEPT", if sub_ok && iss_ok && cti_linked { "ACCEPT" } else { "REJECT" }))
        }
        "V6_CROSS_DRAFT_ENUM_ROUNDTRIP" => {
            let prov = vec.provenance.as_ref().ok_or("missing provenance")?;
            let sys_m = vec.system_manifest.as_ref().ok_or("missing system_manifest")?;
            let ts_pk = vec.ts_log_pub_key_hex.as_deref().ok_or("missing ts_log_pub_key_hex")?;
            let (prov_hdr, prov_pay, prov_b) =
                verify_stmt(prov, Some("application/scitt-tmif-provenance+cbor"))?;
            let (_, sys_pay, sys_b) =
                verify_stmt(sys_m, Some("application/scitt-tmif-system+cbor"))?;
            validate_cbor_with_rule(combined_cddl, "scitt-artifact-provenance", &prov_b)?;
            validate_cbor_with_rule(combined_cddl, "scitt-system-manifest", &sys_b)?;
            let claims_b = hex::decode(
                vec.rats_component_claims_cbor_hex
                    .as_deref()
                    .ok_or("missing rats_component_claims_cbor_hex")?,
            )
            .map_err(|e| e.to_string())?;
            validate_cbor_with_rule(combined_cddl, "tmif-component-claims", &claims_b)?;
            *cddl_validated += 3;

            let prov_cti = cbor_map_get(&prov_hdr, 15)
                .and_then(|c| cbor_map_get(c, 7))
                .ok_or("missing signed provenance cti")?;
            let prov_cti_bytes = match prov_cti {
                Value::Bytes(b) => b,
                _ => return Err("provenance cti must be bstr".to_string()),
            };
            let comp0 = match cbor_map_get(&sys_pay, 5) {
                Some(Value::Array(arr)) => arr.first().ok_or("empty manifest components")?,
                _ => return Err("missing manifest components".to_string()),
            };
            let rec_bytes = match cbor_map_get(comp0, 4) {
                Some(Value::Bytes(b)) => b,
                _ => return Err("V6 missing provenance-receipt bytes".to_string()),
            };
            let (rec_hdr, rec_pay, _) = verify_cose_sign1_bytes(rec_bytes, ts_pk, true)?;
            if !matches!(cbor_map_get(&rec_hdr, 3), Some(Value::Text(ct)) if ct == "application/scitt-receipt+cbor") {
                return Err("V6 manifest component key 4 must be a COSE Receipt".to_string());
            }
            let prov_cose_sha256 = sha256_bytes(&hex::decode(&prov.cose_sign1_cbor_hex).map_err(|e| e.to_string())?).to_vec();
            let receipt_ok = cbor_map_get(comp0, 3) == Some(prov_cti)
                && cbor_map_get(&rec_pay, 1) == Some(prov_cti)
                && cbor_map_get(&rec_pay, 2) == Some(&Value::Bytes(prov_cose_sha256));

            let claims_val = decode_cbor(&claims_b)?;
            let expected_urn = format!("urn:scitt:cti:{}", hex::encode(prov_cti_bytes));
            let rats_cti_ok = matches!(
                cbor_map_get(&claims_val, 6),
                Some(Value::Array(arr)) if arr.as_slice() == [Value::Text(expected_urn)]
            );
            let role_str = match cbor_map_get(comp0, 2) {
                Some(Value::Text(s)) => Some(s.as_str()),
                _ => None,
            };
            let mapped_role = role_str.and_then(|s| mapping.component_role_mapping.forward_map_scitt_to_rats.get(s).copied());
            let claims_role = cbor_map_get(&claims_val, 1).and_then(cbor_as_i64);
            let role_ok = mapped_role.is_some() && mapped_role == claims_role;

            let prov_vis = cbor_map_get(&prov_pay, 6).and_then(cbor_as_i64).unwrap_or(-1);
            let prov_tim = cbor_map_get(&prov_pay, 7).and_then(|d| cbor_map_get(d, 1)).and_then(cbor_as_i64).unwrap_or(-1);
            let rats_vec = cbor_map_get(&claims_val, 2).ok_or("missing claims vector")?;
            let rats_vis = cbor_map_get(rats_vec, 2).and_then(cbor_as_i64);
            let rats_tim = cbor_map_get(rats_vec, 3).and_then(cbor_as_i64);
            let vis_ok = mapping.visibility_mode_mapping.map.get(&prov_vis.to_string()).map(|e| e.rats_id) == rats_vis;
            let tim_ok = mapping.timing_mode_mapping.map.get(&prov_tim.to_string()).map(|e| e.rats_id) == rats_tim;

            let ok_01 = receipt_ok && rats_cti_ok && role_ok && vis_ok && tim_ok;
            Ok(("ACCEPT", if ok_01 { "ACCEPT" } else { "REJECT" }))
        }
        "V7_CROSS_DRAFT_ALG_AND_DIGEST_COLLISION" => {
            let prov = vec.scitt_provenance.as_ref().ok_or("missing scitt_provenance")?;
            let (_, prov_pay, prov_b) =
                verify_stmt(prov, Some("application/scitt-tmif-provenance+cbor"))?;
            validate_cbor_with_rule(combined_cddl, "scitt-artifact-provenance", &prov_b)?;
            *cddl_validated += 1;

            let dig_b = hex::decode(vec.rats_digest_entry_cbor_hex.as_deref().ok_or("missing rats_digest_entry_cbor_hex")?).map_err(|e| e.to_string())?;
            let ts_b = hex::decode(vec.rats_endorsement_timestamp_cbor_hex.as_deref().ok_or("missing rats_endorsement_timestamp_cbor_hex")?).map_err(|e| e.to_string())?;
            let rats_dig = decode_cbor(&dig_b)?;
            let rats_ts = decode_cbor(&ts_b)?;

            let v00 = if matches!(cbor_map_get(&rats_dig, 1), Some(Value::Integer(_)) | Some(Value::Text(_)))
                && matches!(cbor_map_get(&rats_dig, 2), Some(Value::Bytes(_)) | Some(Value::Text(_)))
                && matches!(cbor_map_get(&rats_ts, 4), Some(Value::Text(_)))
                && matches!(cbor_map_get(&rats_ts, 5), Some(Value::Text(_)))
            {
                "ACCEPT"
            } else {
                "REJECT"
            };
            let scitt_alg = match cbor_map_get(&prov_pay, 5) {
                Some(Value::Array(arr)) => arr.first().and_then(|h| cbor_map_get(h, 1)).and_then(cbor_as_i64),
                _ => None,
            };
            let rats_alg = cbor_map_get(&rats_dig, 1).and_then(cbor_as_i64);
            let alg_ok = matches!(rats_alg, Some(-16 | -43 | -44)) && rats_alg == scitt_alg;
            let val_bstr_ok = matches!(cbor_map_get(&rats_dig, 2), Some(Value::Bytes(_)));
            let ts_ok = matches!(cbor_map_get(&rats_ts, 4), Some(Value::Text(s)) if is_valid_rfc3339_utc(s))
                && matches!(cbor_map_get(&rats_ts, 5), Some(Value::Text(s)) if is_valid_rfc3339_utc(s));
            Ok((v00, if alg_ok && val_bstr_ok && ts_ok { "ACCEPT" } else { "REJECT" }))
        }
        "V8_OPACITY_BYPASS_AND_TCB_COUNT_DRIFT" => {
            let end_b = hex::decode(vec.rats_endorsement_cbor_hex.as_deref().ok_or("missing rats_endorsement_cbor_hex")?).map_err(|e| e.to_string())?;
            let end = decode_cbor(&end_b)?;
            let attested: HashSet<&str> = vec
                .attested_component_ids
                .as_ref()
                .ok_or("missing attested_component_ids")?
                .iter()
                .map(|s| s.as_str())
                .collect();
            let top_comps = match cbor_map_get(&end, 8) {
                Some(Value::Array(arr)) => arr,
                _ => return Err("V8 missing endorsement components".to_string()),
            };
            for c in top_comps {
                let tv = cbor_map_get(c, 5).ok_or("missing V8 transparency_vector")?;
                validate_cbor_with_rule(combined_cddl, "transparency-vector-map", &encode_cbor(tv)?)?;
                *cddl_validated += 1;
            }

            let naive_ftcb = top_comps.iter().all(|c| {
                if cbor_map_get(c, 3).and_then(cbor_as_i64) == Some(1) {
                    cbor_map_get(c, 5).and_then(|tv| cbor_map_get(tv, 2)).and_then(cbor_as_i64).unwrap_or(0) >= 1
                } else {
                    true
                }
            });
            let naive_tcb_count = cbor_map_get(&end, 7).and_then(cbor_as_i64).unwrap_or(top_comps.len() as i64);
            let naive_att = (top_comps.len() as i64) == naive_tcb_count
                && top_comps.iter().all(|c| matches!(cbor_map_get(c, 1), Some(Value::Text(id)) if attested.contains(id.as_str())));
            let v00 = if naive_ftcb && naive_att { "ACCEPT" } else { "REJECT" };

            let decl_count = cbor_map_get(&end, 7).and_then(cbor_as_i64);
            let mut all_nodes = Vec::new();
            collect_tcb_nodes(top_comps, &mut all_nodes);
            let mut strict_ftcb_ok = true;
            let mut tcb_nodes = Vec::new();
            for n in all_nodes {
                let canon = cbor_map_get(n, 3).and_then(canonical_role_int);
                let vis = cbor_map_get(n, 5).and_then(|tv| cbor_map_get(tv, 2)).and_then(cbor_as_i64).unwrap_or(0);
                if canon == Some(1) && vis == 0 {
                    strict_ftcb_ok = false;
                }
                if canon != Some(5) {
                    tcb_nodes.push(n);
                }
            }
            let strict_complete = decl_count == Some(tcb_nodes.len() as i64)
                && tcb_nodes.iter().all(|n| matches!(cbor_map_get(n, 1), Some(Value::Text(id)) if attested.contains(id.as_str())));
            Ok((v00, if strict_ftcb_ok && strict_complete { "ACCEPT" } else { "REJECT" }))
        }
        "V9_EAR_JWT_KEY_AND_DERIVED_TIER_L5_BYPASS" => {
            let tv_b = hex::decode(vec.transparency_vector_cbor_hex.as_deref().ok_or("missing transparency_vector_cbor_hex")?).map_err(|e| e.to_string())?;
            let mixed_b = hex::decode(vec.mixed_jc_endorsement_cbor_hex.as_deref().ok_or("missing mixed_jc_endorsement_cbor_hex")?).map_err(|e| e.to_string())?;
            let ear_b = hex::decode(vec.ear_appraisal_cbor_hex.as_deref().ok_or("missing ear_appraisal_cbor_hex")?).map_err(|e| e.to_string())?;
            validate_cbor_with_rule(combined_cddl, "transparency-vector-map", &tv_b)?;
            let tv = decode_cbor(&tv_b)?;
            let mixed = decode_cbor(&mixed_b)?;
            let ear = decode_cbor(&ear_b)?;
            let ear_inner = cbor_map_get(&ear, -70002).ok_or("missing -70002 EAR appraisal")?;
            validate_cbor_with_rule(combined_cddl, "ear-tmif-appraisal-map", &encode_cbor(ear_inner)?)?;
            *cddl_validated += 2;

            let req_end_keys = [
                ("tmif_version", 1),
                ("system_identifier", 2),
                ("system_version", 3),
                ("issued_at", 4),
                ("valid_until", 5),
                ("components", 8),
            ];
            let mixed_complete = req_end_keys
                .iter()
                .all(|(ks, ki)| cbor_map_get_str(&mixed, ks).is_some() || cbor_map_get(&mixed, *ki).is_some());
            let computed_tier = compute_table1_tier(&tv)?;
            let v00 = if computed_tier == 6 && mixed_complete {
                "ACCEPT"
            } else {
                "REJECT"
            };

            let l3_ok = cbor_map_get(&tv, 1).and_then(cbor_as_i64) == Some(2)
                && cbor_map_get(&tv, 2).and_then(cbor_as_i64) == Some(4)
                && cbor_map_get(&tv, 3).and_then(cbor_as_i64).unwrap_or(0) >= 2;
            let l4_build_ok = l3_ok
                && cbor_map_get(&tv, 3).and_then(cbor_as_i64) == Some(3)
                && cbor_map_get(&tv, 5).and_then(cbor_as_i64) == Some(2);
            let l5_build_ok = l4_build_ok
                && cbor_map_get(&tv, 6).and_then(cbor_as_i64) == Some(4);
            let monotonic_ok = computed_tier < 4
                || (computed_tier == 4 && l3_ok)
                || (computed_tier == 5 && l4_build_ok)
                || (computed_tier == 6 && l5_build_ok);
            let homogeneous_keys_ok = match &mixed {
                Value::Map(entries) => {
                    let has_int = entries.iter().any(|(k, _)| matches!(k, Value::Integer(_)));
                    let has_txt = entries.iter().any(|(k, _)| matches!(k, Value::Text(_)));
                    !(has_int && has_txt)
                }
                _ => false,
            };
            let ear_dual_key_ok = cbor_map_get_str(&ear, "ear_tmif_appraisal").is_some();
            let v01 = if mixed_complete && monotonic_ok && homogeneous_keys_ok && ear_dual_key_ok {
                "ACCEPT"
            } else {
                "REJECT"
            };
            Ok((v00, v01))
        }
        other => Err(format!("Unknown vector id: {other}")),
    }
}

fn run_all() -> Result<(), String> {
    let root = repo_root();
    println!("=== TMIF Dual-Draft Rust Verifier (#![forbid(unsafe_code)]) ===");
    run_cddl_gate(&root)?;

    let scitt_01 = fs::read_to_string(root.join("cddl/scitt_tmif_01_rfc8610.cddl")).map_err(|e| e.to_string())?;
    let rats_01 = fs::read_to_string(root.join("cddl/rats_tmif_01_rfc8610.cddl")).map_err(|e| e.to_string())?;
    let combined_cddl = format!("{scitt_01}\n{rats_01}");

    let sums_raw = fs::read_to_string(root.join("vectors/SHA256SUMS")).map_err(|e| e.to_string())?;
    let expected_sum = sums_raw
        .split_whitespace()
        .next()
        .ok_or("SHA256SUMS is empty")?;
    let bundle_bytes = fs::read(root.join("vectors/tmif_conformance_vectors.json")).map_err(|e| e.to_string())?;
    let actual_sum = sha256_hex(&bundle_bytes);
    if expected_sum != actual_sum {
        return Err(format!("SHA256SUMS mismatch: {expected_sum} != {actual_sum}"));
    }

    let bundle: VectorBundle = serde_json::from_slice(&bundle_bytes).map_err(|e| e.to_string())?;
    let expected_set: HashSet<&str> = EXPECTED_VECTOR_IDS.into_iter().collect();
    let mut seen_set: HashSet<&str> = HashSet::new();
    for v in &bundle.vectors {
        if !expected_set.contains(v.id.as_str()) || !seen_set.insert(v.id.as_str()) {
            return Err(format!("Unexpected or duplicate vector id: {}", v.id));
        }
    }
    if seen_set.len() != expected_set.len() {
        return Err(format!(
            "Missing vectors: got {}, expected {}",
            seen_set.len(),
            expected_set.len()
        ));
    }

    let map_raw = fs::read_to_string(root.join("cddl/dual_draft_mapping_table.json")).map_err(|e| e.to_string())?;
    let mapping: MappingTable = serde_json::from_str(&map_raw).map_err(|e| e.to_string())?;

    let mut passed = 0usize;
    let mut total = 0usize;
    let mut cddl_validated = 0usize;

    for vec in &bundle.vectors {
        let (v00, v01) = evaluate_vector(vec, &combined_cddl, &mapping, &mut cddl_validated)?;
        total += 2;
        let ok_00 = v00 == vec.expected_00;
        let ok_01 = v01 == vec.expected_01;
        if ok_00 {
            passed += 1;
        }
        if ok_01 {
            passed += 1;
        }
        println!(
            "  [{}] -00={} (exp {}) | -01={} (exp {}) -> {}",
            vec.id,
            v00,
            vec.expected_00,
            v01,
            vec.expected_01,
            if ok_00 && ok_01 { "PASS" } else { "FAIL" }
        );
    }

    println!(
        "Summary: {passed}/{total} vector assertions PASS | cddl_cbor_validated={cddl_validated} | ed25519_compact=VERIFIED"
    );
    if passed != total {
        return Err(format!("Expected {total}/{total} passes, got {passed}/{total}"));
    }
    Ok(())
}

fn main() {
    if let Err(err) = run_all() {
        eprintln!("ERROR: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_dual_draft_audit_passes() {
        run_all().expect("full dual-draft Rust audit must pass");
    }

    #[test]
    fn rejects_trailing_cbor_bytes() {
        let err = decode_cbor(&[0xa1, 0x01, 0x01, 0x00]).unwrap_err();
        assert!(err.contains("Trailing bytes"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_duplicate_cbor_map_keys() {
        // {1: 1, 1: 2}
        let err = decode_cbor(&[0xa2, 0x01, 0x01, 0x01, 0x02]).unwrap_err();
        assert!(err.contains("Duplicate CBOR map key"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_v4_duplicate_witness_or_under_threshold_k3() {
        let root = repo_root();
        let bytes = fs::read(root.join("vectors/tmif_conformance_vectors.json")).unwrap();
        let mut bundle: VectorBundle = serde_json::from_slice(&bytes).unwrap();
        let scitt_01 = fs::read_to_string(root.join("cddl/scitt_tmif_01_rfc8610.cddl")).unwrap();
        let rats_01 = fs::read_to_string(root.join("cddl/rats_tmif_01_rfc8610.cddl")).unwrap();
        let combined = format!("{scitt_01}\n{rats_01}");
        let mapping: MappingTable =
            serde_json::from_str(&fs::read_to_string(root.join("cddl/dual_draft_mapping_table.json")).unwrap()).unwrap();

        let v4 = bundle.vectors.iter_mut().find(|v| v.id == "V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION").unwrap();
        // k=3 with only 2 checkpoints per branch must reject on BOTH -00 and -01
        v4.k_threshold = Some(3);
        let mut cnt = 0;
        let (v00, v01) = evaluate_vector(v4, &combined, &mapping, &mut cnt).unwrap();
        assert_eq!((v00, v01), ("REJECT", "REJECT"));

        // Duplicate checkpoint in quorum_a with k=2 must reject on BOTH -00 and -01
        v4.k_threshold = Some(2);
        let qa = v4.quorum_a.as_mut().unwrap();
        qa[1] = WitnessCheckpoint {
            pub_key_hex: qa[0].pub_key_hex.clone(),
            cose_sign1_cbor_hex: qa[0].cose_sign1_cbor_hex.clone(),
        };
        let (v00_dup, v01_dup) = evaluate_vector(v4, &combined, &mapping, &mut cnt).unwrap();
        assert_eq!((v00_dup, v01_dup), ("REJECT", "REJECT"));
    }

    #[test]
    fn rejects_corrupted_signature() {
        let root = repo_root();
        let bytes = fs::read(root.join("vectors/tmif_conformance_vectors.json")).unwrap();
        let bundle: VectorBundle = serde_json::from_slice(&bytes).unwrap();
        let v1 = bundle
            .vectors
            .iter()
            .find(|v| v.id == "V1_VALID_REBUILD_MATCH")
            .expect("V1 vector present");
        let prov = v1.provenance.as_ref().unwrap();
        let mut raw = hex::decode(&prov.cose_sign1_cbor_hex).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        let err = verify_cose_sign1_bytes(&raw, &prov.pub_key_hex, true).unwrap_err();
        assert!(err.contains("Ed25519 verify failed"), "unexpected error: {err}");
    }
}
