# tmif-profile-audit

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18211/badge)](https://www.bestpractices.dev/en/projects/18211)

Independent dual-draft formal verification, RFC 8610 CDDL conformance, and deterministic `COSE_Sign1` / CBOR test suite for:
- `draft-laurie-scitt-tmif-profile-00`
- `draft-laurie-rats-tmif-00`

Cross-checked against upstream `draft-ietf-rats-corim-12` and `draft-ietf-rats-ear-07`. All artifacts are self-contained and verified locally with Python 3 (Z3 SMT + strict CBOR/Ed25519) and safe Rust (`#![forbid(unsafe_code)]`, `cddl v0.9.5`, `ed25519-compact`).

---

## Part A: Merge-Ready Mechanical RFC 8610 CDDL & Upstream Registry Fixes

1. **RFC 8610 Appendix B `memberkey` Syntax**:
   - RFC 8610 Appendix B defines:
     `memberkey = type1 S ["^" S] "=>" / bareword S ":" / value S ":"`
   - Map keys written as `&(field: N): type` or `JC<...>: type` are `type2` group-to-choice/generic expressions and require `=>`. Under permissive parsers such as Rust `cddl v0.9.5`, `:` silently degrades map entries into keyless AST nodes (`member_key: None`: `0` keyed / `24` keyless in `scitt-artifact-provenance` `-00` vs `12` keyed / `0` keyless in patched `-01`).
   - Patched `-01` schemas also disambiguate the colliding `channel-binding-claim` rule (`scitt-channel-binding-claim` vs `rats-channel-binding-claim`) and add standalone `$$*-extension //= ()` stubs so both schemas parse combined under strict RFC 8610.

2. **Upstream `draft-ietf-rats-corim-12` & `draft-ietf-rats-ear-07` Alignment**:
   - **CoRIM Registry Name (`rats-tmif-00` §7.2 vs `corim-12` §11.9)**: `rats-tmif-00` requests `tmif-claims (TBD1)` in `"CoRIM Measurement Values Map"`, whereas `draft-ietf-rats-corim-12` §11.9 titles that registry `"CoMID Measurement Values Map"`.
   - **EAR Registry & Dual JSON/CBOR Keys (`rats-tmif-00` §4.3, §7.2 vs `ear-07` §4.5, §9.1)**: `draft-ietf-rats-ear-07` §9.1 registers EAR claims in `[IANA.jwt]` and `[IANA.cwt]` (no `"EAR Appraisal Extension registry"` exists), and §4.5 Figure 7 defines dual-format extension keys via `eat.JC` (e.g., `eat.JC<"ear_teep_claims", 65000>` with `eat.JC<J, C> = eat.JSON-ONLY<J> / eat.CBOR-ONLY<C>`). Defining `ear-tmif-appraisal: -70002` as integer-only breaks `ear+jwt` JSON serialization.
   - **`application/tmif+json` Unserializability (`rats-tmif-00` §7.1, §4.2)**: Confirming and extending Laurie Scheepers's GRASP report on `transparency-vector-map` and `mitigation-claim-map`, `governance-claim-map` also has integer-only CBOR keys (`1..4`), making `application/tmif+json` unserializable under RFC 8259 without `eat.JC`-style labels across all child maps; additionally `JC<T, I> = T / I` without `JSON-ONLY`/`CBOR-ONLY` allows mixed text+int keys in the same CBOR map.

Artifacts:
- Verbatim `-00` extractions: `cddl/scitt_tmif_00_verbatim.cddl`, `cddl/rats_tmif_00_verbatim.cddl`
- Patched RFC 8610-valid `-01` schemas: `cddl/scitt_tmif_01_rfc8610.cddl`, `cddl/rats_tmif_01_rfc8610.cddl`
- Unified diffs: `cddl/scitt_tmif_cddl.patch`, `cddl/rats_tmif_cddl.patch`
- Machine-readable cross-draft & upstream mapping table: `cddl/dual_draft_mapping_table.json`

---

## Part B: Semantic, Wire-Type & Cross-Draft Findings (`V1`–`V9`, Z3 `T1`–`T6`)

1. **`match-confirmed: true` vs Multi-Algorithm Digest Consistency (`scitt-tmif-profile-00` §3.3, §4.1(2))**:
   - Vectors: `V1_VALID_REBUILD_MATCH`, `V2_SELF_CONTRADICTORY_MATCH_CONFIRMED` | Z3: `T3_multidigest_rebuild_consistency`
   - A signed `scitt-independent-rebuild` with `match-confirmed: true` and contradicting `reproduced-digests` (or cherry-picking one hash algorithm while contradicting another) passes `-00` structural checks.

2. **Cross-Draft `SCITT <-> RATS` Seam (`scitt-tmif-profile-00` §3.5/§6 vs `rats-tmif-00` §4.1.2/§6.3)**:
   - Vectors: `V3_CROSS_DRAFT_ROLE_AND_RECEIPT_DRIFT`, `V6_CROSS_DRAFT_ENUM_ROUNDTRIP`
   - `rats-tmif-00` encodes `supply-chain-receipts` as `bstr .cbor any` without binding to `provenance-statement-cti`, defines `untrusted-host: 5` absent from SCITT roles, and mandates rollback rejection via `sequence_number` / `supersedes` while SCITT leaves `supersedes-cti` checks Optional.

3. **`witnessed_log` Quorum Intersection & Epoch Rollover (`scitt-tmif-profile-00` §4.2, §7.1)**:
   - Vector: `V4_SPLIT_VIEW_2_OF_4_ZERO_EQUIVOCATION` | Z3: `T2_witness_quorum_and_epoch_rotation`
   - `k-of-n` witness counting without `2k - n > f` admits `2-of-4` split-view with `0` equivocating witnesses; even with `2k - n > f` in one epoch (`n=4, k=3, f=0`), unpinned witness-set rotation of `r=2` witnesses drops cross-epoch honest intersection to `0`.

4. **Hotfix `CWT sub` Lineage, `iss`/`sub` Continuity & DAG Acyclicity (`scitt-tmif-profile-00` §3.1, §4.1(3), §5)**:
   - Vector: `V5_HOTFIX_CONTENT_SUB_AND_UNAUTH_ISS` | Z3: `T4_supersession_dag_and_lineage`
   - Mutable hotfixes require a stable logical URN in `CWT sub` rather than content-addressed binary digests, and consumers MUST enforce `iss` authorization, `sub` continuity, monotonic `iat`, and fork/cycle rejection.

5. **Hash Algorithm Registry Collision & Timestamp Wire-Type Drift (`scitt-tmif-profile-00` §3.2/§3.4 vs `rats-tmif-00` §4.2)**:
   - Vector: `V7_CROSS_DRAFT_ALG_AND_DIGEST_COLLISION` | Z3: `T6_digest_registry_collision_and_rollback`
   - SCITT `hash-entry` uses COSE Hash Algorithm IDs (`-16 = SHA-256`) and `val: bstr`, whereas RATS `digest-entry` mixes `"COSE / Named Hash Algorithm ID"` (where Named Info `1 = sha-256` collides with COSE `1 = A128GCM`) and `val: bstr / tstr` with no canonical encoding, breaking `supersedes` digest matching across drafts. `scitt` uses `uint` epoch timestamps (`valid-until`) while `rats` uses unconstrained `time-rfc3339 = tstr`.

6. **Foundational TCB Opacity Bypass & `total_tcb_node_count` Optionality (`rats-tmif-00` §4.1.2, §4.2, §5.1(3), §5.2)**:
   - Vector: `V8_OPACITY_BYPASS_AND_TCB_COUNT_DRIFT` | Z3: `T5_tcb_graph_completeness_and_opacity`
   - Because `component-role-type` ends in `/ tstr` and `total_tcb_node_count` is optional (`?`) while `tmif-component-node.submodules` is recursive, a Claimant can emit `"foundational_tcb"` (`artifact-visibility = 0`) and omit `total_tcb_node_count` to hide unattested recursive submodules from naive Verifiers.

7. **Table 1 Tier Non-Monotonicity (`rats-tmif-00` §3.2 Table 1)**:
   - Vector: `V9_EAR_JWT_KEY_AND_DERIVED_TIER_L5_BYPASS` | Z3: `T1_table1_tier_monotonicity`
   - Exhaustive Z3 analysis over the 5D vector domain proves 2 grid points—including `(log=2, vis=3 [public_binary], timing=2 [embargoed_retrospective], repro=3 [deterministic_replay], rigor=4 [formal_impl_proof])`—satisfy `L4 (Record Layer)` and `L5 (code 6)` while failing `L3 (public_source)` and `pre_deployment`.

---

## Part C: Non-Goals (`-01` Churn Immunity)

This suite excludes areas already under active revision for `-01`:
- `record-replay-map` leaf-input framing and tree ordering
- Salted `embargo-until` / `precommitted-source-digest` opening mechanics
- SCRAPI network transport and RFC 9942 Merkle proof formats (for `V3` and `V6`, `application/scitt-receipt+cbor` uses a synthetic test-log `COSE_Sign1` fixture strictly to isolate CTI and statement-digest binding).

---

## Part D: One-Command Reproduction

Prerequisites: Python 3.11+ (`python3 -m pip install cryptography z3-solver pytest ruff`) and Rust (`cargo`; optional `cargo-audit`).

```bash
# 1. Verify conformance bundle integrity
shasum -a 256 -c vectors/SHA256SUMS

# 2. Formal Z3 SMT proofs (6/6: -00 SAT vs -01 UNSAT)
python3 formal/z3_tmif_invariants.py

# 3. Strict Python CBOR / Ed25519 COSE_Sign1 verifier (18/18 assertions)
python3 python/verify_tmif_vectors.py

# 4. Full Python unit & negative regression test suite
pytest -q python/test_tmif_audit.py

# 5. Safe Rust RFC 8610 CDDL parser + CBOR validator + Ed25519 COSE_Sign1 verifier
cd rust && cargo test && cargo run --release
# Optional: cargo audit
```
