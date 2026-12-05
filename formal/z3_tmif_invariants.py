#!/usr/bin/env python3
"""Formal Z3 SMT proofs for TMIF dual-draft invariants (-00 SAT counterexamples vs -01 UNSAT)."""

import sys
import time

import z3


def prove_t1_table1_tier_monotonicity() -> dict:
    """T1: RATS Section 3.2 Table 1 tier non-monotonicity across the 5D transparency vector."""
    log_a, vis, timing, repro, rigor = z3.Ints("log_a vis timing repro rigor")

    domain = z3.And(
        log_a >= 0, log_a <= 2,
        vis >= 0, vis <= 4,
        timing >= 0, timing <= 3,
        repro >= 0, repro <= 3,
        rigor >= 0, rigor <= 4,
    )

    l1a = z3.And(log_a >= 1, vis >= 1)
    l1b = z3.And(log_a == 2, vis >= 1)
    l2 = z3.And(l1b, z3.Or(vis >= 3, z3.And(vis == 2, rigor >= 2)))
    l3 = z3.And(l1b, vis == 4, timing >= 2)
    l4_build = z3.And(l3, timing == 3, repro == 2)
    l4_record = z3.And(l1b, vis >= 3, timing >= 2, repro == 3)
    l5_combined = z3.And(z3.Or(l4_build, l4_record), rigor >= 4)

    # -00: L5 (code 6) can hold while L3 (public_source) is FALSE
    s0 = z3.Solver()
    s0.add(domain)
    s0.add(l5_combined, z3.Not(l3))
    res_00 = s0.check()
    assert res_00 == z3.sat, f"Expected SAT on -00 Table 1 non-monotonicity, got {res_00}"
    ce = s0.model()

    # Count all non-monotonic points in the 5D grid where L5 holds without L3
    cnt_solver = z3.Solver()
    cnt_solver.add(domain, l5_combined, z3.Not(l3))
    non_mono_count = 0
    while cnt_solver.check() == z3.sat:
        m = cnt_solver.model()
        non_mono_count += 1
        cnt_solver.add(
            z3.Or(
                log_a != m[log_a],
                vis != m[vis],
                timing != m[timing],
                repro != m[repro],
                rigor != m[rigor],
            )
        )

    # -01: Separate build ladder (L5_build := L4_build & rigor == 4) guarantees strict monotonicity
    l5_build = z3.And(l4_build, rigor == 4)
    tier_build = z3.If(
        l5_build,
        6,
        z3.If(
            l4_build,
            5,
            z3.If(l3, 4, z3.If(l2, 3, z3.If(l1b, 2, z3.If(l1a, 1, 0)))),
        ),
    )
    s1 = z3.Solver()
    s1.add(domain)
    s1.add(
        z3.Or(
            z3.And(tier_build >= 4, z3.Not(l3)),
            z3.And(tier_build >= 5, z3.Not(l4_build)),
            z3.And(tier_build >= 6, z3.Not(l3)),
        )
    )
    res_01 = s1.check()
    assert res_01 == z3.unsat, f"Expected UNSAT on -01 build ladder monotonicity, got {res_01}"

    return {
        "name": "T1_table1_tier_monotonicity",
        "draft_00": str(res_00),
        "draft_01": str(res_01),
        "counterexample": (
            f"non_monotonic_grid_points={non_mono_count}, sample=("
            f"log={ce[log_a]}, vis={ce[vis]}, timing={ce[timing]}, "
            f"repro={ce[repro]}, rigor={ce[rigor]}) satisfies L5=6 while L3=false"
        ),
    }


def prove_t2_witness_quorum_and_epoch_rotation() -> dict:
    """T2: Witness quorum intersection (2k - n > f) + cross-epoch witness rotation split-view."""
    # Part A (-00): concrete n=4, k=2, f=0 split-view with 0 equivocators
    w_q1 = [z3.Bool(f"q1_w{i}") for i in range(4)]
    w_q2 = [z3.Bool(f"q2_w{i}") for i in range(4)]
    w_byz = [z3.Bool(f"byz_w{i}") for i in range(4)]

    s0 = z3.Solver()
    s0.add(z3.Sum([z3.If(w, 1, 0) for w in w_q1]) >= 2)
    s0.add(z3.Sum([z3.If(w, 1, 0) for w in w_q2]) >= 2)
    s0.add(z3.Sum([z3.If(b, 1, 0) for b in w_byz]) == 0)
    for i in range(4):
        s0.add(z3.Implies(z3.And(w_q1[i], w_q2[i]), w_byz[i]))
    res_00 = s0.check()
    assert res_00 == z3.sat, f"Expected SAT on -00 2-of-4, got {res_00}"
    ce = s0.model()
    q1_set = [i for i in range(4) if z3.is_true(ce[w_q1[i]])]
    q2_set = [i for i in range(4) if z3.is_true(ce[w_q2[i]])]

    # Part B (-00 cross-epoch): E1={0,1,2,3}, E2={2,3,4,5} (r=2 rotated witnesses), k=3, f=0.
    # Single-epoch 2k-n=2>0 holds in both epochs, yet Q1 \subseteq E1 and Q2 \subseteq E2 can be disjoint!
    e1_q1 = [z3.Bool(f"e1_q1_{i}") for i in range(6)]
    e2_q2 = [z3.Bool(f"e2_q2_{i}") for i in range(6)]
    rot_byz = [z3.Bool(f"rot_byz_{i}") for i in range(6)]
    s0_rot = z3.Solver()
    s0_rot.add(z3.Not(e1_q1[4]), z3.Not(e1_q1[5]))  # Q1 \subseteq E1
    s0_rot.add(z3.Not(e2_q2[0]), z3.Not(e2_q2[1]))  # Q2 \subseteq E2
    s0_rot.add(z3.Sum([z3.If(w, 1, 0) for w in e1_q1]) >= 3)
    s0_rot.add(z3.Sum([z3.If(w, 1, 0) for w in e2_q2]) >= 3)
    s0_rot.add(z3.Sum([z3.If(b, 1, 0) for b in rot_byz]) == 0)
    for i in range(6):
        s0_rot.add(z3.Implies(z3.And(e1_q1[i], e2_q2[i]), rot_byz[i]))
    assert s0_rot.check() == z3.sat, "Expected SAT on unpinned cross-epoch split-view"

    # -01 general theorem:
    # (1) Single-epoch intersection: 2k - n > f => |Q1 \cap Q2| > f (UNSAT to avoid honest witness)
    # (2) Pinned epoch-transition over E1 -> E2: mandatory transition checkpoint Q_trans \subseteq E1
    #     with |Q_trans| >= k forces |Q1 \cap Q_trans| >= 2 > f=1 (UNSAT to diverge without >=2 Byz).
    n, k, f = z3.Ints("n k f")
    q1_sz, q2_sz, inter_sz, union_sz, byz_sz = z3.Ints("q1_sz q2_sz inter_sz union_sz byz_sz")
    s1 = z3.Solver()
    s1.add(n >= 1, f >= 0, k > f, k <= n, 2 * k - n > f)
    s1.add(q1_sz >= k, q2_sz >= k, q1_sz <= n, q2_sz <= n)
    s1.add(union_sz <= n, union_sz == q1_sz + q2_sz - inter_sz, inter_sz >= 0)
    s1.add(byz_sz <= f, inter_sz <= byz_sz)
    res_01 = s1.check()
    assert res_01 == z3.unsat, f"Expected UNSAT on -01 quorum intersection, got {res_01}"

    q_trans = [z3.Bool(f"qt_{i}") for i in range(6)]
    s1_trans = z3.Solver()
    s1_trans.add(z3.Not(e1_q1[4]), z3.Not(e1_q1[5]))
    s1_trans.add(z3.Not(q_trans[4]), z3.Not(q_trans[5]))  # Q_trans \subseteq E1
    s1_trans.add(z3.Sum([z3.If(w, 1, 0) for w in e1_q1]) >= 3)
    s1_trans.add(z3.Sum([z3.If(w, 1, 0) for w in q_trans]) >= 3)
    s1_trans.add(z3.Sum([z3.If(b, 1, 0) for b in rot_byz]) <= 1)  # f=1 Byzantine (< 2k-n=2)
    for i in range(6):
        s1_trans.add(z3.Implies(z3.And(e1_q1[i], q_trans[i]), rot_byz[i]))
    assert s1_trans.check() == z3.unsat, "Expected UNSAT on -01 pinned epoch transition"

    return {
        "name": "T2_witness_quorum_and_epoch_rotation",
        "draft_00": str(res_00),
        "draft_01": str(res_01),
        "counterexample": (
            f"n=4,k=2,f=0 -> Q1={q1_set}, Q2={q2_set} (0 equivocators); "
            f"unpinned rotation n=4,k=3,r=2 also yields inter=0"
        ),
    }


def prove_t3_multidigest_rebuild_consistency() -> dict:
    """T3: Multi-algorithm digest set consistency (match-confirmed == true vs cherry-picking)."""
    # Model 2-algorithm provenance & rebuild digest slots: (sha256, sha384)
    p_256, p_384 = z3.Ints("p_256 p_384")
    r_256, r_384 = z3.Ints("r_256 r_384")
    r_has_384 = z3.Bool("r_has_384")
    match_confirmed = z3.Bool("match_confirmed")
    promoted = z3.Bool("promoted")

    # -00: promotes whenever match_confirmed == True, even if sha256 matches and sha384 contradicts
    s0 = z3.Solver()
    s0.add(p_256 == 111, p_384 == 222)
    s0.add(r_256 == 111, r_has_384 == True, r_384 == 999)
    s0.add(match_confirmed == True)
    s0.add(promoted == match_confirmed)
    s0.add(promoted, z3.Or(r_256 != p_256, z3.And(r_has_384, r_384 != p_384)))
    res_00 = s0.check()
    assert res_00 == z3.sat
    ce = s0.model()

    # -01: Promotion requires match_confirmed AND all published provenance algorithms match
    #      AND no conflicting digest in any algorithm present in reproduced-digests.
    s1 = z3.Solver()
    full_alg_match = z3.And(r_256 == p_256, r_has_384, r_384 == p_384)
    s1.add(promoted == z3.And(match_confirmed, full_alg_match))
    # Try to violate either algorithm while promoted == True
    s1.add(promoted, z3.Or(r_256 != p_256, z3.Not(r_has_384), r_384 != p_384))
    res_01 = s1.check()
    assert res_01 == z3.unsat

    return {
        "name": "T3_multidigest_rebuild_consistency",
        "draft_00": str(res_00),
        "draft_01": str(res_01),
        "counterexample": (
            f"sha256={ce[p_256]}=={ce[r_256]} matched while sha384={ce[p_384]}!={ce[r_384]} "
            f"still promoted under match_confirmed={ce[match_confirmed]}"
        ),
    }


def prove_t4_supersession_dag_and_lineage() -> dict:
    """T4: Supersession DAG acyclicity, fork ambiguity, hotfix URN sub, and iss continuity."""
    # 3 statements {0, 1, 2} with issuer, subject, issuance time iat, predecessor index (-1 = none)
    iss = [z3.Int(f"iss_{i}") for i in range(3)]
    sub = [z3.Int(f"sub_{i}") for i in range(3)]
    iat = [z3.Int(f"iat_{i}") for i in range(3)]
    pred = [z3.Int(f"pred_{i}") for i in range(3)]
    digest = [z3.Int(f"dig_{i}") for i in range(3)]
    h_fn = z3.Function("H_dig", z3.IntSort(), z3.IntSort())

    # -00: Optional continuity + content-addressed sub permits cycle (0->1->0) OR fork (1->0, 2->0) OR rogue iss
    s0 = z3.Solver()
    s0.add(digest[0] != digest[1])
    s0.add(z3.Implies(digest[0] != digest[1], h_fn(digest[0]) != h_fn(digest[1])))
    s0.add(sub[0] == h_fn(digest[0]), sub[1] == h_fn(digest[1]))
    s0.add(iss[0] == 10, iss[1] == 99, iss[2] == 10)  # rogue iss on stmt 1
    s0.add(pred[0] == -1, pred[1] == 0, pred[2] == 0)  # fork: both 1 and 2 supersede 0!
    s0.add(z3.Or(sub[1] != sub[0], iss[1] != iss[0], z3.And(pred[1] == 0, pred[2] == 0)))
    res_00 = s0.check()
    assert res_00 == z3.sat
    ce = s0.model()

    # -01: Enforce (a) stable logical URN sub across supersession, (b) iss continuity,
    #      (c) strict monotonic timestamps iat[i] > iat[pred[i]] (implies DAG acyclicity),
    #      (d) unique successor per predecessor (prevents silent fork ambiguity).
    s1 = z3.Solver()
    for i in range(3):
        s1.add(pred[i] >= -1, pred[i] < 3, pred[i] != i)
        for j in range(3):
            s1.add(
                z3.Implies(
                    pred[i] == j,
                    z3.And(sub[i] == sub[j], iss[i] == iss[j], iat[i] > iat[j]),
                )
            )
    # Unique successor per predecessor
    for i in range(3):
        for k in range(i + 1, 3):
            s1.add(z3.Implies(z3.And(pred[i] >= 0, pred[i] == pred[k]), False))

    # Try to construct a 2-cycle (pred[0]==1 & pred[1]==0), fork, cross-iss, or sub-drift
    s1.add(
        z3.Or(
            z3.And(pred[0] == 1, pred[1] == 0),
            z3.And(pred[1] == 0, pred[2] == 0),
            z3.And(pred[1] == 0, iss[1] != iss[0]),
            z3.And(pred[1] == 0, sub[1] != sub[0]),
        )
    )
    res_01 = s1.check()
    assert res_01 == z3.unsat

    return {
        "name": "T4_supersession_dag_and_lineage",
        "draft_00": str(res_00),
        "draft_01": str(res_01),
        "counterexample": (
            f"fork(pred[1]={ce[pred[1]]}, pred[2]={ce[pred[2]]}), "
            f"rogue_iss={ce[iss[1]]}!={ce[iss[0]]}, sub_drift={ce[sub[1]]}!={ce[sub[0]]}"
        ),
    }


def prove_t5_tcb_graph_completeness_and_opacity() -> dict:
    """T5: Recursive TCB completeness, string-aliased foundational_tcb opacity, and receipt binding."""
    # Roles: 1=foundational_tcb(int), 2=guardrail, 3=app, 5=untrusted_host, 99=string "foundational_tcb"
    role = [z3.Int(f"role_{i}") for i in range(3)]
    vis = [z3.Int(f"vis_{i}") for i in range(3)]
    is_top = [z3.Bool(f"top_{i}") for i in range(3)]
    attested = [z3.Bool(f"att_{i}") for i in range(3)]
    declared_tcb_count_present = z3.Bool("decl_present")
    declared_tcb_count = z3.Int("decl_count")

    # -00 naive verifier: checks only role==1 (misses 99="foundational_tcb") & counts only top-level when decl omitted
    naive_ftcb_transparent = z3.And(
        *[z3.Implies(role[i] == 1, vis[i] >= 1) for i in range(3)]
    )
    naive_top_count = z3.Sum([z3.If(is_top[i], 1, 0) for i in range(3)])
    naive_attested_top = z3.Sum([z3.If(z3.And(is_top[i], attested[i]), 1, 0) for i in range(3)])
    naive_all_attested = z3.And(z3.Not(declared_tcb_count_present), naive_attested_top == naive_top_count)

    s0 = z3.Solver()
    s0.add(declared_tcb_count_present == False)
    s0.add(role[0] == 99, vis[0] == 0, is_top[0] == True, attested[0] == True)  # opaque string-aliased ftcb!
    s0.add(role[1] == 5, vis[1] == 0, is_top[1] == True, attested[1] == True)   # untrusted-host
    s0.add(role[2] == 3, vis[2] == 0, is_top[2] == False, attested[2] == False) # hidden unattested submodule!
    s0.add(naive_ftcb_transparent, naive_all_attested)
    res_00 = s0.check()
    assert res_00 == z3.sat
    ce = s0.model()

    # -01 strict verifier: canonicalizes string role -> int (99 -> 1), enforces mandatory declared_tcb_count,
    #     and traverses all recursive TCB nodes (excluding untrusted-host=5).
    is_ftcb = [z3.Or(role[i] == 1, role[i] == 99) for i in range(3)]
    is_tcb_node = [role[i] != 5 for i in range(3)]
    strict_ftcb_transparent = z3.And(*[z3.Implies(is_ftcb[i], vis[i] >= 1) for i in range(3)])
    actual_tcb_count = z3.Sum([z3.If(is_tcb_node[i], 1, 0) for i in range(3)])
    attested_tcb_count = z3.Sum([z3.If(z3.And(is_tcb_node[i], attested[i]), 1, 0) for i in range(3)])
    strict_all_attested = z3.And(
        declared_tcb_count_present,
        declared_tcb_count == actual_tcb_count,
        attested_tcb_count == actual_tcb_count,
    )

    s1 = z3.Solver()
    s1.add(strict_ftcb_transparent, strict_all_attested)
    # Try to pass strict checks when an opaque foundational_tcb OR unattested TCB submodule exists
    s1.add(
        z3.Or(
            z3.And(is_ftcb[0], vis[0] == 0),
            z3.And(is_tcb_node[2], z3.Not(attested[2])),
            z3.Not(declared_tcb_count_present),
        )
    )
    res_01 = s1.check()
    assert res_01 == z3.unsat

    return {
        "name": "T5_tcb_graph_completeness_and_opacity",
        "draft_00": str(res_00),
        "draft_01": str(res_01),
        "counterexample": (
            f"role[0]={ce[role[0]]} (vis={ce[vis[0]]}) bypassed role==1 check while "
            f"submodule attested[2]={ce[attested[2]]} bypassed top-level count"
        ),
    }


def prove_t6_digest_registry_collision_and_rollback() -> dict:
    """T6: COSE (-16) vs Named-Info (1) algorithm collision & wire format rollback bypass."""
    # Registries: 0=COSE (-16 -> SHA256, 1 -> A128GCM), 1=NAMED_INFO (1 -> SHA256)
    # Wire encodings: 0=bstr, 1=hex_tstr
    alg_new, reg_new, fmt_new = z3.Ints("alg_new reg_new fmt_new")
    alg_old, reg_old, fmt_old = z3.Ints("alg_old reg_old fmt_old")
    raw_sha256_equal = z3.Bool("raw_sha256_equal")

    # Canonicalizer maps (reg, alg) -> canonical_hash_id (100 = SHA-256, -1 = invalid/cipher)
    def canon_alg(reg: z3.ArithRef, alg: z3.ArithRef) -> z3.ArithRef:
        return z3.If(
            z3.Or(z3.And(reg == 0, alg == -16), z3.And(reg == 1, alg == 1)),
            100,
            -1,
        )

    # -00 naive supersedes lookup compares raw (alg, fmt) tuple without canonicalization
    s0 = z3.Solver()
    s0.add(reg_old == 0, alg_old == -16, fmt_old == 0)  # SCITT COSE bstr
    s0.add(reg_new == 1, alg_new == 1, fmt_new == 1)    # RATS Named-Info hex tstr
    s0.add(raw_sha256_equal == True)
    s0.add(canon_alg(reg_old, alg_old) == 100, canon_alg(reg_new, alg_new) == 100)
    naive_match = z3.And(alg_new == alg_old, fmt_new == fmt_old, raw_sha256_equal)
    s0.add(z3.Not(naive_match))
    res_00 = s0.check()
    assert res_00 == z3.sat
    ce = s0.model()

    # -01 strict supersedes comparison normalizes to canonical (COSE alg, raw bytes)
    s1 = z3.Solver()
    s1.add(canon_alg(reg_old, alg_old) == 100, canon_alg(reg_new, alg_new) == 100)
    s1.add(raw_sha256_equal == True)
    strict_match = z3.And(canon_alg(reg_new, alg_new) == canon_alg(reg_old, alg_old), raw_sha256_equal)
    s1.add(z3.Not(strict_match))
    res_01 = s1.check()
    assert res_01 == z3.unsat

    return {
        "name": "T6_digest_registry_collision_and_rollback",
        "draft_00": str(res_00),
        "draft_01": str(res_01),
        "counterexample": (
            f"COSE(alg={ce[alg_old]},fmt=bstr) vs NamedInfo(alg={ce[alg_new]},fmt=hex_tstr) "
            f"missed identical SHA-256 supersedes link"
        ),
    }


def main() -> int:
    t0 = time.time()
    results = [
        prove_t1_table1_tier_monotonicity(),
        prove_t2_witness_quorum_and_epoch_rotation(),
        prove_t3_multidigest_rebuild_consistency(),
        prove_t4_supersession_dag_and_lineage(),
        prove_t5_tcb_graph_completeness_and_opacity(),
        prove_t6_digest_registry_collision_and_rollback(),
    ]
    elapsed = round(time.time() - t0, 3)
    print(f"=== TMIF Z3 SMT Invariant Proofs ({len(results)}/6 PASS in {elapsed}s) ===")
    for r in results:
        print(f"  [{r['name']}] -00={r['draft_00']} | -01={r['draft_01']} | CE: {r['counterexample']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
