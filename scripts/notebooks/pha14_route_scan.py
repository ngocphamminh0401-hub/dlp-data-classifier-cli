# %% [markdown]
# # Pha 14 — Quét lại threshold routing trên HOLDOUT
# Mục tiêu: maximize accuracy subject to over-classification ≤ 12%.
# Theo dõi song song: leak-recall (toàn cục + theo mức) và % file route xuống Lớp 2.
#
# KHÔNG gọi lại LLM — dùng cache `pha12_l2_preds.jsonl` (full 1.487 file Lớp 2,
# tức toàn bộ quần thể `conf < 0.95`, T1 gốc của Pha 12). Vì cache chỉ phủ
# `conf < 0.95`, mọi T_DOWN quét ở đây phải ≤ 0.95 — nếu không đủ nhãn LLM
# cho phần mở rộng, script sẽ dừng và báo rõ (không suy diễn nhãn thiếu).

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
ALWAYS_SECRET = {"credit_card_001", "cvv_001", "otp_auth_001", "credentials_001", "fraud_investigation_001"}
T1_CACHE = 0.95  # ngưỡng gốc lúc sinh cache Pha 12 — trần trên cho T_DOWN quét ở đây
OVER_CAP = 0.12  # ràng buộc bài toán: over-classification ≤ 12%

M = json.loads((OUT / "pha10_refit.json").read_text(encoding="utf-8"))
GA, G0A, KA = M["branch_A"]["gamma"], M["branch_A"]["gamma0"], M["branch_A"]["k"]
GB, B0B, KB, PLATT = M["branch_B"]["beta"], M["branch_B"]["beta0"], M["branch_B"]["k"], M["branch_B"]["platt"]
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])


def phi(x, k):
    return 1.0 - np.exp(-np.asarray(x, float) / k)


# ── per-rule stats (train, cross-fit) — GIỐNG HỆT pha12 để conf tái lập đúng ──
tr = pd.read_json(OUT / "features_split.jsonl", lines=True)
tr["gi"] = tr.ground_truth_level.map(LVL_IDX)
tr["pi"] = tr.predicted_level.map(LVL_IDX)
trA = tr[(tr.split == "train") & tr.branch_a_applicable.fillna(False)].copy()
trA["dec"] = trA.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, np.ndarray)) else [])


def _prec(s):
    tot, ok = {}, {}
    for ids, gi, pi in zip(s.dec, s.gi, s.pi):
        for r in ids:
            tot[r] = tot.get(r, 0) + 1
            ok[r] = ok.get(r, 0) + int(gi <= pi)
    return {r: (ok[r] + (0.70 if r in FP_PRONE else 0.90) * 10) / (tot[r] + 10) for r in tot}


def _up(s):
    tot, u = {}, {}
    for ids, y in zip(s.matched_rule_ids, (s.gi > s.pi).astype(int)):
        for r in (ids if isinstance(ids, (list, np.ndarray)) else []):
            tot[r] = tot.get(r, 0) + 1
            u[r] = u.get(r, 0) + y
    return {r: (u[r] + 0.10 * 12) / (tot[r] + 12) for r in tot}


PREC, UP = _prec(trA), _up(trA)
prec = lambda r: PREC.get(r, 0.70 if r in FP_PRONE else 0.90)
up = lambda r: UP.get(r, 0.10)

# ── FileConfidence V-PHA10 trên toàn bộ holdout (giống pha12) ──
ho = tr[tr.split == "holdout"].copy().reset_index(drop=True)
ho["gi"] = ho.ground_truth_level.map(LVL_IDX)
ho["pi"] = ho.predicted_level.map(LVL_IDX)
ho["dec"] = ho.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, np.ndarray)) else [])
ho["mids"] = ho.matched_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, np.ndarray)) else [])
ho["scs_nonempty"] = ho.special_category_signals.apply(
    lambda v: isinstance(v, (list, np.ndarray)) and len(v) > 0)


def conf_row(r):
    dom, lvl = r.domain, int(r.pi)
    always = any(x in ALWAYS_SECRET for x in r.mids) or ("health_001" in r.mids and lvl == 3)
    branch_a = bool(r.branch_a_applicable) and len(r.dec) > 0
    err = (r.chunk_error_ratio or 0) > 0.30
    short = (r.file_effective_length or 0) < 200
    isA = branch_a or always or (r.match_count > 0 and lvl > 0 and not branch_a and not err)
    if isA:
        risk = 1 - min((prec(x) for x in r.dec), default=0.5) if r.dec else 0.30
        upv = max((up(x) for x in r.mids), default=0.10)
        z = G0A.get(dom, GA["const"])
        z += GA["risk"] * risk + GA["under_propensity"] * upv
        z += GA["numeric"] * phi(r.unstructured_numeric_hits or 0, KA["numeric"])
        z += GA["compound_near_miss"] * phi(r.compound_near_miss_score or 0, KA["cnm"])
        z += GA["escalation_near_miss"] * phi(r.escalation_near_miss_score or 0, KA["esc"])
        z += GA["validator_fail_ctx"] * phi(r.validator_fail_in_context_count or 0, KA["vfc"])
        z += GA["level_gate_A"] * phi(r.level_gate_downgrade_count or 0, KA["lgd"])
        z += GA["hr_probe_A"] * phi(r.hr_sensitive_lexicon_no_rule_count or 0, KA["hrp"])
        c = 1 / (1 + np.exp(-z))
        if lvl == 3 or always:
            c = max(c, 0.97)
        return c, "A"
    if err:
        return np.nan, "error"
    if short:
        return HIGH_DEFAULT, "short"
    numd = (r.unstructured_numeric_hits or 0) / max((r.file_effective_length or 0) / 1000, 1e-9)
    z = B0B.get(dom, GB["const"])
    z += GB["b_kw"] * phi(r.keyword_hit_no_match_primary_rules or 0, KB["kw"])
    z += GB["b_prox"] * phi(r.proximity_reject_count or 0, KB["prox"])
    z += GB["b_lgd"] * phi(r.level_gate_downgrade_count or 0, KB["lgd"])
    z += GB["b_numd"] * phi(numd, KB["numd"])
    z += GB["b_docctx"] * (1.0 if (r.doc_context_discount_count or 0) > 0 else 0.0)
    z += GB["b_hr"] * phi(r.hr_sensitive_lexicon_no_rule_count or 0, KB["hr"])
    c = 1 / (1 + np.exp(-z))
    lz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1 / (1 + np.exp(-(PLATT["a"] * lz + PLATT["b"]))), "B"


cb = ho.apply(conf_row, axis=1)
ho["conf"] = [x[0] for x in cb]
ho["branch"] = [x[1] for x in cb]
ho = ho[ho.branch != "error"].copy().reset_index(drop=True)
N = len(ho)
print(f"Holdout dùng được (không error): {N} file")

# ── nạp cache nhãn LLM (Pha 12, full 1.487 file conf<0.95) ──
llm_cache = {}
for l in (OUT / "pha12_l2_preds.jsonl").read_text(encoding="utf-8").splitlines():
    if l.strip():
        d = json.loads(l)
        if d.get("llm_label") in LVL_IDX:
            llm_cache[d["file_id"]] = LVL_IDX[d["llm_label"]]
ho["li"] = ho.file_id.map(llm_cache)
below95 = ho[ho.conf < T1_CACHE]
missing = below95[below95.li.isna()]
print(f"file conf<{T1_CACHE}: {len(below95)}  |  có nhãn LLM cache: {below95.li.notna().sum()}  |  thiếu: {len(missing)}")
if len(missing):
    print("⚠️  CẢNH BÁO: thiếu nhãn LLM cho một số file conf<0.95 — các file này giữ nguyên nhãn engine khi được route "
          "(coi như 'chưa xử lý'), KHÔNG suy diễn nhãn.")

gi = ho.gi.to_numpy()
pi = ho.pi.to_numpy()
conf = ho.conf.to_numpy()
li = ho.li.to_numpy()  # NaN nếu không có nhãn LLM
pred_le_internal = (pi <= LVL_IDX["INTERNAL"])
scs = ho.scs_nonempty.to_numpy()


def apply_policy(t, predicate, cap1):
    """predicate: 'v1' = conf<t (mọi file); 'routeA' = conf<t & (pred<=INTERNAL | scs)."""
    route = conf < t
    if predicate == "routeA":
        route = route & (pred_le_internal | scs)
    has_label = route & ~np.isnan(li)
    out = pi.copy().astype(float)
    llm_lv = np.where(has_label, li, np.nan)
    esc = np.where(has_label, np.maximum(pi, llm_lv), pi)  # escalate-only
    if cap1:
        esc = np.where(has_label, np.minimum(esc, pi + 1), esc)
    final = np.where(has_label, esc, pi)
    return route, final


def metrics(final, route):
    acc = float((final == gi).mean())
    over = float((final > gi).mean())
    under = float((final < gi).mean())
    route_pct = float(route.mean())
    # leak-recall toàn cục: trong số file engine-under (pi<gi), tỷ lệ được final>=gi
    eu = pi < gi
    leak_recall = float((final[eu] >= gi[eu]).mean()) if eu.sum() else float("nan")
    # leak-recall theo mức bỏ sót (engine đáng lẽ phải là mức X nhưng ra thấp hơn)
    by_level = {}
    for lvl_name, lvl_i in LVL_IDX.items():
        m = eu & (gi == lvl_i)
        if m.sum():
            by_level[lvl_name] = {"n": int(m.sum()), "leak_recall": float((final[m] >= gi[m]).mean())}
    return dict(accuracy=acc, over=over, under=under, route_pct=route_pct,
                leak_recall_global=leak_recall, leak_recall_by_level=by_level)


# %% ── quét lưới ──
GRID_T = [0.95, 0.93, 0.90, 0.87, 0.85, 0.82, 0.80, 0.78, 0.75, 0.72, 0.70,
          0.68, 0.65, 0.62, 0.60, 0.58, 0.55, 0.52, 0.50, 0.45, 0.40, 0.30,
          0.20, 0.10, 0.0]
rows = []
for predicate in ["v1", "routeA"]:
    for cap1 in [False, True]:
        for t in GRID_T:
            route, final = apply_policy(t, predicate, cap1)
            met = metrics(final, route)
            rows.append(dict(predicate=predicate, cap1=cap1, T_DOWN=t, **{
                "accuracy": met["accuracy"], "over": met["over"], "under": met["under"],
                "route_pct": met["route_pct"], "leak_recall_global": met["leak_recall_global"],
                "leak_recall_by_level": met["leak_recall_by_level"],
            }))

res = pd.DataFrame(rows)
res_flat = res.drop(columns=["leak_recall_by_level"])
print("\n" + "=" * 100)
print(f"QUÉT THRESHOLD TRÊN HOLDOUT (n={N}) — mục tiêu max(accuracy) s.t. over ≤ {OVER_CAP:.0%}")
print("=" * 100)
with pd.option_context("display.width", 140, "display.float_format", "{:.3f}".format):
    print(res_flat.to_string(index=False))

feasible = res[res.over <= OVER_CAP]
print(f"\nSố cấu hình thỏa over ≤ {OVER_CAP:.0%}: {len(feasible)}/{len(res)}")
if len(feasible):
    best = feasible.loc[feasible.accuracy.idxmax()]
    print("\n★ CẤU HÌNH TỐI ƯU (trong các cấu hình khả thi):")
    print(f"  predicate={best.predicate}  cap1={best.cap1}  T_DOWN={best.T_DOWN}")
    print(f"  accuracy={best.accuracy:.1%}  over={best.over:.1%}  under={best.under:.1%}  "
          f"route→L2={best.route_pct:.1%}  leak_recall_global={best.leak_recall_global:.2f}")
    print(f"  leak_recall theo mức: {json.dumps(best.leak_recall_by_level, ensure_ascii=False)}")
    verdict = "ĐẠT — có cấu hình router đơn thuần thỏa ràng buộc"
else:
    # cấu hình gần đạt nhất = over nhỏ nhất trong toàn bộ lưới đã quét; nếu vẫn > cap báo rõ không khả thi
    nearest = res.loc[res.over.idxmin()]
    print("\n✗ KHÔNG có cấu hình nào trong lưới đã quét thỏa over ≤ 12% chỉ bằng chọn threshold/predicate.")
    print(f"  Gần nhất: predicate={nearest.predicate} cap1={nearest.cap1} T_DOWN={nearest.T_DOWN} "
          f"→ over={nearest.over:.1%} (accuracy={nearest.accuracy:.1%}, leak_recall={nearest.leak_recall_global:.2f})")
    verdict = ("KHÔNG ĐẠT bằng routing đơn thuần — cần thêm cơ chế ngoài threshold "
               "(cổng RESTRICTED theo matched_rule, hoặc ensemble model Lớp 2 — xem Pha 13 §4.2-4.3)")
print(f"\nKẾT LUẬN: {verdict}")

out_json = {
    "over_cap": OVER_CAP,
    "t1_cache_ceiling": T1_CACHE,
    "n_holdout_usable": N,
    "n_missing_llm_label_below_t1": int(len(missing)),
    "grid": json.loads(res.to_json(orient="records")),
    "feasible_count": int(len(feasible)),
    "best": None if not len(feasible) else {
        "predicate": best.predicate, "cap1": bool(best.cap1), "T_DOWN": float(best.T_DOWN),
        "accuracy": float(best.accuracy), "over": float(best.over), "under": float(best.under),
        "route_pct": float(best.route_pct), "leak_recall_global": float(best.leak_recall_global),
        "leak_recall_by_level": best.leak_recall_by_level,
    },
    "verdict": verdict,
}
(OUT / "pha14_route_scan.json").write_text(json.dumps(out_json, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha14_route_scan.json")
