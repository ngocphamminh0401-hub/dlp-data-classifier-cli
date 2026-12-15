# %% [markdown]
# # Pha 15b — Áp guardrail Lớp 2 (Pha 13 §2.3) trên holdout, đo tác động
# 4 guardrail:
#   (1) matched_rule gating — escalation lên RESTRICTED chỉ tin khi matched_rule thuộc nhóm
#       bằng chứng mạnh.
#   (2) cap +1 bậc — LLM không được nhảy quá 1 mức so với engine.
#   (3) chặn CONFIDENTIAL→RESTRICTED thiếu bằng chứng — cần matched_rule mạnh VÀ engine tự
#       có tín hiệu tương ứng (special_category_signals/has_auth_secret), nếu không kẹp ở
#       CONFIDENTIAL.
#   (4) need_review=true → giữ nhãn engine, gắn cờ human_review (không tự đổi nhãn).
#
# Nguồn dữ liệu: pha12_l2_preds.jsonl (nhãn gốc, 1.487 file conf<0.95, KHÔNG gọi lại) +
# pha15_confres_preds.jsonl (matched_rule/need_review CHỈ cho 232 file
# engine=CONFIDENTIAL & llm=RESTRICTED — xem pha15_call_confres.py để biết vì sao chỉ cần
# đúng nhóm này). Không gọi LLM trong script này.

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
STRONG_RULES = {"auth_secret", "special_category", "legal_investigation", "ma_strategy"}

M = json.loads((OUT / "pha10_refit.json").read_text(encoding="utf-8"))
GA, G0A, KA = M["branch_A"]["gamma"], M["branch_A"]["gamma0"], M["branch_A"]["k"]
GB, B0B, KB, PLATT = M["branch_B"]["beta"], M["branch_B"]["beta0"], M["branch_B"]["k"], M["branch_B"]["platt"]
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
ALWAYS_SECRET = {"credit_card_001", "cvv_001", "otp_auth_001", "credentials_001", "fraud_investigation_001"}
T1 = 0.95


def phi(x, k):
    return 1.0 - np.exp(-np.asarray(x, float) / k)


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

# ── nạp cache nhãn gốc (1.487 file conf<0.95) ──
llm_label = {}
for l in (OUT / "pha12_l2_preds.jsonl").read_text(encoding="utf-8").splitlines():
    if l.strip():
        d = json.loads(l)
        if d.get("llm_label") in LVL_IDX:
            llm_label[d["file_id"]] = d["llm_label"]

# ── nạp cache matched_rule/need_review (232 file CONF->RES) ──
confres_p = OUT / "pha15_confres_preds.jsonl"
assert confres_p.exists(), "Chưa có pha2out/pha15_confres_preds.jsonl — chạy pha15_call_confres.py trước."
extra = {}
for l in confres_p.read_text(encoding="utf-8").splitlines():
    if l.strip():
        d = json.loads(l)
        extra[d["file_id"]] = d

ho["llm_label"] = ho.file_id.map(llm_label)
ho["li"] = ho.llm_label.map(LVL_IDX)
ho["matched_rule"] = ho.file_id.map(lambda f: extra.get(f, {}).get("matched_rule"))
ho["need_review"] = ho.file_id.map(lambda f: extra.get(f, {}).get("need_review", False))
ho["has_auth_secret_v"] = ho.get("has_auth_secret", pd.Series(False, index=ho.index)).fillna(False)

route = ho.conf < T1
n_confres = int(((ho.predicted_level == "CONFIDENTIAL") & (ho.llm_label == "RESTRICTED")).sum())
n_extra_have = int(ho.file_id.isin(extra.keys()).sum())
print(f"Holdout dùng được: {N} | route (conf<{T1}): {int(route.sum())} ({route.mean():.1%})")
print(f"File engine=CONFIDENTIAL & llm=RESTRICTED (holdout): {n_confres} | có matched_rule/need_review mới: {n_extra_have}")
assert n_extra_have >= n_confres, "Thiếu dữ liệu matched_rule cho một số file CONF->RES — không suy diễn, cần chạy lại pha15_call_confres.py."

gi = ho.gi.to_numpy()
pi = ho.pi.to_numpy()
li = ho.li.to_numpy()
route_np = route.to_numpy()
has_label = route_np & ~np.isnan(li)


def metrics(final, tag_review=None):
    acc = float((final == gi).mean())
    over = float((final > gi).mean())
    under = float((final < gi).mean())
    eu = pi < gi
    leak_recall = float((final[eu] >= gi[eu]).mean()) if eu.sum() else float("nan")
    by_level = {}
    for lvl_name, lvl_i in LVL_IDX.items():
        m = eu & (gi == lvl_i)
        if m.sum():
            by_level[lvl_name] = {"n": int(m.sum()), "leak_recall": float((final[m] >= gi[m]).mean())}
    out = dict(accuracy=acc, over=over, under=under, leak_recall_global=leak_recall,
               leak_recall_by_level=by_level, route_pct=float(route_np.mean()))
    if tag_review is not None:
        out["human_review_pct"] = float(tag_review.mean())
    return out


# ── Policy A: baseline escalate-only (không cap, không gate) — mốc so sánh, khớp Pha 12 ──
finalA = np.where(has_label, np.maximum(pi, np.nan_to_num(li, nan=-1)), pi)
finalA = np.where(has_label, np.maximum(pi, li), pi)

# ── Policy B: + cap +1 bậc (guardrail 2) ──
escB = np.where(has_label, np.maximum(pi, li), pi)
finalB = np.where(has_label, np.minimum(escB, pi + 1), escB)

# ── Policy C: + guardrail 1+3 (matched_rule + bằng chứng cho CONF->RES) + guardrail 4 (need_review) ──
is_confres = (pi == LVL_IDX["CONFIDENTIAL"]) & (li == LVL_IDX["RESTRICTED"]) & has_label
mr = ho.matched_rule.to_numpy()
nr = ho.need_review.to_numpy()
strong_rule = np.array([m in STRONG_RULES if isinstance(m, str) else False for m in mr])
engine_evidence = (ho.scs_nonempty.to_numpy()) | (ho.has_auth_secret_v.to_numpy())
gate_pass = strong_rule & engine_evidence
review_flag = is_confres & (nr == True)  # noqa: E712

finalC = finalB.copy().astype(float)
# guardrail (4): need_review=true -> giữ nhãn engine, không áp escalate/cap ở nhóm này
finalC = np.where(review_flag, pi.astype(float), finalC)
# guardrail (1)+(3): trong nhóm confres KHÔNG need_review, chỉ giữ RESTRICTED nếu gate_pass,
# ngược lại kẹp ở CONFIDENTIAL (không rơi xuống PUBLIC/INTERNAL)
block_confres = is_confres & (~review_flag) & (~gate_pass)
finalC = np.where(block_confres, float(LVL_IDX["CONFIDENTIAL"]), finalC)
finalC = finalC.astype(int)

metA = metrics(finalA)
metB = metrics(finalB)
metC = metrics(finalC, tag_review=review_flag)

print("\n" + "=" * 100)
print("SO SÁNH POLICY TRÊN HOLDOUT (route = conf < 0.95, KHÔNG đổi threshold)")
print("=" * 100)
rows = [
    ("A. baseline escalate-only (Pha 12 gốc)", metA),
    ("B. + cap +1 bậc (guardrail 2)", metB),
    ("C. + matched_rule gate + chặn CONF→RES yếu + need_review→human (guardrail 1+3+4)", metC),
]
for name, met in rows:
    extra_s = f"  need_review%={met.get('human_review_pct', 0):.1%}" if "human_review_pct" in met else ""
    print(f"\n[{name}]")
    print(f"  accuracy={met['accuracy']:.1%}  over={met['over']:.1%}  under={met['under']:.1%}  "
          f"route→L2={met['route_pct']:.1%}  leak_recall_global={met['leak_recall_global']:.2f}{extra_s}")
    print(f"  leak_recall theo mức: {json.dumps(met['leak_recall_by_level'], ensure_ascii=False)}")

# Đếm theo kết quả CUỐI (finalC) trong đúng nhóm is_confres — không chồng lấn,
# vì finalC đã áp priority: need_review trước, rồi mới gate bằng chứng.
n_review = int(review_flag.sum())
n_kept_restricted = int((is_confres & (finalC == LVL_IDX["RESTRICTED"])).sum())
n_block = int((is_confres & (finalC == LVL_IDX["CONFIDENTIAL"]) & ~review_flag).sum())
print(f"\nTrong {n_confres} file engine=CONFIDENTIAL & llm=RESTRICTED (không chồng lấn, tổng = {n_confres}):")
print(f"  qua gate, giữ RESTRICTED                                  : {n_kept_restricted}")
print(f"  need_review=true → giữ CONFIDENTIAL (engine), gắn cờ human : {n_review}")
print(f"  không need_review nhưng thiếu bằng chứng mạnh → kẹp CONFIDENTIAL : {n_block}")
assert n_kept_restricted + n_review + n_block == n_confres

out = {
    "t1": T1, "n_holdout": N, "n_confres_group": n_confres,
    "confres_breakdown": {"gate_pass_restricted": n_kept_restricted, "need_review_human": n_review,
                           "blocked_to_confidential": n_block},
    "policies": {name: {k: v for k, v in met.items()} for name, met in
                 [("A_baseline", metA), ("B_cap1", metB), ("C_full_guardrail", metC)]},
}
(OUT / "pha15_guardrail_result.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha15_guardrail_result.json")
