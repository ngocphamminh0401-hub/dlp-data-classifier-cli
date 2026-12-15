# %% [markdown]
# # Pha 16 — Định tuyến Lớp 2 theo TÍN HIỆU ĐÁNG NGỜ (thay ngưỡng conf thô)
#
# Câu hỏi: thay vì route mọi file `conf < T` xuống Lớp 2 (Pha 12-15), chỉ route
# file có ÍT NHẤT MỘT tín hiệu đáng ngờ near-miss cụ thể (match_count=0;
# pred≤INTERNAL nhưng special_category_signals≠∅; hr_sensitive_lexicon_no_rule;
# escalation_near_miss; compound_near_miss; validator_fail_in_context;
# always_secret_lexicon_hit_no_rule; identifier_volume_near_gate) — biến Lớp 2
# thành lớp xử lý rủi ro thay vì xử lý mọi file confidence thấp.
#
# 2026-09-15 rescan: `pha2out/features_split.jsonl` đã được sinh lại (chạy
# `pha2_collect.go` + `pha2_split.go`) sau khi engine thêm 2 counter Lối B
# `always_secret_lexicon_hit_no_rule` / `identifier_volume_near_gate` — nay có
# đủ 8 tín hiệu (đã xác nhận collect_report.md/split_report.md khớp số liệu
# Pha 2 gốc, classification không đổi).
#
# KHÔNG gọi lại LLM — dùng lại cache `pha12_l2_preds.jsonl` (nhãn LLM cho toàn
# bộ 1.487 file `conf<0.95`, T1 gốc Pha 12). Route nào vượt ra ngoài tập này
# (vd tín hiệu fire nhưng conf≥0.95) sẽ được báo "thiếu nhãn", KHÔNG suy diễn.
# KHÔNG đụng internal/engine/, rules/, pha10_refit.json.

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
ALWAYS_SECRET = {"credit_card_001", "cvv_001", "otp_auth_001", "credentials_001", "fraud_investigation_001"}
T1_CACHE = 0.95  # trần cache LLM Pha 12

M = json.loads((OUT / "pha10_refit.json").read_text(encoding="utf-8"))
GA, G0A, KA = M["branch_A"]["gamma"], M["branch_A"]["gamma0"], M["branch_A"]["k"]
GB, B0B, KB, PLATT = M["branch_B"]["beta"], M["branch_B"]["beta0"], M["branch_B"]["k"], M["branch_B"]["platt"]
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])


def phi(x, k):
    return 1.0 - np.exp(-np.asarray(x, float) / k)


# ── per-rule stats (train, cross-fit) — GIỐNG HỆT pha12/pha14 để conf tái lập đúng ──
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

# ── kiểm tra tồn tại 2 counter Lối B mới nhất (always_secret / identifier_volume) ──
missing_cols = [c for c in ("always_secret_lexicon_hit_no_rule", "identifier_volume_near_gate") if c not in tr.columns]
if missing_cols:
    print(f"⚠️  Cột KHÔNG có trong features_split.jsonl (cần rescan Pha 2 để đo): {missing_cols}")
else:
    print("✅ Đủ 8/8 tín hiệu (đã rescan Pha 2 2026-09-15).")

# ── FileConfidence V-PHA10 trên toàn bộ holdout (giống pha12/pha14) ──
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

gi = ho.gi.to_numpy()
pi = ho.pi.to_numpy()
conf = ho.conf.to_numpy()
li = ho.li.to_numpy()
eu = pi < gi  # engine under-classify (rò rỉ thật)

# ── 8 tín hiệu đáng ngờ ứng viên ──
# identifier_volume_near_gate: phân phối lệch mạnh về 0 (median 0.04 trong nhóm
# >0, p95=0.1, max=0.94) — ngưỡng >0 fire ~49% quần thể (vô nghĩa làm gate).
# Dùng thêm biến thể >=0.5 ("đã đi hơn nửa đường tới ngưỡng thấp nhất").
sig = pd.DataFrame({
    "match_count_0": (ho.match_count == 0).to_numpy(),
    "scs_and_le_internal": (ho.scs_nonempty & (pi <= LVL_IDX["INTERNAL"])).to_numpy(),
    "hr_lexicon_no_rule": (ho.hr_sensitive_lexicon_no_rule_count.fillna(0) > 0).to_numpy(),
    "escalation_near_miss": (ho.escalation_near_miss_score.fillna(0) > 0).to_numpy(),
    "compound_near_miss": (ho.compound_near_miss_score.fillna(0) > 0).to_numpy(),
    "validator_fail_in_ctx": (ho.validator_fail_in_context_count.fillna(0) > 0).to_numpy(),
    "always_secret_no_rule": (ho.always_secret_lexicon_hit_no_rule.fillna(0) > 0).to_numpy(),
    "identifier_volume_near_gate_loose_gt0": (ho.identifier_volume_near_gate.fillna(0) > 0).to_numpy(),
    "identifier_volume_near_gate_strict_ge0.5": (ho.identifier_volume_near_gate.fillna(0) >= 0.5).to_numpy(),
})

# %% ── 1. Prevalence + precision (leak-rate) từng tín hiệu ĐƠN, trên TOÀN holdout ──
print("\n" + "=" * 100)
print("1. TỪNG TÍN HIỆU ĐƠN — prevalence trên holdout, precision (tỉ lệ file fire mà THẬT bị under),")
print("   recall (tỉ lệ rò rỉ eu=True mà tín hiệu bắt được) — KHÔNG phụ thuộc conf/LLM")
print("=" * 100)
rows1 = []
for col in sig.columns:
    s = sig[col].to_numpy()
    n_fire = int(s.sum())
    precision = float(eu[s].mean()) if n_fire else float("nan")
    recall = float(s[eu].mean()) if eu.sum() else float("nan")
    rows1.append(dict(signal=col, n_fire=n_fire, prevalence=n_fire / N,
                       precision_is_leak=precision, recall_of_leak=recall))
r1 = pd.DataFrame(rows1)
with pd.option_context("display.width", 140, "display.float_format", "{:.3f}".format):
    print(r1.to_string(index=False))

# %% ── 2. Tổ hợp OR các tín hiệu — recall tối đa khả dĩ nếu route thuần theo tín hiệu ──
# Dùng biến thể STRICT của identifier_volume_near_gate (>=0.5) trong tổ hợp
# OR — biến thể loose (>0) fire 49% quần thể, không mang tính "near-miss" (chỉ
# dùng loose để đối chiếu ở bảng 1). => 7 tín hiệu trong OR: 6 tín hiệu Pha 16
# gốc + always_secret_no_rule + identifier_volume_near_gate_strict.
SIG_COLS_OR = ["match_count_0", "scs_and_le_internal", "hr_lexicon_no_rule",
               "escalation_near_miss", "compound_near_miss", "validator_fail_in_ctx",
               "always_secret_no_rule", "identifier_volume_near_gate_strict_ge0.5"]
any_sig = sig[SIG_COLS_OR].any(axis=1).to_numpy()
print("\n" + "=" * 100)
print(f"2. OR {len(SIG_COLS_OR)} TÍN HIỆU (bỏ biến thể loose) — route thuần tín hiệu, KHÔNG có ngưỡng conf")
print("=" * 100)
n_fire = int(any_sig.sum())
precision = float(eu[any_sig].mean())
recall = float(any_sig[eu].mean()) if eu.sum() else float("nan")
print(f"route% = {n_fire/N:.1%} (n={n_fire})  |  precision(is-leak trong nhóm route) = {precision:.3f}  |  "
      f"recall(bắt được bao nhiêu rò rỉ) = {recall:.3f}")
print(f"So sánh route% baseline conf<0.95 (Pha12) = {float((conf<0.95).mean()):.1%}")

missing_llm = any_sig & (conf >= T1_CACHE)
print(f"File route theo tín hiệu nhưng conf≥{T1_CACHE} (KHÔNG có nhãn LLM cache, chưa xử lý được): "
      f"{int(missing_llm.sum())} ({missing_llm.mean():.1%})")

# %% ── 3. So bảng route%/acc/over/under/leak-recall: baseline vs tín hiệu (chỉ trong vùng có nhãn LLM) ──
def apply_policy(route_mask, cap1=True):
    has_label = route_mask & ~np.isnan(li)
    llm_lv = np.where(has_label, li, np.nan)
    esc = np.where(has_label, np.maximum(pi, llm_lv), pi)
    if cap1:
        esc = np.where(has_label, np.minimum(esc, pi + 1), esc)
    final = np.where(has_label, esc, pi)
    return final


def metrics(final, route_mask):
    acc = float((final == gi).mean())
    over = float((final > gi).mean())
    under = float((final < gi).mean())
    leak_recall = float((final[eu] >= gi[eu]).mean()) if eu.sum() else float("nan")
    by_level = {}
    for lvl_name, lvl_i in LVL_IDX.items():
        m = eu & (gi == lvl_i)
        if m.sum():
            by_level[lvl_name] = {"n": int(m.sum()), "leak_recall": round(float((final[m] >= gi[m]).mean()), 3)}
    return dict(route_pct=float(route_mask.mean()), accuracy=acc, over=over, under=under,
                leak_recall_global=leak_recall, leak_recall_by_level=by_level)


scs = ho.scs_nonempty.to_numpy()
pred_le_internal = pi <= LVL_IDX["INTERNAL"]
routeA = (conf < 0.95) & (pred_le_internal | scs)
compound_sig = sig["compound_near_miss"].to_numpy()
always_secret_sig = sig["always_secret_no_rule"].to_numpy()
policies = {
    "baseline conf<0.95 (Pha12)": conf < 0.95,
    "routeA conf<0.95 & (pred<=INT|scs) (Pha13)": routeA,
    f"tín hiệu (OR {len(SIG_COLS_OR)}) & conf<0.95": any_sig & (conf < 0.95),
    f"tín hiệu (OR {len(SIG_COLS_OR)}) thuần, KHÔNG gate conf [*]": any_sig,
    f"tín hiệu (OR {len(SIG_COLS_OR)}) | conf<0.80 (bổ sung an toàn thấp)": any_sig | (conf < 0.80),
    "routeA ∨ (compound_near_miss & conf<0.95) [mở rộng đề xuất §5 Pha16]": routeA | (compound_sig & (conf < 0.95)),
    "routeA ∨ (always_secret_no_rule & conf<0.95) [tín hiệu mới rescan]": routeA | (always_secret_sig & (conf < 0.95)),
}
print("\n" + "=" * 100)
print("3. SO SÁNH CHÍNH SÁCH ROUTE (cap escalate +1 bậc, escalate-only) — [*] có phần thiếu nhãn LLM, xem cột riêng")
print("=" * 100)
rows3 = []
for name, mask in policies.items():
    final = apply_policy(mask, cap1=True)
    met = metrics(final, mask)
    miss = int((mask & (conf >= T1_CACHE)).sum())
    rows3.append(dict(policy=name, route_pct=met["route_pct"], accuracy=met["accuracy"], over=met["over"],
                       under=met["under"], leak_recall_global=met["leak_recall_global"],
                       n_missing_llm_label=miss))
r3 = pd.DataFrame(rows3)
with pd.option_context("display.width", 160, "display.float_format", "{:.3f}".format):
    print(r3.to_string(index=False))

print("\nleak-recall theo mức (rò rỉ bị engine bỏ sót) — từng chính sách:")
for name, mask in policies.items():
    final = apply_policy(mask, cap1=True)
    met = metrics(final, mask)
    print(f"  {name}: {json.dumps(met['leak_recall_by_level'], ensure_ascii=False)}")

# %% ── lưu kết quả ──
out = {
    "n_holdout_usable": N,
    "missing_lexicon_cols_need_rescan": missing_cols,
    "signal_single": json.loads(r1.to_json(orient="records")),
    "signal_or_all": {"route_pct": n_fire / N, "precision_is_leak": precision, "recall_of_leak": recall,
                       "n_missing_llm_label": int(missing_llm.sum())},
    "policy_compare": json.loads(r3.to_json(orient="records")),
}
(OUT / "pha16_signal_routing.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha16_signal_routing.json")
