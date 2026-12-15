# %% [markdown]
# # Pha 19 — Chọn ngưỡng tối ưu: under<2%, accuracy>90%, coverage>50%
#
# Dùng cặp model HIỆN TẠI: Nhánh A = `pha4a_model.json` (target `not_under`, đã revert),
# Nhánh B = `pha4_model.json` (Pha 17, có Lối B, giữ nguyên — đã xác nhận cải thiện thật).
# KHÔNG A-floor/routing V2 (giống Pha 18, để đo thuần công thức + ngưỡng).
#
# Bước 1: quét 1 ngưỡng toàn cục T1 trên holdout — xem có điểm nào đạt cả 3 mục tiêu chưa.
# Bước 2 (nếu bước 1 không đạt): ngưỡng RIÊNG theo predicted_level — chọn trên train+validation
# (tối đa coverage trong nhóm với ràng buộc under nhóm ≤2%; RESTRICTED luôn giữ, không thể under),
# rồi kiểm định lại trên HOLDOUT (out-of-sample) để tránh lộ số ảo.

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
MIN_LENGTH, ERR_THRESHOLD = 200, 0.30

model_A = json.loads((OUT / "pha4a_model.json").read_text(encoding="utf-8"))
model_B = json.loads((OUT / "pha4_model.json").read_text(encoding="utf-8"))
print(f"Nhánh A target = {model_A['target_mode']}  |  Nhánh B coefficients giữ Lối B: "
      f"{[k for k in model_B['coefficients'] if k.startswith('b9') or k.startswith('b10') or k.startswith('b11')]}")

df = pd.read_json(OUT / "features_split.jsonl", lines=True)
df["gt_idx"] = df["ground_truth_level"].map(LVL_IDX).fillna(0).astype(int)
df["pred_idx"] = df["predicted_level"].map(LVL_IDX).fillna(0).astype(int)


def resolve_branch(frame):
    isA = frame["branch_a_applicable"].fillna(False).astype(bool) | frame["has_always_secret_rule"].fillna(False).astype(bool)
    err = frame["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
    short = frame["file_effective_length"] < MIN_LENGTH
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


df["branch"] = resolve_branch(df)
df["dec_ids"] = df["decisive_rule_ids"].apply(lambda v: list(v) if isinstance(v, (list, tuple, np.ndarray)) else [])

train_A = df[(df["split"] == "train") & (df["branch"] == "A")]
train_A = train_A[train_A["dec_ids"].str.len() > 0]
target_A = model_A["target_mode"]
tot, ok = {}, {}
for ids, gi, pi in zip(train_A["dec_ids"], train_A["gt_idx"], train_A["pred_idx"]):
    okf = (gi <= pi) if target_A == "not_under" else (gi >= pi)
    for r in ids:
        tot[r] = tot.get(r, 0) + 1
        ok[r] = ok.get(r, 0) + int(okf)
PREC = {r: (ok[r] + (0.70 if r in FP_PRONE else 0.90) * 10) / (t + 10) for r, t in tot.items()}
prec_lookup = lambda r: PREC.get(r, 0.70 if r in FP_PRONE else 0.90)


def confidence_A(frame, model):
    coeffs, g0map = model["coefficients"], model["gamma0_by_domain"]
    z = frame["domain"].map(g0map).fillna(coeffs.get("const", 0.0)).to_numpy(dtype=float)
    phik = model["phi"]["k"]
    for spec in model["feature_spec"]:
        name = spec["name"]
        if name not in coeffs or coeffs[name] == 0.0:
            continue
        t, col = spec["transform"], spec["col"]
        if t == "raw":
            x = frame[col].astype(float).to_numpy()
        elif t == "binary":
            x = frame[col].fillna(False).astype(int).to_numpy()
        elif t == "phi":
            x = 1.0 - np.exp(-frame[col].fillna(0).astype(float).to_numpy() / phik[name])
        elif t == "risk":
            x = frame["dec_ids"].apply(lambda ids: 1.0 - min((prec_lookup(r) for r in ids), default=0.5)).to_numpy()
        else:
            raise ValueError(t)
        z = z + coeffs[name] * x
    return 1.0 / (1.0 + np.exp(-z))


B_TRANSFORM = {
    "b1_keyword_hit_no_match_primary": (["keyword_hit_no_match_primary_rules"], False),
    "b2_validator_fail": (["validator_fail_count"], False),
    "b4_proximity_reject": (["proximity_reject_count"], False),
    "b5_negation": (["negation_suppress_count", "negation_downgrade_count"], False),
    "b6_level_gate_downgrade": (["level_gate_downgrade_count"], False),
    "b7_doc_context_discount_applied": (["doc_context_discount_count"], True),
    "b8_unstructured_numeric_density": (["unstructured_numeric_density"], False),
    "b9_always_secret_lexicon_no_rule": (["always_secret_lexicon_hit_no_rule"], False),
    "b10_compound_near_threshold": (["compound_near_miss_score"], False),
    "b11_identifier_volume_near_gate": (["identifier_volume_near_gate"], False),
}


def confidence_B(frame, model):
    coeffs, g0map = model["coefficients"], model["beta0_by_domain"]
    z = frame["domain"].map(g0map).fillna(coeffs.get("const", 0.0)).to_numpy(dtype=float)
    phik = model["phi"]["k"]
    for name, (cols, _b) in B_TRANSFORM.items():
        if name not in coeffs or coeffs[name] == 0.0:
            continue
        raw = sum(frame[c].fillna(0).astype(float) for c in cols).to_numpy()
        x = (raw > 0).astype(float) if name == "b7_doc_context_discount_applied" else \
            (raw if phik.get(name) is None else 1.0 - np.exp(-raw / phik[name]))
        z = z + coeffs[name] * x
    return 1.0 / (1.0 + np.exp(-z))


def fit_platt(logit_c, y):
    a, b = 1.0, 0.0
    for _ in range(200):
        z = a * logit_c + b
        p = 1.0 / (1.0 + np.exp(-z))
        w = p * (1 - p) + 1e-9
        g_a, g_b = np.sum((p - y) * logit_c), np.sum(p - y)
        h_aa, h_bb, h_ab = np.sum(w * logit_c * logit_c) + 1e-6, np.sum(w) + 1e-6, np.sum(w * logit_c)
        det = h_aa * h_bb - h_ab * h_ab
        if abs(det) < 1e-12:
            break
        da, db = (g_a * h_bb - g_b * h_ab) / det, (g_b * h_aa - g_a * h_ab) / det
        a, b = a - da, b - db
        if abs(da) < 1e-8 and abs(db) < 1e-8:
            break
    return float(a), float(b)


def apply_platt(c, a, b):
    lz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1.0 / (1.0 + np.exp(-(a * lz + b)))


val_B = df[(df["split"] == "validation") & (df["branch"] == "B")].copy()
val_B["y"] = (val_B["ground_truth_level"] == "PUBLIC").astype(int)
lz_val = np.log(np.clip(confidence_B(val_B, model_B), 1e-6, 1 - 1e-6) / (1 - np.clip(confidence_B(val_B, model_B), 1e-6, 1 - 1e-6)))
a_platt, b_platt = fit_platt(lz_val, val_B["y"].to_numpy())
print(f"Platt (a,b) = ({a_platt:.3f}, {b_platt:.3f})")

HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])


def full_conf(frame):
    conf = np.full(len(frame), np.nan)
    isA, isShort, isB = (frame["branch"] == "A").to_numpy(), (frame["branch"] == "short").to_numpy(), (frame["branch"] == "B").to_numpy()
    if isA.any():
        conf[isA] = confidence_A(frame[isA], model_A)
    if isShort.any():
        conf[isShort] = HIGH_DEFAULT
    if isB.any():
        conf[isB] = apply_platt(confidence_B(frame[isB], model_B), a_platt, b_platt)
    return conf


df["conf"] = full_conf(df)
usable = df["branch"] != "error"
dfu = df[usable].copy().reset_index(drop=True)

trva = dfu[dfu["split"].isin(["train", "validation"])].copy()
ho = dfu[dfu["split"] == "holdout"].copy().reset_index(drop=True)
print(f"train+validation dùng được: {len(trva)}  |  holdout dùng được: {len(ho)}")


def metrics(gi, pi, kept):
    n = int(kept.sum())
    if n == 0:
        return dict(coverage=0.0, accuracy=float("nan"), over=float("nan"), under=float("nan"), n=0)
    g, p = gi[kept], pi[kept]
    return dict(coverage=n / len(kept), accuracy=float((g == p).mean()),
                over=float((p > g).mean()), under=float((p < g).mean()), n=n)


# %% ── Bước 1: quét 1 ngưỡng toàn cục trên HOLDOUT ──
gi_ho, pi_ho, conf_ho = ho["gt_idx"].to_numpy(), ho["pred_idx"].to_numpy(), ho["conf"].to_numpy()
print("\n=== BƯỚC 1: ngưỡng toàn cục (holdout) ===")
GRID_T = np.round(np.arange(0.99, 0.29, -0.01), 2)
best_global = None
for t in GRID_T:
    m = metrics(gi_ho, pi_ho, conf_ho >= t)
    ok = m["under"] <= 0.02 and m["accuracy"] >= 0.90 and m["coverage"] >= 0.50
    if ok and (best_global is None or m["coverage"] > best_global["coverage"]):
        best_global = dict(T1=float(t), **m)
if best_global:
    print(f"✅ ĐẠT với T1={best_global['T1']}: coverage={best_global['coverage']:.1%} "
          f"accuracy={best_global['accuracy']:.1%} under={best_global['under']:.1%} over={best_global['over']:.1%}")
else:
    print("✗ KHÔNG ngưỡng toàn cục nào đạt cả 3 mục tiêu đồng thời trên holdout.")
    # in bảng quanh vùng coverage 50% để thấy rõ đánh đổi
    for t in [0.94, 0.92, 0.90, 0.88, 0.86, 0.84, 0.82, 0.80, 0.78, 0.76, 0.74, 0.72, 0.70]:
        m = metrics(gi_ho, pi_ho, conf_ho >= t)
        print(f"  T1={t:.2f}  coverage={m['coverage']:.1%}  accuracy={m['accuracy']:.1%}  "
              f"over={m['over']:.1%}  under={m['under']:.1%}")

# %% ── Bước 2: ngưỡng riêng theo predicted_level — chọn trên train+validation ──
print("\n=== BƯỚC 2: ngưỡng riêng theo predicted_level (chọn trên train+validation) ===")
gi_tv, pi_tv, conf_tv = trva["gt_idx"].to_numpy(), trva["pred_idx"].to_numpy(), trva["conf"].to_numpy()

# Tối ưu ĐỒNG THỜI 4 ngưỡng theo ràng buộc TOÀN CỤC (không ép accuracy/under riêng từng
# nhóm — chỉ cần tổng thoả). Vector hoá bằng numpy broadcasting (lưới mịn 0,01) thay vì
# itertools để quét nhanh + chính xác hơn (tránh bỏ lỡ tổ hợp tốt do lưới thô).
names = list(LVL_IDX.keys())
GRID_PER_LEVEL = np.round(np.arange(0.99, -0.001, -0.02), 3)  # 50 điểm/nhóm (50^4=6,25M tổ hợp)
K = len(GRID_PER_LEVEL)
kept_arr, under_arr, correct_arr = {}, {}, {}
for lvl_name, lvl_i in LVL_IDX.items():
    m_lvl = pi_tv == lvl_i
    g, p, c = gi_tv[m_lvl], pi_tv[m_lvl], conf_tv[m_lvl]
    kk = np.empty(K, dtype=np.int64)
    uu = np.empty(K, dtype=np.int64)
    cc = np.empty(K, dtype=np.int64)
    for i, t in enumerate(GRID_PER_LEVEL):
        kept = c >= t
        kk[i] = kept.sum()
        uu[i] = int((p[kept] < g[kept]).sum())
        cc[i] = int((p[kept] == g[kept]).sum())
    kept_arr[lvl_name], under_arr[lvl_name], correct_arr[lvl_name] = kk, uu, cc

shape = (K, K, K, K)


def bcast(d, axis):
    s = [1, 1, 1, 1]
    s[axis] = K
    return d[names[axis]].reshape(s)


total_kept = bcast(kept_arr, 0) + bcast(kept_arr, 1) + bcast(kept_arr, 2) + bcast(kept_arr, 3)
total_under = bcast(under_arr, 0) + bcast(under_arr, 1) + bcast(under_arr, 2) + bcast(under_arr, 3)
total_correct = bcast(correct_arr, 0) + bcast(correct_arr, 1) + bcast(correct_arr, 2) + bcast(correct_arr, 3)

with np.errstate(divide="ignore", invalid="ignore"):
    under_rate = np.where(total_kept > 0, total_under / np.maximum(total_kept, 1), 1.0)
    acc = np.where(total_kept > 0, total_correct / np.maximum(total_kept, 1), 0.0)
feasible = (total_kept > 0) & (under_rate <= 0.02) & (acc >= 0.90)
if not feasible.any():
    raise SystemExit("✗ Không tìm được tổ hợp ngưỡng nào thoả ràng buộc toàn cục trên train+validation "
                      "(lưới 0,01) — cần nới mục tiêu hoặc cải thiện thêm công thức.")
coverage_arr = total_kept / len(trva)
coverage_masked = np.where(feasible, coverage_arr, -1.0)
idx = np.unravel_index(np.argmax(coverage_masked), shape)
T_LEVEL = {names[i]: float(GRID_PER_LEVEL[idx[i]]) for i in range(4)}
best = dict(coverage=float(coverage_arr[idx]), under=float(under_rate[idx]), accuracy=float(acc[idx]))
print(f"Tối ưu train+validation (lưới 0,02, {K}^4={K**4:,} tổ hợp): coverage={best['coverage']:.1%} "
      f"accuracy={best['accuracy']:.1%} under={best['under']:.1%}")
print("T_LEVEL (thô) =", T_LEVEL)

# ── Tinh chỉnh cục bộ (coordinate ascent, lưới mịn 0,002) quanh điểm thô ──
def group_stats(lvl_name, t):
    m_lvl = pi_tv == LVL_IDX[lvl_name]
    g, p, c = gi_tv[m_lvl], pi_tv[m_lvl], conf_tv[m_lvl]
    kept = c >= t
    return int(kept.sum()), int((p[kept] < g[kept]).sum()), int((p[kept] == g[kept]).sum())


def global_from(T):
    tot_k = tot_u = tot_c = 0
    for lvl_name in names:
        k, u, c = group_stats(lvl_name, T[lvl_name])
        tot_k += k; tot_u += u; tot_c += c
    if tot_k == 0:
        return 0.0, 1.0, 0.0
    return tot_k / len(trva), tot_u / tot_k, tot_c / tot_k


FINE = np.round(np.arange(0.995, -0.001, -0.002), 4)
for _round in range(6):
    improved = False
    for lvl_name in names:
        cur_cov, _, _ = global_from(T_LEVEL)
        best_t_local = T_LEVEL[lvl_name]
        for t in FINE:
            trial = dict(T_LEVEL); trial[lvl_name] = float(t)
            cov, und, acc = global_from(trial)
            if und <= 0.02 and acc >= 0.90 and cov > cur_cov:
                cur_cov, best_t_local = cov, float(t)
                improved = True
        T_LEVEL[lvl_name] = best_t_local
    if not improved:
        break

cov_f, und_f, acc_f = global_from(T_LEVEL)
print(f"Sau tinh chỉnh (train+validation): coverage={cov_f:.1%} accuracy={acc_f:.1%} under={und_f:.1%}")
print("T_LEVEL (mịn) =", T_LEVEL)

print("T_LEVEL =", T_LEVEL)

# %% ── kiểm định trên HOLDOUT (out-of-sample) ──
kept_ho = np.array([conf_ho[i] >= T_LEVEL[LVL[pi_ho[i]]] for i in range(len(ho))])
m_final = metrics(gi_ho, pi_ho, kept_ho)
print(f"\n=== KIỂM ĐỊNH TRÊN HOLDOUT (out-of-sample) ===")
print(f"coverage={m_final['coverage']:.1%}  accuracy={m_final['accuracy']:.1%}  "
      f"over={m_final['over']:.1%}  under={m_final['under']:.1%}  n_kept={m_final['n']}")
ok3 = m_final["under"] <= 0.02 and m_final["accuracy"] >= 0.90 and m_final["coverage"] >= 0.50
print("✅ ĐẠT cả 3 mục tiêu" if ok3 else "✗ CHƯA đạt cả 3 mục tiêu trên holdout")

# breakdown theo level trên holdout để soi — thêm accuracy/over/under RIÊNG từng nhóm
# (trả lời: giữ gần hết RESTRICTED có làm over-classification riêng nhóm đó tăng không?)
print("\nBreakdown theo predicted_level (holdout, sau khi áp T_LEVEL):")
breakdown = {}
for lvl_name, lvl_i in LVL_IDX.items():
    sel = (pi_ho == lvl_i)
    kept_l = sel & kept_ho
    n_sel, n_kept = int(sel.sum()), int(kept_l.sum())
    if n_kept:
        g, p = gi_ho[kept_l], pi_ho[kept_l]
        acc_l = float((g == p).mean())
        over_l = float((p > g).mean())
        under_l = float((p < g).mean())
    else:
        acc_l = over_l = under_l = float("nan")
    breakdown[lvl_name] = dict(n_total=n_sel, n_kept=n_kept, pct_kept=n_kept / max(n_sel, 1),
                                T=T_LEVEL[lvl_name], accuracy=acc_l, over=over_l, under=under_l)
    print(f"  {lvl_name:12s} n_total={n_sel:5d}  n_kept={n_kept:5d} ({n_kept/max(n_sel,1):.1%})  "
          f"T={T_LEVEL[lvl_name]:.3f}  |  TRONG NHÓM: accuracy={acc_l:.1%} over={over_l:.1%} under={under_l:.1%}")

# so sánh: nếu KHÔNG giữ gần hết RESTRICTED (thử T[RESTRICTED]=0.90 thay vì 0.001) — over đổi thế nào?
print("\n--- Thử nghiệm: nếu siết T[RESTRICTED] lên 0.90 thay vì 0.001 (giữ ít hơn) ---")
sel_r = pi_ho == LVL_IDX["RESTRICTED"]
for t_alt in [0.001, 0.50, 0.80, 0.90, 0.97]:
    kept_r = sel_r & (conf_ho >= t_alt)
    n_kept_r = int(kept_r.sum())
    if n_kept_r:
        acc_r = float((gi_ho[kept_r] == pi_ho[kept_r]).mean())
        over_r = float((pi_ho[kept_r] > gi_ho[kept_r]).mean())
    else:
        acc_r = over_r = float("nan")
    print(f"  T[RESTRICTED]={t_alt:.3f}: giữ {n_kept_r}/{int(sel_r.sum())} ({n_kept_r/max(int(sel_r.sum()),1):.1%})  "
          f"accuracy_trong_nhóm={acc_r:.1%}  over_trong_nhóm={over_r:.1%}")

out = {"T_LEVEL": T_LEVEL, "holdout_metrics": m_final,
       "global_best": best_global, "n_train_val": len(trva), "n_holdout": len(ho)}
(OUT / "pha19_level_threshold.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha19_level_threshold.json")
