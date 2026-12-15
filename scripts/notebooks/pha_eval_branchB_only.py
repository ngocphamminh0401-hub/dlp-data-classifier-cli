# %% [markdown]
# # Đánh giá riêng Nhánh B — công thức CŨ vs MỚI (Pha 17) trên holdout
#
# Chỉ so sánh chất lượng dự báo P(gt==PUBLIC) của Nhánh B: AUC, log-loss, ECE,
# accuracy@0.5 — cả bản sigmoid thô và bản Platt-scale (fit mới trên validation,
# đúng kỷ luật đã sửa lỗi ở Pha 18). KHÔNG đụng Nhánh A / model files.

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
MIN_LENGTH, ERR_THRESHOLD = 200, 0.30

OLD_B_PATH = OUT / "models" / "pha4_model_4c697c7a_20260904T081026Z.json"
NEW_B_PATH = OUT / "pha4_model.json"
model_old_B = json.loads(OLD_B_PATH.read_text(encoding="utf-8"))
model_new_B = json.loads(NEW_B_PATH.read_text(encoding="utf-8"))

df = pd.read_json(OUT / "features_split.jsonl", lines=True)


def resolve_branch(frame: pd.DataFrame) -> np.ndarray:
    isA = frame["branch_a_applicable"].fillna(False).astype(bool) | frame["has_always_secret_rule"].fillna(False).astype(bool)
    err = frame["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
    short = frame["file_effective_length"] < MIN_LENGTH
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


df["branch"] = resolve_branch(df)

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


def confidence_B(frame: pd.DataFrame, model: dict) -> np.ndarray:
    coeffs, g0map = model["coefficients"], model["beta0_by_domain"]
    z = frame["domain"].map(g0map).fillna(coeffs.get("const", 0.0)).to_numpy(dtype=float)
    phik = model["phi"]["k"]
    for name, (cols, _is_binary) in B_TRANSFORM.items():
        if name not in coeffs or coeffs[name] == 0.0:
            continue
        raw = sum(frame[c].fillna(0).astype(float) for c in cols).to_numpy()
        if name == "b7_doc_context_discount_applied":
            x = (raw > 0).astype(float)
        else:
            k = phik.get(name)
            x = raw if k is None else (1.0 - np.exp(-raw / k))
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
ho_B = df[(df["split"] == "holdout") & (df["branch"] == "B")].copy().reset_index(drop=True)
ho_B["y"] = (ho_B["ground_truth_level"] == "PUBLIC").astype(int)
print(f"validation ∩ Nhánh B: {len(val_B)} | holdout ∩ Nhánh B: {len(ho_B)} (y=PUBLIC rate = {ho_B['y'].mean():.3f})")


def auc_score(y, p):
    order = np.argsort(p)
    y_sorted = y[order]
    n1, n0 = y.sum(), len(y) - y.sum()
    if n1 == 0 or n0 == 0:
        return float("nan")
    ranks = np.argsort(np.argsort(p)) + 1
    sum_ranks_pos = ranks[y == 1].sum()
    return (sum_ranks_pos - n1 * (n1 + 1) / 2) / (n1 * n0)


def log_loss(y, p):
    pc = np.clip(p, 1e-9, 1 - 1e-9)
    return float(-np.mean(y * np.log(pc) + (1 - y) * np.log(1 - pc)))


def ece(y, p, n_bins=10):
    edges = np.linspace(0, 1, n_bins + 1)
    idx = np.clip(np.digitize(p, edges[1:-1]), 0, n_bins - 1)
    e = 0.0
    for b in range(n_bins):
        m = idx == b
        if m.any():
            e += m.mean() * abs(p[m].mean() - y[m].mean())
    return float(e)


def report(name, y, p):
    acc = float(((p >= 0.5).astype(int) == y).mean())
    print(f"  {name:28s}  AUC={auc_score(y, p):.4f}  logloss={log_loss(y, p):.4f}  "
          f"ECE={ece(y, p):.4f}  acc@0.5={acc:.4f}")


y_ho = ho_B["y"].to_numpy()

raw_old = confidence_B(ho_B, model_old_B)
raw_new = confidence_B(ho_B, model_new_B)

lz_old_val = np.log(np.clip(confidence_B(val_B, model_old_B), 1e-6, 1 - 1e-6) / (1 - np.clip(confidence_B(val_B, model_old_B), 1e-6, 1 - 1e-6)))
a_old, b_old = fit_platt(lz_old_val, val_B["y"].to_numpy())
lz_new_val = np.log(np.clip(confidence_B(val_B, model_new_B), 1e-6, 1 - 1e-6) / (1 - np.clip(confidence_B(val_B, model_new_B), 1e-6, 1 - 1e-6)))
a_new, b_new = fit_platt(lz_new_val, val_B["y"].to_numpy())
print(f"Platt CŨ (a,b)=({a_old:.3f},{b_old:.3f})  |  Platt MỚI (a,b)=({a_new:.3f},{b_new:.3f})")

platt_old = apply_platt(raw_old, a_old, b_old)
platt_new = apply_platt(raw_new, a_new, b_new)

print("\n=== SIGMOID THÔ (chưa Platt) ===")
report("CŨ (8 feature, không Lối B)", y_ho, raw_old)
report("MỚI (11 feature, có Lối B)", y_ho, raw_new)

print("\n=== SAU PLATT-SCALE (fit trên validation) ===")
report("CŨ + Platt", y_ho, platt_old)
report("MỚI + Platt", y_ho, platt_new)
