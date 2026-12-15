# %% [markdown]
# # Pha 18b — Tỉ lệ file Lớp 1 / Lớp 2 tại T1=0.95: công thức CŨ vs MỚI (holdout)
#
# Rút gọn từ Pha 18 (`pha18_layer1_threshold_eval.py`) — CHỈ in tỉ lệ file rơi vào
# Lớp 1 (giữ nhãn engine, conf>=0.95) vs Lớp 2 (route xuống LLM, conf<0.95) tại
# ĐÚNG 1 ngưỡng T1=0.95 (ngưỡng L1/L2 chuẩn dùng suốt Pha 12-16), không quét lưới.
# Cùng phương pháp tính conf như Pha 18 (thuần sigmoid(z_A)/sigmoid(z_B)+Platt,
# KHÔNG A-floor/routing V2, Platt fit mới trên validation cho từng model).

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
LVL_IDX = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
MIN_LENGTH, ERR_THRESHOLD = 200, 0.30
T1 = 0.95

OLD_A_PATH = OUT / "models" / "pha4a_model_4c697c7a_20260904T092008Z.json"
OLD_B_PATH = OUT / "models" / "pha4_model_4c697c7a_20260904T081026Z.json"
NEW_A_PATH = OUT / "pha4a_model.json"
NEW_B_PATH = OUT / "pha4_model.json"

model_old_A = json.loads(OLD_A_PATH.read_text(encoding="utf-8"))
model_new_A = json.loads(NEW_A_PATH.read_text(encoding="utf-8"))
model_old_B = json.loads(OLD_B_PATH.read_text(encoding="utf-8"))
model_new_B = json.loads(NEW_B_PATH.read_text(encoding="utf-8"))


def phi(x, k):
    return 1.0 - np.exp(-np.asarray(x, float) / k)


df = pd.read_json(OUT / "features_split.jsonl", lines=True)
df["gt_idx"] = df["ground_truth_level"].map(LVL_IDX).fillna(0).astype(int)
df["pred_idx"] = df["predicted_level"].map(LVL_IDX).fillna(0).astype(int)


def resolve_branch(frame: pd.DataFrame) -> np.ndarray:
    isA = frame["branch_a_applicable"].fillna(False).astype(bool) | frame["has_always_secret_rule"].fillna(False).astype(bool)
    err = frame["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
    short = frame["file_effective_length"] < MIN_LENGTH
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


df["branch"] = resolve_branch(df)


def decisive_ids(v):
    return list(v) if isinstance(v, (list, tuple, np.ndarray)) else []


df["dec_ids"] = df["decisive_rule_ids"].apply(decisive_ids)

train_A = df[(df["split"] == "train") & (df["branch"] == "A")]
train_A = train_A[train_A["dec_ids"].str.len() > 0]


def rule_precision(target: str) -> dict[str, float]:
    tot, ok = {}, {}
    for ids, gi, pi in zip(train_A["dec_ids"], train_A["gt_idx"], train_A["pred_idx"]):
        ok_fn = (gi <= pi) if target == "not_under" else (gi >= pi)
        for r in ids:
            tot[r] = tot.get(r, 0) + 1
            ok[r] = ok.get(r, 0) + int(ok_fn)
    return {r: (ok[r] + (0.70 if r in FP_PRONE else 0.90) * 10) / (t + 10) for r, t in tot.items()}


PREC_NOT_UNDER = rule_precision("not_under")
PREC_EXACT = rule_precision("exact")
prec_old = lambda r: PREC_NOT_UNDER.get(r, 0.70 if r in FP_PRONE else 0.90)
prec_new = lambda r: PREC_EXACT.get(r, 0.70 if r in FP_PRONE else 0.90)


def confidence_A(frame, model, prec_lookup):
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
    for name, (cols, is_binary) in B_TRANSFORM.items():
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
val_B["y_public"] = (val_B["ground_truth_level"] == "PUBLIC").astype(int)

lz_old = np.log(np.clip(confidence_B(val_B, model_old_B), 1e-6, 1 - 1e-6) / (1 - np.clip(confidence_B(val_B, model_old_B), 1e-6, 1 - 1e-6)))
a_old, b_old = fit_platt(lz_old, val_B["y_public"].to_numpy())
lz_new = np.log(np.clip(confidence_B(val_B, model_new_B), 1e-6, 1 - 1e-6) / (1 - np.clip(confidence_B(val_B, model_new_B), 1e-6, 1 - 1e-6)))
a_new, b_new = fit_platt(lz_new, val_B["y_public"].to_numpy())

HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])
ho = df[df["split"] == "holdout"].copy().reset_index(drop=True)


def full_conf(frame, model_A, model_B, prec_lookup, platt_ab):
    conf = np.full(len(frame), np.nan)
    isA, isShort, isB = (frame["branch"] == "A").to_numpy(), (frame["branch"] == "short").to_numpy(), (frame["branch"] == "B").to_numpy()
    if isA.any():
        conf[isA] = confidence_A(frame[isA], model_A, prec_lookup)
    if isShort.any():
        conf[isShort] = HIGH_DEFAULT
    if isB.any():
        conf[isB] = apply_platt(confidence_B(frame[isB], model_B), *platt_ab)
    return conf


conf_old_full = full_conf(ho, model_old_A, model_old_B, prec_old, (a_old, b_old))
conf_new_full = full_conf(ho, model_new_A, model_new_B, prec_new, (a_new, b_new))
usable = (ho["branch"] != "error").to_numpy()
conf_old, conf_new = conf_old_full[usable], conf_new_full[usable]
N = int(usable.sum())

l1_old = int((conf_old >= T1).sum())
l1_new = int((conf_new >= T1).sum())

print(f"Holdout (không error): {N} file")
print(f"\nT1 = {T1}")
print(f"  CŨ  — Lớp 1 (regexing): {l1_old:5d} ({l1_old/N:.1%})   |   Lớp 2 (LLM): {N-l1_old:5d} ({(N-l1_old)/N:.1%})")
print(f"  MỚI — Lớp 1 (regexing): {l1_new:5d} ({l1_new/N:.1%})   |   Lớp 2 (LLM): {N-l1_new:5d} ({(N-l1_new)/N:.1%})")
