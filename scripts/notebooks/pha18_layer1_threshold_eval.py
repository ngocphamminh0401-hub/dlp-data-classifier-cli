# %% [markdown]
# # Pha 18 — So sánh Lớp Regexing (Layer 1) trên các ngưỡng: công thức CŨ vs MỚI (Pha 17)
#
# Câu hỏi: sau khi Pha 17 đổi target Nhánh A (`not_under`→`exact`) + refit Nhánh B (Lối B
# thật), Layer 1 (file giữ nguyên nhãn engine khi `conf ≥ T1`, KHÔNG qua LLM) có tốt hơn
# không, tại các ngưỡng T1 khác nhau?
#
# So sánh CÔ LẬP đúng biến "đổi target y" — KHÔNG dùng `pha10_refit.json` (đã cộng thêm
# A-floor + routing V2 từ Pha 7-9-10, không liên quan câu hỏi này). Cả 2 công thức (cũ/mới)
# đều tính THUẦN `sigmoid(z_A)` / `sigmoid(z_B)` (Platt riêng cho B, fit MỚI trên validation
# cho từng model — không tái dùng Platt cũ trong pha10), theo đúng những gì `pha4_fit.py`/
# `pha4a_fit.py` tự sinh ra — không thêm bất kỳ tinh chỉnh nào khác.
#
# KHÔNG gọi LLM (đây là Layer 1 — mọi file chỉ dùng nhãn ENGINE, không có L2). KHÔNG đụng
# internal/engine/, rules/, pha10_refit.json.

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
MIN_LENGTH, ERR_THRESHOLD, PHI_PCTL = 200, 0.30, 75.0

OLD_A_PATH = OUT / "models" / "pha4a_model_4c697c7a_20260904T092008Z.json"  # not_under
OLD_B_PATH = OUT / "models" / "pha4_model_4c697c7a_20260904T081026Z.json"   # trước Lối B
NEW_A_PATH = OUT / "pha4a_model.json"   # exact, Pha 17
NEW_B_PATH = OUT / "pha4_model.json"    # có Lối B, Pha 17

model_old_A = json.loads(OLD_A_PATH.read_text(encoding="utf-8"))
model_new_A = json.loads(NEW_A_PATH.read_text(encoding="utf-8"))
model_old_B = json.loads(OLD_B_PATH.read_text(encoding="utf-8"))
model_new_B = json.loads(NEW_B_PATH.read_text(encoding="utf-8"))
print(f"A cũ target={model_old_A['target_mode']} | A mới target={model_new_A['target_mode']}")


def phi(x, k):
    return 1.0 - np.exp(-np.asarray(x, float) / k)


# %% ── nạp data + branch (GIỐNG pha4_fit.py/pha4a_fit.py — population các model được fit trên) ──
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

# %% ── §7.2 rule precision, TARGET-AWARE, tính riêng cho từng target (giống pha4a_fit.py) ──
train_A = df[(df["split"] == "train") & (df["branch"] == "A")]
train_A = train_A[train_A["dec_ids"].str.len() > 0]


def rule_precision(target: str) -> dict[str, float]:
    tot, ok = {}, {}
    for ids, gi, pi in zip(train_A["dec_ids"], train_A["gt_idx"], train_A["pred_idx"]):
        ok_fn = (gi <= pi) if target == "not_under" else (gi >= pi)
        for r in ids:
            tot[r] = tot.get(r, 0) + 1
            ok[r] = ok.get(r, 0) + int(ok_fn)
    prec = {}
    for r, t in tot.items():
        prior = 0.70 if r in FP_PRONE else 0.90
        prec[r] = (ok[r] + prior * 10) / (t + 10)
    return prec


PREC_NOT_UNDER = rule_precision("not_under")
PREC_EXACT = rule_precision("exact")


def make_prec_lookup(prec_dict):
    return lambda r: prec_dict.get(r, 0.70 if r in FP_PRONE else 0.90)


# %% ── Nhánh A: sigmoid(z_A) generic từ model.feature_spec + model.coefficients ──
def confidence_A(frame: pd.DataFrame, model: dict, prec_lookup) -> np.ndarray:
    coeffs = model["coefficients"]
    g0map = model["gamma0_by_domain"]
    b0default = coeffs.get("const", 0.0)
    z = frame["domain"].map(g0map).fillna(b0default).to_numpy(dtype=float)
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
            raw = frame[col].fillna(0).astype(float).to_numpy()
            x = 1.0 - np.exp(-raw / phik[name])
        elif t == "risk":
            x = frame["dec_ids"].apply(lambda ids: 1.0 - min((prec_lookup(r) for r in ids), default=0.5)).to_numpy()
        else:
            raise ValueError(t)
        z = z + coeffs[name] * x
    return 1.0 / (1.0 + np.exp(-z))


# %% ── Nhánh B: sigmoid(z_B) generic từ model.beta_map/coefficients (không risk) ──
B_TRANSFORM = {  # name -> (cols_to_sum, is_binary)
    "b1_keyword_hit_no_match_primary": (["keyword_hit_no_match_primary_rules"], False),
    "b2_validator_fail": (["validator_fail_count"], False),
    "b4_proximity_reject": (["proximity_reject_count"], False),
    "b5_negation": (["negation_suppress_count", "negation_downgrade_count"], False),
    "b6_level_gate_downgrade": (["level_gate_downgrade_count"], False),
    "b7_doc_context_discount_applied": (["doc_context_discount_count"], True),  # >0 -> 1/0, KHÔNG phi
    "b8_unstructured_numeric_density": (["unstructured_numeric_density"], False),
    "b9_always_secret_lexicon_no_rule": (["always_secret_lexicon_hit_no_rule"], False),
    "b10_compound_near_threshold": (["compound_near_miss_score"], False),
    "b11_identifier_volume_near_gate": (["identifier_volume_near_gate"], False),
}


def confidence_B(frame: pd.DataFrame, model: dict) -> np.ndarray:
    coeffs = model["coefficients"]
    g0map = model["beta0_by_domain"]
    b0default = coeffs.get("const", 0.0)
    z = frame["domain"].map(g0map).fillna(b0default).to_numpy(dtype=float)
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


# %% ── Platt scaling 1D (a*logit(c)+b) — fit MỚI trên validation ∩ Nhánh B cho từng model ──
def fit_platt(logit_c: np.ndarray, y: np.ndarray) -> tuple[float, float]:
    a, b = 1.0, 0.0
    for _ in range(200):
        z = a * logit_c + b
        p = 1.0 / (1.0 + np.exp(-z))
        w = p * (1 - p) + 1e-9
        g_a = np.sum((p - y) * logit_c)
        g_b = np.sum(p - y)
        h_aa = np.sum(w * logit_c * logit_c) + 1e-6
        h_bb = np.sum(w) + 1e-6
        h_ab = np.sum(w * logit_c)
        det = h_aa * h_bb - h_ab * h_ab
        if abs(det) < 1e-12:
            break
        da = (g_a * h_bb - g_b * h_ab) / det
        db = (g_b * h_aa - g_a * h_ab) / det
        a -= da
        b -= db
        if abs(da) < 1e-8 and abs(db) < 1e-8:
            break
    return float(a), float(b)


def apply_platt(c, a, b):
    lz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1.0 / (1.0 + np.exp(-(a * lz + b)))


val_B = df[(df["split"] == "validation") & (df["branch"] == "B")].copy()
val_B["y_public"] = (val_B["ground_truth_level"] == "PUBLIC").astype(int)

c_old_B_val = confidence_B(val_B, model_old_B)
lz_old = np.log(np.clip(c_old_B_val, 1e-6, 1 - 1e-6) / (1 - np.clip(c_old_B_val, 1e-6, 1 - 1e-6)))
a_old, b_old = fit_platt(lz_old, val_B["y_public"].to_numpy())

c_new_B_val = confidence_B(val_B, model_new_B)
lz_new = np.log(np.clip(c_new_B_val, 1e-6, 1 - 1e-6) / (1 - np.clip(c_new_B_val, 1e-6, 1 - 1e-6)))
a_new, b_new = fit_platt(lz_new, val_B["y_public"].to_numpy())
print(f"Platt CŨ (a,b) = ({a_old:.3f}, {b_old:.3f}) | Platt MỚI (a,b) = ({a_new:.3f}, {b_new:.3f})")

# %% ── Tính conf CŨ / MỚI trên HOLDOUT (branch A hoặc B; error→NaN; short→HIGH_DEFAULT) ──
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])
ho = df[df["split"] == "holdout"].copy().reset_index(drop=True)


def full_conf(frame: pd.DataFrame, model_A, model_B, prec_lookup, platt_ab) -> np.ndarray:
    conf = np.full(len(frame), np.nan)
    isA = (frame["branch"] == "A").to_numpy()
    isErr = (frame["branch"] == "error").to_numpy()
    isShort = (frame["branch"] == "short").to_numpy()
    isB = (frame["branch"] == "B").to_numpy()
    if isA.any():
        conf[isA] = confidence_A(frame[isA], model_A, prec_lookup)
    if isShort.any():
        conf[isShort] = HIGH_DEFAULT
    if isB.any():
        raw = confidence_B(frame[isB], model_B)
        conf[isB] = apply_platt(raw, *platt_ab)
    # isErr -> NaN (loại khỏi đánh giá, giống pha12/14/16)
    return conf


conf_old = full_conf(ho, model_old_A, model_old_B, make_prec_lookup(PREC_NOT_UNDER), (a_old, b_old))
conf_new = full_conf(ho, model_new_A, model_new_B, make_prec_lookup(PREC_EXACT), (a_new, b_new))
ho["conf_old"], ho["conf_new"] = conf_old, conf_new
usable = ho["branch"] != "error"
ho = ho[usable].copy().reset_index(drop=True)
N = len(ho)
print(f"Holdout dùng được (không error): {N} file  |  branch A={int((ho.branch=='A').sum())} "
      f"B={int((ho.branch=='B').sum())} short={int((ho.branch=='short').sum())}")

gi = ho["gt_idx"].to_numpy()
pi = ho["pred_idx"].to_numpy()

# %% ── Quét ngưỡng T1 — Layer 1 THUẦN (route=giữ engine nếu conf>=T1, KHÔNG có LLM) ──
GRID_T = [0.99, 0.98, 0.97, 0.96, 0.95, 0.94, 0.93, 0.92, 0.90, 0.87, 0.85,
          0.82, 0.80, 0.75, 0.70, 0.65, 0.60, 0.55, 0.50]


def layer1_metrics(conf: np.ndarray, t: float) -> dict:
    kept = conf >= t
    n_kept = int(kept.sum())
    if n_kept == 0:
        return dict(T1=t, coverage=0.0, n_kept=0, accuracy=float("nan"), over=float("nan"), under=float("nan"))
    g, p = gi[kept], pi[kept]
    return dict(T1=t, coverage=n_kept / N, n_kept=n_kept,
                accuracy=float((g == p).mean()), over=float((p > g).mean()), under=float((p < g).mean()))


rows = []
for t in GRID_T:
    m_old = layer1_metrics(conf_old, t)
    m_new = layer1_metrics(conf_new, t)
    rows.append(dict(T1=t,
                      coverage_old=m_old["coverage"], acc_old=m_old["accuracy"], over_old=m_old["over"], under_old=m_old["under"],
                      coverage_new=m_new["coverage"], acc_new=m_new["accuracy"], over_new=m_new["over"], under_new=m_new["under"]))
res = pd.DataFrame(rows)
print("\n" + "=" * 130)
print("QUÉT T1 — LAYER 1 THUẦN (route=giữ nhãn engine nếu conf>=T1), holdout n=%d" % N)
print("=" * 130)
with pd.option_context("display.width", 160, "display.float_format", "{:.3f}".format):
    print(res.to_string(index=False))

# %% ── So tại coverage tương đương (~70%, mốc quen thuộc Pha 8) ──
def nearest_at_coverage(conf: np.ndarray, target_cov: float) -> dict:
    best = None
    for t in np.linspace(0.99, 0.01, 400):
        m = layer1_metrics(conf, t)
        if best is None or abs(m["coverage"] - target_cov) < abs(best["coverage"] - target_cov):
            best = m
    return best


print("\n" + "=" * 100)
print("SO SÁNH TẠI COVERAGE ~70% (mốc Pha 8)")
print("=" * 100)
old70 = nearest_at_coverage(conf_old, 0.70)
new70 = nearest_at_coverage(conf_new, 0.70)
print(f"CŨ: T1={old70['T1']:.3f} coverage={old70['coverage']:.1%} accuracy={old70['accuracy']:.1%} "
      f"over={old70['over']:.1%} under={old70['under']:.1%}")
print(f"MỚI: T1={new70['T1']:.3f} coverage={new70['coverage']:.1%} accuracy={new70['accuracy']:.1%} "
      f"over={new70['over']:.1%} under={new70['under']:.1%}")

# %% ── lưu kết quả ──
out = {
    "n_holdout_usable": N,
    "platt_old": {"a": a_old, "b": b_old},
    "platt_new": {"a": a_new, "b": b_new},
    "grid": json.loads(res.to_json(orient="records")),
    "at_coverage_70": {"old": old70, "new": new70},
}
(OUT / "pha18_layer1_eval.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha18_layer1_eval.json")
