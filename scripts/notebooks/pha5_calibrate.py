# %% [markdown]
# # Pha 5 — Đo hiệu chuẩn (ECE) & chọn threshold theo ngân sách
#
# 1. **ECE** trên `validation`, nhánh B: `sigmoid(z)` có thật sự đáng tin không?
# 2. **FileConfidence** cho *toàn bộ* file validation (nhánh A: công thức mục 3;
#    nhánh B: model Pha 4).
# 3. **Quét threshold** `(t1,t2,t3)` chia phễu 4 tầng, đo phân bố + recall miss thật.
# 4. **Chọn** bộ khớp ngân sách 70/20/5/5 (freeze doc mục 3) & đạt recall tối thiểu.
# 5. **Đánh giá cuối** đúng **một lần** trên `hold-out`.
#
# **Prerequisites**: `pha2out/pha4_model.json` (Pha 4, `sanity_ok == true`),
# `pha2out/features_split.jsonl`.
#
# > **Nhánh A** = Match-based confidence (spec Nhánh A):
# > `clamp01(base_score + corroboration_bonus − fp_prone_penalty)` với
# > `fp_prone_penalty` tính TỪ precision đo được từng rule (§7.2), không gán tay.
# > Cần `features_split.jsonl` bản MỚI (có `decisive_*` từ `pha2_collect.go`).
# >
# > ⚠️ **Recall target** cho "miss thật" CHƯA chốt (spec §5.4 nói cần chốt ở Pha 0)
# > → tham số `PHA5_RECALL_TARGET`, mặc định 0.90.

# %%
from __future__ import annotations

import datetime as _dt
import json
import os
import pathlib
import subprocess
import sys

import numpy as np
import pandas as pd

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

MODEL_JSON  = os.environ.get("PHA5_MODEL", "pha2out/pha4_model.json")
FEATURES    = os.environ.get("PHA5_IN", "pha2out/features_split.jsonl")
OUT_DIR     = pathlib.Path(os.environ.get("PHA5_OUT", "pha2out"))
MIN_LENGTH  = int(os.environ.get("PHA5_MIN_LENGTH", "200"))
ERR_THRESHOLD = float(os.environ.get("PHA5_ERR_THRESHOLD", "0.30"))
HIGH_DEFAULT = os.environ.get("PHA5_HIGH_DEFAULT", "")  # "" = max(sigmoid(β0), 0.95); hoặc số cụ thể
N_BUCKETS   = int(os.environ.get("PHA5_BUCKETS", "10"))
BUDGET      = [float(x) for x in os.environ.get("PHA5_BUDGET", "0.70,0.20,0.05,0.05").split(",")]
RECALL_TARGET = float(os.environ.get("PHA5_RECALL_TARGET", "0.90"))
# PROD_PRIOR: phân bố NHÃN production kỳ vọng (freeze doc mục 3). Corpus test cân
# bằng 25%/level ≠ production → reweight mỗi file w = prior[gt] / freq_corpus[gt]
# để % phễu và recall phản ánh production. PHA5_REWEIGHT=0 để tắt (dùng corpus thô).
PROD_PRIOR  = [float(x) for x in os.environ.get("PHA5_PROD_PRIOR", ",".join(map(str, BUDGET))).split(",")]
REWEIGHT    = os.environ.get("PHA5_REWEIGHT", "1") != "0"
GRID_LO, GRID_HI, GRID_STEP = (
    float(os.environ.get("PHA5_GRID_LO", "0.50")),
    float(os.environ.get("PHA5_GRID_HI", "0.99")),
    float(os.environ.get("PHA5_GRID_STEP", "0.02")),
)
ECE_MAX_OK  = float(os.environ.get("PHA5_ECE_MAX", "0.05"))
APPLY_PLATT = os.environ.get("PHA5_PLATT", "") == "1"

TIER_NAMES = ["Regexing", "Presidio", "LLM_offline", "AI_online"]  # tier 1..4, rẻ → đắt
OUT_DIR.mkdir(parents=True, exist_ok=True)
(OUT_DIR / "models").mkdir(exist_ok=True)

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    HAVE_MPL = True
except Exception:
    HAVE_MPL = False
    print("⚠️ matplotlib không có — bỏ qua reliability diagram PNG (vẫn tính ECE).")

# %% [markdown]
# ## 1. Nạp model Pha 4 + dữ liệu

# %%
model = json.loads(pathlib.Path(MODEL_JSON).read_text(encoding="utf-8"))
if not model.get("sanity_ok", False):
    raise SystemExit("⛔ pha4_model.json: sanity_ok=false — giải quyết §4.4 trước khi hiệu chuẩn.")

BETA = model["coefficients"]
PHI_K = model["phi"]["k"]
BETA_MAP = model["beta_map"]
BINARY_FEATURE = "b7_doc_context_discount_applied"
# §4.5: β0 riêng theo domain (model mới). Fallback const cho model cũ.
BETA0_BY_DOMAIN = model.get("beta0_by_domain", {})
BETA0_FALLBACK = float(BETA.get("const", 2.0))
print("β:", {k: round(v, 3) for k, v in BETA.items() if v != 0})
print("β0 theo domain:", {d: round(v, 3) for d, v in BETA0_BY_DOMAIN.items()} or "(model cũ — dùng const)")

df = pd.read_json(FEATURES, lines=True)
# Route §4.3: A (decisive/always-secret) → error (chunk_error) → short → B
_isA = df["branch_a_applicable"].fillna(False).astype(bool) | df["has_always_secret_rule"].fillna(False).astype(bool)
_err = df["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
_short = df["file_effective_length"] < MIN_LENGTH
df["branch"] = np.select([_isA, _err, _short], ["A", "error", "short"], default="B")
df["y"] = (df["ground_truth_level"] == "PUBLIC").astype(int)

# high_default (§4.3): file quá ngắn → không đủ nội dung chứa PII có cấu trúc.
_b0_ref = float(np.median(list(BETA0_BY_DOMAIN.values()))) if BETA0_BY_DOMAIN else BETA0_FALLBACK
HIGH_DEFAULT_VAL = float(HIGH_DEFAULT) if HIGH_DEFAULT else max(1.0 / (1.0 + np.exp(-_b0_ref)), 0.95)
print(f"branch: {pd.Series(df['branch']).value_counts().to_dict()}  | high_default={HIGH_DEFAULT_VAL:.4f}")


def raw_feature(frame: pd.DataFrame, name: str) -> pd.Series:
    col = BETA_MAP.get(name)
    if col and "+" not in col:
        return frame[col].astype(float)
    return (frame["negation_suppress_count"] + frame["negation_downgrade_count"]).astype(float)


def file_confidence_B(frame: pd.DataFrame) -> np.ndarray:
    """sigmoid(z), z = β0[domain] + Σ βᵢ·φ(xᵢ) + β7·bin  (công thức 4.2, hệ số Pha 4)."""
    if BETA0_BY_DOMAIN:
        z = frame["domain"].map(BETA0_BY_DOMAIN).fillna(BETA0_FALLBACK).to_numpy(dtype=float)
    else:
        z = np.full(len(frame), BETA0_FALLBACK)
    for name, k in PHI_K.items():
        b = BETA.get(name, 0.0)
        if b == 0:
            continue
        x = raw_feature(frame, name).to_numpy()
        z = z + b * (1.0 - np.exp(-x / k))
    if BETA.get(BINARY_FEATURE, 0.0) != 0:
        z = z + BETA[BINARY_FEATURE] * (frame["doc_context_discount_count"] > 0).to_numpy()
    return 1.0 / (1.0 + np.exp(-z))


# ── Nhánh A — Match-based confidence (FIT ở Pha 4A) ─────────────────────────
#   z_A = γ0[domain] + γ1·base_score + γ2·φ(decisive_distinct_rules)
#         + γ3·has_validator + γ4·fp_risk        (fp_risk = 1 − min precision §7.2)
#   FileConfidence_A = sigmoid(z_A)      — hệ số từ pha4a_model.json (nếu có)
#   Fallback: công thức cộng-trừ do tay (spec Nhánh A) khi chưa fit.
LVL_IDX = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}
PHA4A_MODEL = os.environ.get("PHA5_A_MODEL", "pha2out/pha4a_model.json")
FP_PRONE_RULES = set(x for x in os.environ.get(
    "PHA5_FP_PRONE", "health_001,bank_account_001,credentials_001").split(",") if x)
PRIOR_PREC_DEFAULT = float(os.environ.get("PHA5_PRIOR_PREC", "0.90"))
PRIOR_PREC_FP_PRONE = float(os.environ.get("PHA5_PRIOR_PREC_FP", "0.70"))
# fallback (hand-tuned) — chỉ dùng khi KHÔNG có pha4a_model.json
CORR_PER_RULE, CORR_RULE_CAP, CORR_VALIDATOR = 0.05, 0.15, 0.10
FP_PENALTY_SCALE = float(os.environ.get("PHA5_FP_PENALTY_SCALE", "0.5"))

A_MODEL = None
RULE_PREC: dict[str, float] = {}
try:
    A_MODEL = json.loads(pathlib.Path(PHA4A_MODEL).read_text(encoding="utf-8"))
    _rp = json.loads(pathlib.Path("pha2out/rule_precision_train.json").read_text(encoding="utf-8"))
    RULE_PREC = {r: v["precision"] for r, v in _rp["rules"].items()}
    if not A_MODEL.get("sanity_ok", False):
        print("⚠️ pha4a_model.json: sanity_ok=false — Nhánh A dùng fallback hand-tuned.")
        A_MODEL = None
    else:
        print(f"Nhánh A: dùng model fit Pha 4A (γ0 domain {list((A_MODEL.get('gamma0_by_domain') or {}).keys())}, "
              f"ECE val {A_MODEL.get('ece_validation'):.4f})")
except Exception as e:
    print(f"⚠️ không nạp được pha4a_model.json ({e}) — Nhánh A dùng fallback hand-tuned.")


def _decisive_ids(v) -> list[str]:
    return list(v) if isinstance(v, (list, tuple, np.ndarray)) else []


def _rule_prec(rid: str) -> float:
    if rid in RULE_PREC:
        return RULE_PREC[rid]
    return PRIOR_PREC_FP_PRONE if rid in FP_PRONE_RULES else PRIOR_PREC_DEFAULT


def _feat_A(frame: pd.DataFrame, spec: dict, phi_k: dict) -> np.ndarray:
    """Dựng 1 feature Nhánh A theo feature_spec của pha4a_model.json."""
    t, col = spec["transform"], spec["col"]
    if t == "raw":
        return frame[col].astype(float).to_numpy()
    if t == "binary":
        return frame[col].fillna(False).astype(int).to_numpy()
    if t == "phi":
        x = frame[col].fillna(0).astype(float).to_numpy()
        return 1.0 - np.exp(-x / phi_k[spec["name"]])
    if t == "risk":
        return np.array([1.0 - min((_rule_prec(r) for r in _decisive_ids(ids)), default=0.5)
                         for ids in frame[col].tolist()])
    raise ValueError(t)


def file_confidence_A(frame: pd.DataFrame) -> np.ndarray:
    if "decisive_base_score" not in frame.columns:
        print("⚠️ thiếu cột decisive_* (Pha 2 cũ) — nhánh A dùng hằng số 0.5.")
        return np.full(len(frame), 0.5)

    if A_MODEL is not None and A_MODEL.get("feature_spec"):  # ── model fit Pha 4A (model-driven) ──
        g = A_MODEL["coefficients"]
        g0map = A_MODEL.get("gamma0_by_domain") or {}
        g0fb = float(g.get("const", 1.0))
        phi_k = A_MODEL["phi"]["k"]
        z = frame["domain"].map(g0map).fillna(g0fb).to_numpy(dtype=float)
        for spec in A_MODEL["feature_spec"]:
            gi = g.get(spec["name"], 0.0)
            if gi != 0.0:
                z = z + gi * _feat_A(frame, spec, phi_k)
        return 1.0 / (1.0 + np.exp(-z))

    # ── fallback hand-tuned (spec Nhánh A) ──
    base = frame["decisive_base_score"].to_numpy(dtype=float)
    ndist = frame["decisive_distinct_rules"].fillna(0).to_numpy(dtype=float)
    hasval = frame["decisive_has_validator"].fillna(False).astype(int).to_numpy()
    fp_risk = np.array([1.0 - min((_rule_prec(r) for r in _decisive_ids(ids)), default=0.5)
                        for ids in frame["decisive_rule_ids"].tolist()])
    corro = np.minimum(CORR_PER_RULE * np.maximum(ndist - 1, 0), CORR_RULE_CAP) + CORR_VALIDATOR * hasval
    return np.clip(base + corro - FP_PENALTY_SCALE * fp_risk, 0.0, 1.0)


# %% [markdown]
# ## 2. ECE trên validation, nhánh B (§5.1)

# %%
val = df[df["split"] == "validation"].copy()
valB = val[val["branch"] == "B"].copy()
valB["conf"] = file_confidence_B(valB)
print(f"validation: {len(val)} | nhánh B: {len(valB)} | y=1: {valB['y'].mean():.4f}")


def calibration_table(conf: np.ndarray, y: np.ndarray, n_buckets: int) -> pd.DataFrame:
    edges = np.linspace(0.0, 1.0, n_buckets + 1)
    idx = np.clip(np.digitize(conf, edges[1:-1]), 0, n_buckets - 1)
    rows = []
    for b in range(n_buckets):
        m = idx == b
        if not m.any():
            rows.append(dict(bucket=b, lo=edges[b], hi=edges[b + 1], n=0,
                             conf_mean=np.nan, acc=np.nan, gap=np.nan))
            continue
        rows.append(dict(bucket=b, lo=edges[b], hi=edges[b + 1], n=int(m.sum()),
                         conf_mean=float(conf[m].mean()), acc=float(y[m].mean()),
                         gap=float(abs(conf[m].mean() - y[m].mean()))))
    return pd.DataFrame(rows)


def ece_mce(tab: pd.DataFrame, total: int) -> tuple[float, float]:
    t = tab[tab["n"] > 0]
    ece = float((t["n"] / total * t["gap"]).sum())
    mce = float(t["gap"].max()) if len(t) else float("nan")
    return ece, mce


cal = calibration_table(valB["conf"].to_numpy(), valB["y"].to_numpy(), N_BUCKETS)
ECE, MCE = ece_mce(cal, len(valB))
print(cal.round(4).to_string(index=False))
print(f"\nECE = {ECE:.4f}   MCE = {MCE:.4f}   (ngưỡng OK: ECE ≤ {ECE_MAX_OK})")
ece_ok = ECE <= ECE_MAX_OK
if not ece_ok:
    print("⚠️ ECE vượt ngưỡng — cân nhắc Platt scaling (PHA5_PLATT=1) hoặc quay lại Pha 4.")

# %% [markdown]
# ## 2b. (tuỳ chọn) Platt scaling bổ sung
#
# `conf' = sigmoid(a·logit(conf) + b)`, fit `(a,b)` trên chính validation.
# ⚠️ Fit trên validation → ước lượng ECE sau-Platt lạc quan nhẹ; hold-out (§5.5)
# là số cuối cùng.

# %%
platt = None
if APPLY_PLATT:
    from sklearn.linear_model import LogisticRegression
    z_val = np.log(np.clip(valB["conf"].to_numpy(), 1e-6, 1 - 1e-6) /
                   (1 - np.clip(valB["conf"].to_numpy(), 1e-6, 1 - 1e-6)))
    lr = LogisticRegression(C=1e6, solver="lbfgs")
    lr.fit(z_val.reshape(-1, 1), valB["y"].to_numpy())
    platt = {"a": float(lr.coef_[0][0]), "b": float(lr.intercept_[0])}

    def apply_platt(conf):
        z = np.log(np.clip(conf, 1e-6, 1 - 1e-6) / (1 - np.clip(conf, 1e-6, 1 - 1e-6)))
        return 1.0 / (1.0 + np.exp(-(platt["a"] * z + platt["b"])))

    valB["conf"] = apply_platt(valB["conf"].to_numpy())
    cal = calibration_table(valB["conf"].to_numpy(), valB["y"].to_numpy(), N_BUCKETS)
    ECE_pre = ECE
    ECE, MCE = ece_mce(cal, len(valB))
    ece_ok = ECE <= ECE_MAX_OK
    print(f"Platt a={platt['a']:.3f} b={platt['b']:.3f}  →  ECE {ECE_pre:.4f} → {ECE:.4f}  MCE={MCE:.4f}")

# %%
if HAVE_MPL:
    fig, ax = plt.subplots(figsize=(4.5, 4.5))
    t = cal[cal["n"] > 0]
    ax.plot([0, 1], [0, 1], "--", color="gray", lw=1, label="hiệu chuẩn hoàn hảo")
    ax.plot(t["conf_mean"], t["acc"], "o-", label="nhánh B (validation)")
    for _, r in t.iterrows():
        ax.annotate(int(r["n"]), (r["conf_mean"], r["acc"]), fontsize=7,
                    textcoords="offset points", xytext=(3, -8))
    ax.set_xlabel("confidence trung bình dự đoán")
    ax.set_ylabel("tỷ lệ y=1 thực tế")
    ax.set_title(f"Reliability — nhánh B\nECE={ECE:.4f}  MCE={MCE:.4f}"
                 + ("  (post-Platt)" if platt else ""))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.legend(loc="lower right", fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "pha5_reliability_B.png", dpi=130)
    print("→ pha2out/pha5_reliability_B.png")

# %% [markdown]
# ## 3a. §7.2 — Precision từng rule (từ Pha 4A, đo trên TRAIN)
#
# `RULE_PREC` nạp từ `rule_precision_train.json` (Pha 4A). Đo trên TRAIN để
# không leak label validation vào công thức Nhánh A đã fit.

# %%
if "branch_a_applicable" not in df.columns:
    raise SystemExit("⛔ features_split.jsonl thiếu cột 'branch_a_applicable'/'decisive_*' — "
                     "chạy lại scripts/pha2_collect.go (bản có decisive match) trước.")

df["branch_a_applicable"] = df["branch_a_applicable"].fillna(False).astype(bool)
if RULE_PREC:
    lo = sorted(RULE_PREC, key=lambda r: RULE_PREC[r])[:8]
    print(f"§7.2: {len(RULE_PREC)} rule (train). 8 thấp nhất:",
          {r: round(RULE_PREC[r], 3) for r in lo})
else:
    print("⚠️ RULE_PREC rỗng — chạy scripts/notebooks/pha4a_fit.py trước để có "
          "rule_precision_train.json (fp_risk sẽ dùng prior).")

# %% [markdown]
# ## 3. FileConfidence cho toàn bộ validation + hold-out (§5.2)
#
# Route §4.3: **B** → `sigmoid(z)` (công thức 4.2, Pha 4) · **A** → Match-based ·
# **short** → `high_default` · **error** → NaN (re-extract/manual, ngoài phễu).

# %%
LVL_IDX_S = pd.Series(LVL_IDX)
df["pred_idx"] = df["predicted_level"].map(LVL_IDX).fillna(0).astype(int)
df["gt_idx"] = df["ground_truth_level"].map(LVL_IDX).fillna(0).astype(int)


def file_confidence(frame: pd.DataFrame) -> np.ndarray:
    """§4.3 route: B → công thức 4.2 · A → Match-based · short → high_default ·
    error → NaN (route re-extract/manual, ngoài phễu)."""
    br = frame["branch"].to_numpy()
    out = np.full(len(frame), np.nan)
    isB, isA, isShort = br == "B", br == "A", br == "short"
    if isB.any():
        cb = file_confidence_B(frame[isB])
        out[isB] = apply_platt(cb) if platt else cb
    if isA.any():
        out[isA] = file_confidence_A(frame[isA])
    out[isShort] = HIGH_DEFAULT_VAL
    # branch == "error" → giữ NaN (không route vào phễu Presidio bình thường)
    return out


for part in ("validation", "holdout"):
    m = df["split"] == part
    df.loc[m, "file_confidence"] = file_confidence(df[m])

val = df[df["split"] == "validation"].copy()
n_err = int((val["branch"] == "error").sum())
print(val.groupby("branch")["file_confidence"].describe()[["count", "mean", "min", "max"]])
if n_err:
    print(f"→ {n_err} file validation route 're-extract_or_manual' (branch=error) — "
          "LOẠI khỏi quét threshold/ngân sách phễu (§4.3).")

# %% [markdown]
# ## 4. Quét threshold (§5.3) + chọn (§5.4)
#
# Phễu 4 tầng theo `t1 > t2 > t3` (FileConfidence cao = tự tin PUBLIC = tầng rẻ):
# `conf ≥ t1` → Tier1 · `t2 ≤ conf < t1` → Tier2 · `t3 ≤ conf < t2` → Tier3 · `conf < t3` → Tier4.
#
# **miss thật recall** = trong các file engine **UNDER-classify** (`gt_idx > pred_idx`
# — nhãn thật CAO HƠN engine chấm), tỷ lệ **KHÔNG** rơi Tier1 (được leo thang để
# tầng đắt hơn có cơ hội sửa). Đây là "miss thật": file nhạy cảm bị engine đánh
# giá thấp mà FileConfidence vẫn cho qua tầng rẻ.
# - nhánh B (predicted ≈ PUBLIC): `gt_idx > 0` ⟺ `y == 0` (khớp bản trước).
# - nhánh A: bắt ca engine chấm CONFIDENTIAL nhưng thật ra SECRET.
# `PHA5_MISS_STRICT=1` → chỉ tính miss khi lệch ≥ 2 cấp. `caught_if_tier_ge` chỉnh
# ngưỡng "được coi là bắt".

# %%
CAUGHT_IF_TIER_GE = int(os.environ.get("PHA5_CAUGHT_TIER", "2"))  # 2 = không ở Tier1
MISS_MIN_GAP = 2 if os.environ.get("PHA5_MISS_STRICT", "") == "1" else 1


def prod_weights(frame: pd.DataFrame) -> np.ndarray:
    """w[i] = PROD_PRIOR[gt_level] / freq_corpus[gt_level]. Chuẩn hóa Σw = n.
    REWEIGHT=0 → mọi w = 1 (corpus thô)."""
    if not REWEIGHT:
        return np.ones(len(frame))
    gi = frame["gt_idx"].to_numpy()
    freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
    w = np.array([PROD_PRIOR[g] / freq[g] for g in gi])
    return w * (len(w) / w.sum())


def assign_tier(conf: np.ndarray, t1: float, t2: float, t3: float) -> np.ndarray:
    tier = np.full(len(conf), 4)
    tier[conf >= t3] = 3
    tier[conf >= t2] = 2
    tier[conf >= t1] = 1
    return tier


def eval_thresholds(frame: pd.DataFrame, t1: float, t2: float, t3: float) -> dict:
    conf = frame["file_confidence"].to_numpy()
    tier = assign_tier(conf, t1, t2, t3)
    w = prod_weights(frame)
    W = w.sum()
    dist = [float(w[tier == k].sum() / W) for k in (1, 2, 3, 4)]
    budget_l1 = float(np.abs(np.array(dist) - np.array(BUDGET)).sum())
    sens = (frame["gt_idx"].to_numpy() - frame["pred_idx"].to_numpy()) >= MISS_MIN_GAP
    ws = w[sens].sum()
    caught = w[(tier >= CAUGHT_IF_TIER_GE) & sens].sum()
    recall = float(caught / ws) if ws > 0 else float("nan")
    return dict(t1=t1, t2=t2, t3=t3, n=len(frame), n_sensitive=int(sens.sum()),
                tier1=dist[0], tier2=dist[1], tier3=dist[2], tier4=dist[3],
                budget_l1=budget_l1, miss_recall=recall)


val_funnel = val[val["branch"] != "error"].copy()   # branch=error → ngoài phễu (§4.3)


def confidence_cut_table(frame: pd.DataFrame, thresholds=(0.7, 0.8, 0.85, 0.9)) -> pd.DataFrame:
    """Nhóm conf ≥ ngưỡng: % file (reweight prod) + đúng/over-safe/under-leak +
    leak-recall (tỷ lệ file under-classify KHÔNG lọt nhóm)."""
    f = frame[frame["branch"] != "error"]
    c = f["file_confidence"].to_numpy()
    gi, pi = f["gt_idx"].to_numpy(), f["pred_idx"].to_numpy()
    w = prod_weights(f)
    under_all = w[(gi - pi) >= MISS_MIN_GAP].sum()
    rows = []
    for t in thresholds:
        a_ = c >= t
        wa = w[a_].sum()
        if wa == 0:
            continue
        sg, sp = gi[a_], pi[a_]
        wsel = w[a_]
        under_in = w[a_ & ((gi - pi) >= MISS_MIN_GAP)].sum()
        rows.append(dict(threshold=t, pct_file=wa / w.sum(),
                         exact=wsel[sg == sp].sum() / wa, over_safe=wsel[sg < sp].sum() / wa,
                         under_leak=wsel[sg > sp].sum() / wa,
                         leak_recall=(1 - under_in / under_all) if under_all else float("nan")))
    return pd.DataFrame(rows)


cut_val = confidence_cut_table(val)
cut_ho = confidence_cut_table(df[df["split"] == "holdout"])
print("\n=== §3b — Nhóm conf ≥ ngưỡng (reweight production) ===")
print("validation:"); print(cut_val.round(4).to_string(index=False))
print("holdout:   "); print(cut_ho.round(4).to_string(index=False))

grid = np.round(np.arange(GRID_LO, GRID_HI + 1e-9, GRID_STEP), 4)
scan = []
for i, t1 in enumerate(grid):
    for t2 in grid[:i]:
        for t3 in grid[grid < t2]:
            scan.append(eval_thresholds(val_funnel, float(t1), float(t2), float(t3)))
scan = pd.DataFrame(scan)
scan.to_csv(OUT_DIR / "pha5_threshold_scan.csv", index=False)
print(f"Quét {len(scan)} bộ (t1,t2,t3). Ngân sách mục tiêu: {BUDGET} | "
      f"reweight production ({PROD_PRIOR}): {'BẬT' if REWEIGHT else 'TẮT'}")

BUDGET_L1_MAX = float(os.environ.get("PHA5_BUDGET_L1_MAX", "0.30"))  # L1 tổng cho phép lệch ngân sách

feasible = scan[scan["miss_recall"] >= RECALL_TARGET].copy()
no_recall = feasible.empty
best_feasible_l1 = float(feasible["budget_l1"].min()) if not no_recall else float("nan")
budget_far = (not no_recall) and best_feasible_l1 > BUDGET_L1_MAX
conflict = no_recall or budget_far

if no_recall:
    print(f"\n⛔ KHÔNG bộ threshold nào đạt recall ≥ {RECALL_TARGET}.")
    ranked = scan.sort_values(["miss_recall", "budget_l1"], ascending=[False, True])
elif budget_far:
    print(f"\n⛔ MÂU THUẪN §5.4: bộ threshold đạt recall ≥ {RECALL_TARGET} có |Δngân sách| "
          f"nhỏ nhất = {best_feasible_l1:.3f} > {BUDGET_L1_MAX} — không thể vừa đạt recall vừa "
          f"khớp ngân sách 70/20/5/5.")
    ranked = feasible.sort_values(["budget_l1", "miss_recall"], ascending=[True, False])
else:
    ranked = feasible.sort_values(["budget_l1", "miss_recall"], ascending=[True, False])
chosen = ranked.iloc[0].to_dict()

if conflict:
    print("→ Đây là tín hiệu rule set/engine CHƯA đạt độ chính xác kỳ vọng (§5.4). "
          "BÁO chủ sở hữu rule set. Bộ dưới đây chỉ là 'ít tệ nhất', KHÔNG phải final.")

# Đường đánh đổi tier1 vs recall (theo từng t1)
tradeoff = (scan.groupby("t1").apply(lambda g: g.loc[g["tier1"].idxmax()])
            [["tier1", "miss_recall"]].reset_index())
print("\nĐánh đổi Tier1% vs miss-recall (max Tier1 tại mỗi t1):")
print(tradeoff.round(3).to_string(index=False))
print("\nTop 10 ứng viên (đạt recall, min lệch ngân sách):")
print(ranked.head(10).round(4).to_string(index=False))
print("\nCHỌN:", {k: round(v, 4) if isinstance(v, float) else v for k, v in chosen.items()})

# %% [markdown]
# ## 5. Đánh giá cuối trên hold-out — CHẠY ĐÚNG MỘT LẦN (§5.5)

# %%
ho = df[df["split"] == "holdout"].copy()
ho_funnel = ho[ho["branch"] != "error"].copy()
ho_err = int((ho["branch"] == "error").sum())
holdout_eval = eval_thresholds(ho_funnel, chosen["t1"], chosen["t2"], chosen["t3"])
holdout_eval["n_reextract"] = ho_err
print("HOLD-OUT:", {k: round(v, 4) if isinstance(v, float) else v for k, v in holdout_eval.items()})

hoB = ho[ho["branch"] == "B"].copy()
hoB["conf"] = file_confidence_B(hoB)
if platt:
    hoB["conf"] = apply_platt(hoB["conf"].to_numpy())
cal_ho = calibration_table(hoB["conf"].to_numpy(), hoB["y"].to_numpy(), N_BUCKETS)
ECE_ho, MCE_ho = ece_mce(cal_ho, len(hoB))
print(f"HOLD-OUT ECE nhánh B = {ECE_ho:.4f}  MCE = {MCE_ho:.4f}")

# %% [markdown]
# ## 6. Lưu kết quả + report

# %%
def _ruleset_version() -> dict:
    def sh(c):
        try:
            return subprocess.check_output(c, text=True).strip()
        except Exception:
            return None
    return {"git_head": sh(["git", "rev-parse", "HEAD"]),
            "git_describe": sh(["git", "describe", "--tags", "--always", "--dirty"]),
            "pha4_model_ruleset": model.get("ruleset_version")}


now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
result = {
    "created_utc": now.isoformat(),
    "phase": "pha5",
    "pha4_model": MODEL_JSON,
    "min_length": MIN_LENGTH,
    "err_threshold": ERR_THRESHOLD,
    "high_default": HIGH_DEFAULT_VAL,
    "route_4_3": {"A": "match-based", "B": "formula 4.2", "short": "high_default", "error": "re-extract/manual (ngoài phễu)"},
    "ece_validation_B": ECE, "mce_validation_B": MCE, "ece_ok": bool(ece_ok),
    "n_buckets": N_BUCKETS,
    "platt": platt,
    "budget_target": BUDGET,
    "prod_prior": PROD_PRIOR,
    "reweight_to_production": REWEIGHT,
    "recall_target": RECALL_TARGET,
    "caught_if_tier_ge": CAUGHT_IF_TIER_GE,
    "miss_min_gap": MISS_MIN_GAP,
    "miss_definition": "gt_idx - pred_idx >= miss_min_gap (engine under-classify)",
    "chosen_thresholds": {"t1": chosen["t1"], "t2": chosen["t2"], "t3": chosen["t3"]},
    "chosen_validation": {k: chosen[k] for k in
                          ("tier1", "tier2", "tier3", "tier4", "budget_l1", "miss_recall", "n_sensitive")},
    "budget_recall_conflict": bool(conflict),
    "conflict_reason": ("no_threshold_meets_recall" if no_recall
                        else "budget_far" if budget_far else None),
    "best_feasible_budget_l1": None if no_recall else best_feasible_l1,
    "budget_l1_max_tol": BUDGET_L1_MAX,
    "tradeoff_tier1_vs_recall": tradeoff.round(4).to_dict("records"),
    "confidence_cut_validation": cut_val.round(4).to_dict("records"),
    "confidence_cut_holdout": cut_ho.round(4).to_dict("records"),
    "holdout_eval": holdout_eval,
    "ece_holdout_B": ECE_ho, "mce_holdout_B": MCE_ho,
    "tier_names": TIER_NAMES,
    "nhanh_A": {
        "source": ("pha4a_model.json (fit logistic)" if A_MODEL is not None
                   else "fallback hand-tuned clamp01(base+corro-penalty)"),
        "pha4a_sanity_ok": (A_MODEL or {}).get("sanity_ok"),
        "pha4a_ece_validation": (A_MODEL or {}).get("ece_validation"),
        "gamma0_by_domain": (A_MODEL or {}).get("gamma0_by_domain"),
        "coefficients": (A_MODEL or {}).get("coefficients"),
        "rule_precision_file": "rule_precision_train.json",
        "n_rules_precision": len(RULE_PREC),
    },
    "ruleset_version": _ruleset_version(),
}
(OUT_DIR / "pha5_result.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
gitshort = (result["ruleset_version"]["git_head"] or "nogit")[:8]
vpath = OUT_DIR / "models" / f"pha5_result_{gitshort}_{now.strftime('%Y%m%dT%H%M%SZ')}.json"
vpath.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")


def _md() -> str:
    L = ["# Pha 5 — ECE & chọn threshold\n"]
    L.append(f"- model Pha 4: `{MODEL_JSON}` | route §4.3: `min_length={MIN_LENGTH}`, "
             f"`err_threshold={ERR_THRESHOLD}`, `high_default={HIGH_DEFAULT_VAL:.3f}`")
    L.append(f"- branch (validation): {pd.Series(val['branch']).value_counts().to_dict()} "
             f"— `error` LOẠI khỏi phễu (re-extract/manual)")
    L.append(f"- ngân sách phễu mục tiêu (freeze doc mục 3): **{BUDGET}** → {TIER_NAMES}")
    L.append(f"- reweight về phân bố production {PROD_PRIOR}: **{'BẬT' if REWEIGHT else 'TẮT'}** "
             f"(corpus test cân bằng 25%/level ≠ production; mỗi file w = prior[gt]/freq_corpus[gt])")
    L.append(f"- recall target miss thật: **{RECALL_TARGET}** (⚠️ chưa chốt Pha 0)\n")

    L.append("## §5.1 — ECE nhánh B (validation)\n")
    L.append(f"- **ECE = {ECE:.4f}**, MCE = {MCE:.4f} — {'✅ đạt' if ece_ok else '⚠️ vượt'} ngưỡng {ECE_MAX_OK}")
    if platt:
        L.append(f"- Platt scaling áp dụng: a={platt['a']:.3f}, b={platt['b']:.3f}")
    L.append(f"- reliability diagram: `pha5_reliability_B.png`\n" if HAVE_MPL else "- (matplotlib thiếu — không có PNG)\n")
    L.append("| bucket | khoảng | n | conf TB | acc thực tế | \\|gap\\| |")
    L.append("|---|---|---|---|---|---|")
    for _, r in cal.iterrows():
        if r["n"] == 0:
            L.append(f"| {int(r['bucket'])} | [{r['lo']:.1f},{r['hi']:.1f}) | 0 | — | — | — |")
        else:
            L.append(f"| {int(r['bucket'])} | [{r['lo']:.1f},{r['hi']:.1f}) | {int(r['n'])} | "
                     f"{r['conf_mean']:.3f} | {r['acc']:.3f} | {r['gap']:.3f} |")

    L.append("\n## §3b — Nhóm FileConfidence ≥ ngưỡng (mục tiêu: ~70% file @ conf > 0.8, chính xác)\n")
    L.append("*reweight về phân bố production. `under_leak` = file engine chấm THẤP hơn thật (rò lọt nếu chỉ regex).*\n")
    for tag, cut in (("validation", cut_val), ("hold-out", cut_ho)):
        L.append(f"\n**{tag}**\n")
        L.append("| ngưỡng | % file | đúng | over (an toàn) | **under (rò lọt)** | leak-recall |")
        L.append("|---|---|---|---|---|---|")
        for _, r in cut.iterrows():
            L.append(f"| ≥ {r['threshold']:.2f} | **{r['pct_file']:.1%}** | {r['exact']:.1%} | "
                     f"{r['over_safe']:.1%} | **{r['under_leak']:.1%}** | {r['leak_recall']:.2f} |")
    _c08 = cut_ho[cut_ho["threshold"] == 0.8]
    if len(_c08):
        r = _c08.iloc[0]
        hit70 = "✅ ĐẠT" if r["pct_file"] >= 0.68 else "✗ CHƯA"
        L.append(f"\n> **Tại conf > 0.8 (hold-out): {r['pct_file']:.1%} file** {hit70} mục tiêu 70%. "
                 f"Nhóm đó: {r['exact']:.1%} đúng + {r['over_safe']:.1%} over-safe = "
                 f"**{(r['exact']+r['over_safe']):.1%} không rò lọt**, {r['under_leak']:.1%} rò lọt "
                 f"(leak-recall {r['leak_recall']:.2f}).")

    L.append("\n## §5.3–5.4 — Quét & chọn threshold\n")
    L.append(f"- Quét {len(scan)} bộ (grid {GRID_LO}–{GRID_HI} step {GRID_STEP}); "
             f"đầy đủ: `pha5_threshold_scan.csv`")
    L.append(f"- miss thật recall = tỷ lệ file engine under-classify (`gt_idx − pred_idx ≥ {MISS_MIN_GAP}`) "
             f"**không** ở Tier1 (leo thang ≥ Tier{CAUGHT_IF_TIER_GE})")

    L.append("\n### Đường đánh đổi Tier1% ↔ miss-recall (max Tier1 tại mỗi t1)\n")
    L.append("| t1 | Tier1% (tối đa) | miss recall |\n|---|---|---|")
    for _, r in tradeoff.iterrows():
        L.append(f"| {r['t1']:.2f} | {r['tier1']:.3f} | {r['miss_recall']:.3f} |")

    if conflict:
        reason = (f"KHÔNG bộ nào đạt recall ≥ {RECALL_TARGET}" if no_recall else
                  f"bộ đạt recall ≥ {RECALL_TARGET} có |Δngân sách| nhỏ nhất = {best_feasible_l1:.3f} "
                  f"> {BUDGET_L1_MAX} (Tier1 ~{chosen['tier1']:.0%} vs mục tiêu {BUDGET[0]:.0%})")
        L.append(f"\n> ⛔ **MÂU THUẪN §5.4**: {reason}. Hai mục tiêu (khớp ngân sách 70/20/5/5 vs "
                 "recall ≥ target) **không cùng đạt được** — FileConfidence không tách đủ mạnh "
                 "giữa file an toàn và file nhạy cảm bị under-classify.\n>\n> **Đây là tín hiệu rule "
                 "set/engine chưa đạt độ chính xác kỳ vọng** — BÁO chủ sở hữu rule set, KHÔNG ép "
                 "threshold để né vấn đề gốc. Bộ chọn dưới đây chỉ là 'ít tệ nhất' để tham chiếu, "
                 "**KHÔNG phải final**.\n")
    L.append("\n### Top ứng viên\n")
    L.append("| t1 | t2 | t3 | Tier1 | Tier2 | Tier3 | Tier4 | \\|Δngân sách\\| | miss recall |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for _, r in ranked.head(10).iterrows():
        L.append(f"| {r['t1']:.2f} | {r['t2']:.2f} | {r['t3']:.2f} | {r['tier1']:.3f} | {r['tier2']:.3f} "
                 f"| {r['tier3']:.3f} | {r['tier4']:.3f} | {r['budget_l1']:.3f} | {r['miss_recall']:.3f} |")
    L.append(f"\n**CHỌN**: t1={chosen['t1']:.2f}, t2={chosen['t2']:.2f}, t3={chosen['t3']:.2f}  "
             f"(Δngân sách={chosen['budget_l1']:.3f}, miss recall={chosen['miss_recall']:.3f})")
    if no_recall:
        rationale = "recall không đạt ở đâu → chọn max recall rồi min lệch ngân sách."
    elif budget_far:
        rationale = (f"trong các bộ đạt recall ≥ {RECALL_TARGET}, chọn bộ min lệch ngân sách — "
                     f"nhưng lệch vẫn = {chosen['budget_l1']:.2f} (KHÔNG khớp 70/20/5/5). "
                     "**Threshold này KHÔNG phải final** (xem cảnh báo §5.4 trên).")
    else:
        rationale = "trong các bộ đạt recall target, chọn bộ lệch ngân sách nhỏ nhất (§5.4)."
    L.append("- Lý do: " + rationale)

    L.append("\n## §5.5 — Hold-out (chạy 1 lần)\n")
    he = holdout_eval
    L.append("| chỉ số | hold-out | mục tiêu Pha 0 |")
    L.append("|---|---|---|")
    L.append(f"| Tier1 (Regexing) | {he['tier1']:.3f} | {BUDGET[0]:.2f} |")
    L.append(f"| Tier2 (Presidio) | {he['tier2']:.3f} | {BUDGET[1]:.2f} |")
    L.append(f"| Tier3 (LLM offline) | {he['tier3']:.3f} | {BUDGET[2]:.2f} |")
    L.append(f"| Tier4 (AI online) | {he['tier4']:.3f} | {BUDGET[3]:.2f} |")
    L.append(f"| miss thật recall | {he['miss_recall']:.3f} | ≥ {RECALL_TARGET} |")
    L.append(f"| ECE nhánh B | {ECE_ho:.4f} | ≤ {ECE_MAX_OK} |")
    gap_v_h = abs(ECE - ECE_ho)
    L.append(f"\n- ECE validation vs hold-out lệch {gap_v_h:.4f} — "
             + ("nhất quán ✅" if gap_v_h < 0.03 else "⚠️ lệch đáng kể, nghi overfit vào validation."))

    L.append("\n## Version\n")
    rv = result["ruleset_version"]
    L.append(f"- git HEAD: `{rv['git_head']}` (`{rv['git_describe']}`)")
    L.append(f"- kết quả: `pha5_result.json` + versioned `{vpath.as_posix()}`")
    L.append("\n## Nhánh A — Match-based confidence\n")
    if A_MODEL is not None:
        g = A_MODEL["coefficients"]
        L.append(f"- **Fit ở Pha 4A** (`pha4a_model.json`) — target=`{A_MODEL.get('target_mode', '?')}` "
                 f"({A_MODEL.get('target', '')}), sanity_ok={A_MODEL['sanity_ok']}, "
                 f"ECE(validation)={A_MODEL['ece_validation']:.4f}")
        terms = " ".join(f"{g[s['name']]:+.3f}·{s['name']}" for s in A_MODEL.get("feature_spec", [])
                         if g.get(s["name"], 0) != 0)
        L.append(f"- `z_A = γ0[domain] {terms}`")
        L.append(f"- γ0[domain]: " + ", ".join(f"{d}={v:+.3f}" for d, v in
                 (A_MODEL.get('gamma0_by_domain') or {}).items()))
        L.append(f"- `risk = 1 − min(precision §7.2)`, precision từ `rule_precision_train.json` "
                 f"({len(RULE_PREC)} rule, đo trên TRAIN)")
    else:
        L.append(f"- **Fallback hand-tuned** (chưa có pha4a_model.json): "
                 f"`clamp01(base_score + corro − {FP_PENALTY_SCALE}·fp_risk)`")
    return "\n".join(L) + "\n"


(OUT_DIR / "pha5_report.md").write_text(_md(), encoding="utf-8")
print(f"\n✅ Lưu: {OUT_DIR}/{{pha5_report.md, pha5_result.json, pha5_threshold_scan.csv"
      + (", pha5_reliability_B.png" if HAVE_MPL else "") + "}}")
print(f"   versioned: {vpath}")
if conflict:
    sys.exit(4)
