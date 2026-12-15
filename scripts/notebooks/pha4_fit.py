# %% [markdown]
# # Pha 4 — Fit logistic regression nhánh B (công thức 4.2)
#
# Ước lượng **β0(domain), β1..β8** bằng MLE trên tập **train ∩ nhánh B §4.3**.
# Đây *là* công thức 4.2 — không phải bước riêng rồi gán số vào công thức khác.
#
# ```
# z = β0[domain]                                  # §4.5: intercept riêng từng domain
#   + β1·φ(keyword_hit_no_match_primary_rules)     # rule có PRIMARY keyword hit, 0 match
#   + β2·φ(validator_fail_count)
#   + β4·φ(proximity_reject_count)
#   + β5·φ(negation_suppress + negation_downgrade)
#   + β6·φ(level_gate_downgrade_count)
#   + β7·doc_context_discount_applied             # 0/1, KHÔNG áp φ
#   + β8·φ(unstructured_numeric_density)
#   + β9·φ(always_secret_lexicon_hit_no_rule)      # Lối B (Pha 2026-09-14)
#   + β10·φ(compound_near_miss_score)              # Lối B — "compound_near_threshold" (tái dùng S2/Pha 8)
#   + β11·φ(identifier_volume_near_gate)           # Lối B
# φ(x) = 1 − exp(−x/k)          # k theo phân vị của feature trên train-B
# FileConfidence_B = sigmoid(z) # y = 1 ⇔ ground_truth_level == PUBLIC
# ```
#
# **β3 (`context_required_skip`) BỎ HẲN** — feature này có "sàn" ~40 trên mọi
# file (đếm rule vô can), đo verbosity không phải near-miss; `require_keyword_within`
# chỉ 2 rule dùng nên không có định nghĩa lại khả thi. Ghi chú cho chủ sở hữu thiết kế.
#
# **Prerequisites**
# 1. `pha2out/features_split.jsonl`  — từ `scripts/pha2_split.go` (bản có
#    `keyword_hit_no_match_primary_rules`)
# 2. `pha2out/pha3_base_rate.json`   — từ `scripts/pha3_base_rate.go`
#    (`beta0_init_by_domain`). `confirmed == false` (base rate < 99%) → cần
#    `PHA4_FORCE_FIT=1`; domain-intercept là cách xử lý lệch domain đã biết.
#
# **Đầu ra**: `pha2out/pha4_model.json` (+ versioned), `pha2out/pha4_fit_report.md`

# %%
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import pathlib
import subprocess
import sys

import numpy as np
import pandas as pd
import statsmodels.api as sm

# Windows console mặc định cp1252 — ép UTF-8 để in được β / φ / ⛔.
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ── Config (override qua biến môi trường) ────────────────────────────────────
FEATURES_SPLIT = os.environ.get("PHA4_IN", "pha2out/features_split.jsonl")
PHA3_JSON      = os.environ.get("PHA4_PHA3", "pha2out/pha3_base_rate.json")
OUT_DIR        = pathlib.Path(os.environ.get("PHA4_OUT", "pha2out"))
SPLIT          = os.environ.get("PHA4_SPLIT", "train")
MIN_LENGTH     = int(os.environ.get("PHA4_MIN_LENGTH", "200"))   # threshold_min_length sơ bộ (freeze doc mục 4)
PHI_PCTL       = float(os.environ.get("PHA4_PHI_PCTL", "75"))    # phân vị chọn k cho φ (§4.1)
ALPHA          = float(os.environ.get("PHA4_ALPHA", "0.05"))     # ngưỡng Wald (§4.3)
FORCE_FIT      = os.environ.get("PHA4_FORCE_FIT", "") == "1"     # bỏ qua cổng chặn Pha 3
DROP_FEATURES  = set(x for x in os.environ.get("PHA4_DROP", "").split(",") if x)  # loại feature trước khi fit (thử nghiệm)
DOMAIN_INTERCEPT = os.environ.get("PHA4_DOMAIN_INTERCEPT", "1") == "1"  # §4.5: β0 riêng theo domain (mặc định BẬT)

OUT_DIR.mkdir(parents=True, exist_ok=True)
(OUT_DIR / "models").mkdir(exist_ok=True)

# %% [markdown]
# ## β mapping — theo bảng §4.1 / thứ tự §4.4 (β3 đã bỏ)
#
# §4.4 kỳ vọng |βᵢ| (mọi βᵢ ≤ 0): **β5 > β4 ≈ β2 > β6 > β1 > β8 > β7**

# %%
# tên feature → cột nguồn trong features_split.jsonl (None = tổng hợp).
BETA_MAP = {
    "b1_keyword_hit_no_match_primary": "keyword_hit_no_match_primary_rules",  # rule có PRIMARY hit, 0 match
    "b2_validator_fail":               "validator_fail_count",
    # b3_context_required_skip: BỎ — đo verbosity không phải near-miss (xem header)
    "b4_proximity_reject":             "proximity_reject_count",
    "b5_negation":                     None,   # = negation_suppress_count + negation_downgrade_count
    "b6_level_gate_downgrade":         "level_gate_downgrade_count",
    "b8_unstructured_numeric_density": "unstructured_numeric_density",  # MẬT ĐỘ (§4.1), không phải count
    # ── Lối B (2026-09-14) — xem ke-hoach-tin-hieu-under-classification-nhanh-A.md
    # mục kết luận. "compound_near_threshold" TÁI DÙNG compound_near_miss_score
    # (đã có từ Pha 8/S2) — không phải cột mới.
    "b9_always_secret_lexicon_no_rule": "always_secret_lexicon_hit_no_rule",
    "b10_compound_near_threshold":      "compound_near_miss_score",
    "b11_identifier_volume_near_gate":  "identifier_volume_near_gate",
}
# β7 là feature NHỊ PHÂN (doc_context_discount_applied) — KHÔNG áp φ (§4.1).
BINARY_FEATURE = "b7_doc_context_discount_applied"
REMOVED_BY_DESIGN = ["b3_context_required_skip"]

# thứ tự |βᵢ| kỳ vọng (lớn → nhỏ), dùng cho sanity-check §4.4.
EXPECTED_ORDER = [
    "b5_negation",
    "b4_proximity_reject",
    "b2_validator_fail",
    "b6_level_gate_downgrade",
    "b1_keyword_hit_no_match_primary",
    "b8_unstructured_numeric_density",
    BINARY_FEATURE,
    # Lối B — chưa có prior thứ tự (feature mới), xếp cuối; sanity-check §4.4
    # chỉ hard-stop khi chúng vượt b4_proximity_reject (STRONGEST_STRUCTURAL),
    # đảo thứ tự giữa 3 feature mới với nhau/b8/b7 là advisory.
    "b9_always_secret_lexicon_no_rule",
    "b10_compound_near_threshold",
    "b11_identifier_volume_near_gate",
]

# %% [markdown]
# ## 1. Nạp dữ liệu + cổng chặn Pha 3

# %%
pha3 = json.loads(pathlib.Path(PHA3_JSON).read_text(encoding="utf-8"))
BETA0_INIT = float(pha3["beta0_init"])
BETA0_BY_DOMAIN_INIT = {d: float(v["beta0"]) for d, v in pha3.get("beta0_init_by_domain", {}).items()}
print(f"Pha 3: base_rate={pha3['base_rate']:.4f}  n_clean={pha3['n_clean']}  "
      f"confirmed={pha3['confirmed']}  β0_init={BETA0_INIT:.4f}")
if BETA0_BY_DOMAIN_INIT:
    print("β0_init theo domain:", {d: round(v, 3) for d, v in BETA0_BY_DOMAIN_INIT.items()})

if not pha3["confirmed"] and not FORCE_FIT:
    raise SystemExit(
        "⛔ Pha 3 chưa xác nhận (base rate ≤ ngưỡng). KHÔNG fit tiếp.\n"
        "   Xử lý phần chẩn đoán trong pha3_base_rate.md trước, hoặc đặt "
        "PHA4_FORCE_FIT=1 (domain-intercept là cách xử lý lệch domain đã biết)."
    )

ERR_THRESHOLD = float(os.environ.get("PHA4_ERR_THRESHOLD", "0.30"))

df = pd.read_json(FEATURES_SPLIT, lines=True)


def resolve_branch(frame: pd.DataFrame) -> pd.Series:
    """Route §4.3: A (decisive/always-secret) → error (chunk_error) → short → B."""
    isA = frame["branch_a_applicable"].fillna(False).astype(bool) | \
        frame["has_always_secret_rule"].fillna(False).astype(bool)
    err = frame["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
    short = frame["file_effective_length"] < MIN_LENGTH
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


df["branch"] = resolve_branch(df)
tr = df[df["split"] == SPLIT].copy()

# Nhánh B = §4.3: quét đủ, không quá ngắn, không lỗi extraction, KHÔNG decisive.
b = tr[tr["branch"] == "B"].copy()
b["y"] = (b["ground_truth_level"] == "PUBLIC").astype(int)

print(f"{SPLIT}: {len(tr)} dòng | nhánh B: {len(b)} | y=1 (PUBLIC): {int(b['y'].sum())} "
      f"({b['y'].mean():.4f})")
if len(b) < 200:
    print("⚠️  nhánh B < 200 mẫu — hệ số sẽ thiếu ổn định.")

# ── §4.5 — dummy intercept theo domain (shared slopes β1..β8) ────────────────
DOMAINS = sorted(b["domain"].dropna().unique())
REF_DOMAIN = DOMAINS[0] if DOMAINS else None
dom_dummies = None
if DOMAIN_INTERCEPT and len(DOMAINS) > 1:
    dom_dummies = pd.get_dummies(b["domain"], prefix="dom", drop_first=True).astype(float)
    dom_dummies.index = b.index
    print(f"§4.5: intercept riêng theo domain (ref={REF_DOMAIN}); "
          f"offset cols = {list(dom_dummies.columns)}")


def domain_start(cols_X: list[str]) -> np.ndarray:
    """start_params: const = β0[ref domain], mỗi dom_<d> = β0[d] − β0[ref]."""
    s = np.zeros(len(cols_X))
    ref_b0 = BETA0_BY_DOMAIN_INIT.get(REF_DOMAIN, BETA0_INIT)
    if "const" in cols_X:
        s[cols_X.index("const")] = ref_b0
    for i, c in enumerate(cols_X):
        if c.startswith("dom_"):
            d = c[len("dom_"):]
            s[i] = BETA0_BY_DOMAIN_INIT.get(d, BETA0_INIT) - ref_b0
    return s

# %% [markdown]
# ## 2. Xây feature thô + φ saturation (§4.1)
#
# `k` khởi tạo = phân vị `PHI_PCTL` của feature trên train-B. Nếu phân vị = 0
# (feature thưa), lùi về trung bình các giá trị dương. Nếu vẫn 0 (feature toàn 0
# trên train-B) → **loại** (hằng số, không mang thông tin).

# %%
raw = pd.DataFrame(index=b.index)
for name, col in BETA_MAP.items():
    if col is None:  # b5 = suppress + downgrade
        raw[name] = b["negation_suppress_count"] + b["negation_downgrade_count"]
    else:
        raw[name] = b[col]

phi_k: dict[str, float] = {}
dropped_constant: list[str] = []
phi = pd.DataFrame(index=b.index)
for name in raw.columns:
    x = raw[name].to_numpy(dtype=float)
    k = float(np.percentile(x, PHI_PCTL))
    if k <= 0:
        pos = x[x > 0]
        k = float(pos.mean()) if pos.size else 0.0
    if k <= 0:
        dropped_constant.append(name)
        continue
    phi_k[name] = k
    phi[name] = 1.0 - np.exp(-x / k)

b7 = (b["doc_context_discount_count"] > 0).astype(int)
b7.name = BINARY_FEATURE

print("φ k per feature:", {k: round(v, 3) for k, v in phi_k.items()})
if dropped_constant:
    print("Loại (hằng số / toàn 0 trên train-B):", dropped_constant)

# %% [markdown]
# ## 3. Fit đầy đủ (§4.2) — intercept khởi tạo từ Pha 3

# %%
def fit_logit(cols: list[str], y: np.ndarray):
    """Fit logistic. Luôn thêm dummy intercept theo domain (§4.5) nếu bật.
    start_params từ β0 Pha 3 theo domain.

    Trả về (results, X, method):
      - "mle"   : MLE hội tụ, std err/p-value hữu hạn → §4.3 Wald dùng được.
      - "ridge" : perfect/quasi separation → GLM ridge (L2). KHÔNG có inference.
    """
    parts = [phi[[c for c in cols if c in phi.columns]]]
    if BINARY_FEATURE in cols:
        parts.append(b7)
    X = pd.concat(parts, axis=1)
    if dom_dummies is not None:
        X = pd.concat([X, dom_dummies], axis=1)
    X = sm.add_constant(X, has_constant="add").astype(float)
    start = domain_start(list(X.columns))
    for m in ("newton", "bfgs"):
        try:
            res = sm.Logit(y, X).fit(start_params=start, method=m, maxiter=200, disp=False)
            if np.all(np.isfinite(res.bse)) and res.mle_retvals.get("converged", True):
                return res, X, "mle"
        except Exception as e:  # PerfectSeparationError, singular Hessian, ...
            last = e
    print(f"   ↪ MLE không ổn định ({type(locals().get('last', Exception())).__name__}); "
          "dùng GLM ridge α=1e-3 (inference không khả dụng)")
    res = sm.GLM(y, X, family=sm.families.Binomial()).fit_regularized(
        alpha=1e-3, L1_wt=0.0, start_params=start)
    return res, X, "ridge"


# cột "slope" = feature cần kiểm định dấu/ý nghĩa (KHÔNG gồm const, dom_*).
SLOPE_COLS = [c for c in (list(phi.columns) + [BINARY_FEATURE]) if c not in DROP_FEATURES]
INTERCEPT_COLS = ["const"] + (list(dom_dummies.columns) if dom_dummies is not None else [])
if DROP_FEATURES:
    print(f"PHA4_DROP: loại trước fit {sorted(DROP_FEATURES)}")
res_full, X_full, method_full = fit_logit(SLOPE_COLS, b["y"].to_numpy())
print(f"[full] method={method_full}")
try:
    print(res_full.summary())
except Exception:
    print(dict(zip(X_full.columns, res_full.params)))

# %% [markdown]
# ## 4. Loại feature: SAI DẤU (§4.4) rồi KHÔNG Ý NGHĨA (§4.3)
#
# Mọi βᵢ (i ≥ 1) kỳ vọng ≤ 0 (near-miss → giảm log-odds PUBLIC). Mỗi vòng:
# 1. nếu có feature `coef > 0` (sai dấu) → loại feature dương "mạnh" nhất
# 2. ngược lại nếu có feature `p > α` → loại feature p lớn nhất
# refit, lặp. Feature bị loại ⇒ β = 0 (không "giữ cho chắc"). `const` / `dom_*`
# (intercept) miễn kiểm định.

# %%
cols = list(SLOPE_COLS)
dropped_insig: list[tuple[str, float]] = []
dropped_wrong_sign: list[tuple[str, float]] = []
res, X, method = res_full, X_full, method_full
while len(cols) > 0:
    res, X, method = fit_logit(cols, b["y"].to_numpy())
    if method != "mle":
        print("   ⚠️ ridge — p-value không đáng tin, dừng elimination.")
        break
    slope_p = res.params.drop(INTERCEPT_COLS, errors="ignore")
    pos = slope_p[slope_p > 0]
    if len(pos):  # (1) sai dấu — ưu tiên loại
        worst = pos.abs().idxmax()
        print(f"   loại {worst}  (SAI DẤU, β=+{res.params[worst]:.3f})")
        dropped_wrong_sign.append((worst, float(res.params[worst])))
        cols.remove(worst)
        continue
    pv = res.pvalues.drop(INTERCEPT_COLS, errors="ignore")
    worst = pv.idxmax()
    if pv[worst] <= ALPHA:
        break
    print(f"   loại {worst}  (p={pv[worst]:.3f} > {ALPHA})")
    dropped_insig.append((worst, float(pv[worst])))
    cols.remove(worst)

res_final, X_final, method_final = res, X, method
params = res_final.params
pvals = res_final.pvalues if method_final == "mle" else pd.Series(np.nan, index=params.index)
bse = res_final.bse if method_final == "mle" else pd.Series(np.nan, index=params.index)
kept_slopes = [c for c in params.index if c not in INTERCEPT_COLS]
print("\n[final] method =", method_final)
print(pd.DataFrame({"beta": params, "std_err": bse, "p_value": pvals}).round(4))

# β0 hiệu lực theo domain: const + offset
beta0_by_domain = {REF_DOMAIN: float(params.get("const", BETA0_INIT))}
for d in DOMAINS[1:]:
    beta0_by_domain[d] = float(params.get("const", BETA0_INIT)) + float(params.get(f"dom_{d}", 0.0))
print("β0 theo domain:", {d: round(v, 3) for d, v in beta0_by_domain.items()})

# %% [markdown]
# ## 5. Sanity-check §4.4 — hard-stop vs advisory
#
# **HARD STOP** (`sanity_ok=False`): còn feature giữ lại sai dấu; HOẶC feature
# yếu (β7 nhị phân) vượt feature cấu trúc mạnh nhất còn sống (β4 proximity_reject).
# **ADVISORY**: đảo thứ tự nhỏ giữa các feature đã đúng dấu + significant → ghi
# `order_notes`, không chặn.

# %%
abs_beta = params[kept_slopes].abs().sort_values(ascending=False)
actual_order = list(abs_beta.index)
expected_kept = [c for c in EXPECTED_ORDER if c in kept_slopes]
rank_act = {c: i for i, c in enumerate([c for c in actual_order if c in set(expected_kept)])}
inversions = [(a, b_) for i, a in enumerate(expected_kept) for b_ in expected_kept[i + 1:]
              if rank_act.get(a, 1e9) > rank_act.get(b_, -1)]

sanity_ok = True
hard_stop_reasons: list[str] = []
order_notes: list[str] = []

wrong_now = [c for c in kept_slopes if params[c] > 0]
if wrong_now:
    sanity_ok = False
    hard_stop_reasons.append(f"feature giữ lại còn sai dấu: {wrong_now} (không nên xảy ra sau §4)")

STRONGEST_STRUCTURAL = "b4_proximity_reject"
if STRONGEST_STRUCTURAL in kept_slopes and BINARY_FEATURE in kept_slopes:
    if abs_beta.get(BINARY_FEATURE, 0) > abs_beta.get(STRONGEST_STRUCTURAL, 0):
        sanity_ok = False
        hard_stop_reasons.append(f"|β7 doc_context| > |β4 proximity_reject| — feature yếu vượt feature mạnh nhất")

for a, b_ in inversions:
    order_notes.append(f"|{a}| < |{b_}| (kỳ vọng ngược) — cả hai đúng dấu & significant, chấp nhận")

print("Thứ tự |β| kỳ vọng :", expected_kept)
print("Thứ tự |β| thực tế :", actual_order)
print("SANITY_OK          :", sanity_ok)
for r in hard_stop_reasons:
    print("  ⛔", r)
for r in order_notes:
    print("  ℹ️ ", r)

# %% [markdown]
# ## 6. §4.5 — intercept theo domain (đã tích hợp vào model chính)
#
# `b2_validator_fail` / `b5_negation`: nếu bị loại → ghi rõ đây là hạn chế CẤU
# TRÚC của branch B, không phải fit sai.

# %%
dom_check = b.groupby("domain")["y"].agg(size="size", public_rate="mean")
dom_check["beta0_fit"] = [beta0_by_domain.get(d, np.nan) for d in dom_check.index]
dom_check["sigmoid(beta0)"] = 1 / (1 + np.exp(-dom_check["beta0_fit"]))
print(dom_check.round(4))

structural_zero = {}
for f in ("b2_validator_fail", "b5_negation"):
    if f in [x for x, _ in dropped_insig] + [x for x, _ in dropped_wrong_sign]:
        nz = int((raw[f] > 0).sum()) if f in raw.columns else 0
        structural_zero[f] = (f"n={nz}/{len(b)} file nonzero — hiếm trong branch B "
                              "(validator/negation thường kèm match → file rơi branch A). "
                              "β=0 là hạn chế CẤU TRÚC của tập, KHÔNG phải fit sai. "
                              "Cần corpus có nhiều ca 'validator_fail / negation là tín hiệu duy nhất'.")
for f, msg in structural_zero.items():
    print(f"  {f}: {msg}")

# %% [markdown]
# ## 7. Lưu model (versioned) + report

# %%
def _ruleset_version() -> dict:
    def sh(cmd):
        try:
            return subprocess.check_output(cmd, text=True).strip()
        except Exception:
            return None
    h = hashlib.sha256()
    for p in sorted(pathlib.Path("rules").rglob("*.yaml")):
        h.update(p.relative_to("rules").as_posix().encode())
        h.update(p.read_bytes())
    return {
        "git_head": sh(["git", "rev-parse", "HEAD"]),
        "git_describe": sh(["git", "describe", "--tags", "--always", "--dirty"]),
        "rules_yaml_sha256": h.hexdigest(),
        "expected_freeze_commit": "4c697c7",
        "expected_freeze_tag": "ruleset-freeze-2026-09",
    }

now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
final_betas = {c: float(params[c]) for c in params.index}
for name in list(BETA_MAP) + [BINARY_FEATURE] + REMOVED_BY_DESIGN:  # loại/removed → 0
    final_betas.setdefault(name, 0.0)

model = {
    "created_utc": now.isoformat(),
    "phase": "pha4",
    "formula": ("z = b0[domain] + b1*phi(keyword_hit_no_match_primary) + b2*phi(validator_fail)"
                " + b4*phi(proximity_reject) + b5*phi(negation_suppress+downgrade) + b6*phi(level_gate_downgrade)"
                " + b7*doc_context_discount_applied + b8*phi(unstructured_numeric_density)"
                " + b9*phi(always_secret_lexicon_hit_no_rule) + b10*phi(compound_near_miss_score)"
                " + b11*phi(identifier_volume_near_gate) ;"
                " phi(x)=1-exp(-x/k) ; FileConfidence_B=sigmoid(z) ; y=1<=>PUBLIC ;"
                " b3 removed_by_design ; b9-b11 = Loi B (2026-09-14)"),
    "fit_population": (f"split={SPLIT}, branch=B §4.3 (quét đủ, effLen>={MIN_LENGTH}, "
                      f"chunk_error_ratio<={ERR_THRESHOLD}, không decisive match)"),
    "n": int(len(b)),
    "n_public": int(b["y"].sum()),
    "base_rate_train_B": float(b["y"].mean()),
    "domain_intercept": bool(dom_dummies is not None),
    "ref_domain": REF_DOMAIN,
    "beta0_by_domain": beta0_by_domain,
    "beta0_init_pha3": BETA0_INIT,
    "beta0_init_by_domain": BETA0_BY_DOMAIN_INIT,
    "min_length": MIN_LENGTH,
    "err_threshold": ERR_THRESHOLD,
    "fit_method": method_final,
    "phi": {"def": "1 - exp(-x/k)", "pctl": PHI_PCTL, "k": phi_k},
    "beta_map": {k: (v or "negation_suppress_count+negation_downgrade_count") for k, v in BETA_MAP.items()},
    "coefficients": final_betas,
    "p_values": {c: (None if pd.isna(pvals.get(c, np.nan)) else float(pvals[c])) for c in params.index},
    "std_err": {c: (None if pd.isna(bse.get(c, np.nan)) else float(bse[c])) for c in params.index},
    "dropped_prefit": sorted(DROP_FEATURES),
    "dropped_constant": dropped_constant,
    "dropped_wrong_sign": [{"feature": f, "beta": v} for f, v in dropped_wrong_sign],
    "dropped_insignificant": [{"feature": f, "p_value": p} for f, p in dropped_insig],
    "removed_by_design": REMOVED_BY_DESIGN,
    "structural_zero": structural_zero,
    "alpha": ALPHA,
    "beta_order_expected": expected_kept,
    "beta_order_actual": actual_order,
    "beta_order_notes": order_notes,
    "sanity_ok": bool(sanity_ok),
    "hard_stop_reasons": hard_stop_reasons,
    "ruleset_version": _ruleset_version(),
}

(OUT_DIR / "pha4_model.json").write_text(json.dumps(model, indent=2, ensure_ascii=False), encoding="utf-8")
gitshort = (model["ruleset_version"]["git_head"] or "nogit")[:8]
vpath = OUT_DIR / "models" / f"pha4_model_{gitshort}_{now.strftime('%Y%m%dT%H%M%SZ')}.json"
vpath.write_text(json.dumps(model, indent=2, ensure_ascii=False), encoding="utf-8")

# ── report md ───────────────────────────────────────────────────────────────
def _md() -> str:
    L = []
    L.append("# Pha 4 — Fit logistic regression nhánh B\n")
    L.append(f"- Nguồn: `{FEATURES_SPLIT}` | tập: **{SPLIT}** ∩ **nhánh B §4.3** "
             f"(quét đủ, `effLen ≥ {MIN_LENGTH}`, `chunk_error_ratio ≤ {ERR_THRESHOLD}`, không decisive match)")
    L.append(f"- n = **{len(b)}** (PUBLIC: {int(b['y'].sum())}, base rate {b['y'].mean():.4f})")
    L.append(f"- fit method: **{method_final}** | φ(x)=1−exp(−x/k), k = phân vị {PHI_PCTL} trên train-B\n")

    L.append("## β0 theo domain (§4.5)\n")
    L.append("| domain | n | public rate | β0 (fit) | sigmoid(β0) |")
    L.append("|---|---|---|---|---|")
    for d in DOMAINS:
        sub = b[b["domain"] == d]
        b0 = beta0_by_domain.get(d, float("nan"))
        L.append(f"| {d}{' (ref)' if d == REF_DOMAIN else ''} | {len(sub)} | {sub['y'].mean():.4f} "
                 f"| {b0:.4f} | {1/(1+np.exp(-b0)):.4f} |")

    L.append("\n## Bộ hệ số slope cuối cùng (DoD)\n")
    L.append("| feature | β | std err | p-value | trạng thái |")
    L.append("|---|---|---|---|---|")
    ws = {f: v for f, v in dropped_wrong_sign}
    ins = {f: p for f, p in dropped_insig}
    for name in list(BETA_MAP) + [BINARY_FEATURE]:
        beta = final_betas.get(name, 0.0)
        if name in dropped_constant:
            st, se, pv = "LOẠI — hằng số / toàn 0 trên train-B", "—", "—"
        elif name in ws:
            st, se, pv = f"LOẠI — SAI DẤU (β=+{ws[name]:.3f}, §4.4)", "—", "—"
        elif name in ins:
            st, se, pv = f"LOẠI — không ý nghĩa (p={ins[name]:.3f} > {ALPHA})", "—", "—"
        else:
            se = "—" if pd.isna(bse.get(name, np.nan)) else f"{bse[name]:.4f}"
            pv = "—" if pd.isna(pvals.get(name, np.nan)) else f"{pvals[name]:.4f}"
            st = "GIỮ"
        L.append(f"| {name} | {beta:+.4f} | {se} | {pv} | {st} |")
    for name in REMOVED_BY_DESIGN:
        L.append(f"| {name} | 0.0000 | — | — | BỎ THEO THIẾT KẾ — đo verbosity, không phải near-miss |")

    if structural_zero:
        L.append("\n### b2 / b5 = 0 — hạn chế cấu trúc (KHÔNG phải fit sai)\n")
        for f, msg in structural_zero.items():
            L.append(f"- **{f}**: {msg}")

    L.append("\n## Sanity-check thứ tự |βᵢ| (§4.4)\n")
    L.append(f"- Kỳ vọng: `{' > '.join(expected_kept) or '(rỗng)'}`")
    L.append(f"- Thực tế: `{' > '.join(actual_order) or '(rỗng)'}`")
    L.append(f"- **SANITY_OK: {sanity_ok}**")
    for r in hard_stop_reasons:
        L.append(f"  - ⛔ {r}")
    for r in order_notes:
        L.append(f"  - ℹ️ {r}")
    if not sanity_ok:
        L.append("\n> ⛔ **Không dùng làm final.** §4.4: còn feature sai dấu / feature yếu vượt "
                 "feature mạnh ⇒ soát lại dữ liệu/feature.")
    else:
        L.append("\n> ✅ Mọi feature giữ lại đúng dấu (β < 0) và significant (p < α). "
                 "Đảo thứ tự nhỏ giữa các feature đúng dấu = advisory, chấp nhận (§4.4).")

    L.append("\n## Công thức cuối cùng\n\n```")
    L.append("z = β0[domain]")
    for name in [c for c in EXPECTED_ORDER if c != BINARY_FEATURE and final_betas.get(c, 0) != 0]:
        L.append(f"  {final_betas[name]:+.4f} · φ({BETA_MAP.get(name, name)} ; k={phi_k.get(name, float('nan')):.3f})")
    if final_betas.get(BINARY_FEATURE, 0) != 0:
        L.append(f"  {final_betas[BINARY_FEATURE]:+.4f} · doc_context_discount_applied")
    zeros = [c for c in list(BETA_MAP) + REMOVED_BY_DESIGN if final_betas.get(c, 0) == 0]
    L.append(f"# β = 0: {', '.join(zeros)}")
    L.append("β0[domain]: " + ", ".join(f"{d}={beta0_by_domain[d]:+.3f}" for d in DOMAINS))
    L.append("FileConfidence_B = sigmoid(z)")
    L.append("```\n")

    L.append("## Version (truy vết recalibrate)\n")
    rv = model["ruleset_version"]
    L.append(f"- git HEAD: `{rv['git_head']}` (`{rv['git_describe']}`)")
    L.append(f"- rules/*.yaml sha256: `{rv['rules_yaml_sha256']}`")
    L.append(f"- kỳ vọng freeze: commit `{rv['expected_freeze_commit']}`, tag `{rv['expected_freeze_tag']}`")
    L.append(f"- model: `pha4_model.json` + versioned `{vpath.as_posix()}`")
    return "\n".join(L) + "\n"

(OUT_DIR / "pha4_fit_report.md").write_text(_md(), encoding="utf-8")
print(f"\n✅ Lưu: {OUT_DIR}/pha4_model.json, {vpath}, {OUT_DIR}/pha4_fit_report.md")
if not sanity_ok:
    print("⛔ SANITY_OK=False — xem pha4_fit_report.md, KHÔNG dùng làm final.")
    sys.exit(3)
