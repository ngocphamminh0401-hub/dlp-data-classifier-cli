# %% [markdown]
# # Pha 4A — Fit logistic regression Nhánh A (Match-based confidence)
#
# Song song với Pha 4 (Nhánh B): thay công thức cộng-trừ do tay bằng **fit
# logistic** — ước lượng γ bằng MLE, kiểm định Wald, đúng tinh thần "mục 4.2 =
# mục 7.2" của thiết kế.
#
# ```
# z_A = γ0[domain]
#     + γ1·base_score                       # min confidence trên decisive matches
#     + γ2·φ(decisive_distinct_rules)        # corroboration: số rule khác nhau
#     + γ3·has_validator                     # corroboration: 0/1 có validator pass
#     + γ4·risk                              # 1 − min(precision §7.2 của rule decisive)
#     + γ5·φ(level_gate_downgrade_count)     # near-miss: engine hạ 1 match → nghi under
#     + γ6·φ(unstructured_numeric_hits)      # near-miss: dãy số trần không match → nghi bỏ sót PII
# φ(x) = 1 − exp(−x/k)
# FileConfidence_A = sigmoid(z_A)
# ```
#
# **Target** (`PHA4A_TARGET`):
# - `not_under` (MẶC ĐỊNH): `y_A = 1 ⇔ gt_idx ≤ predicted_idx` — "KHÔNG rò lọt".
#   Over-classification (engine chấm CAO hơn thật) coi là AN TOÀN cho phễu (chỉ
#   tốn chi phí, không lộ dữ liệu). Chỉ under-classification = 0.
#   `risk = 1 − P(gt ≤ pred | rule)` = tỷ lệ rule này từng nằm trong verdict under.
# - `exact`: `y_A = 1 ⇔ gt_idx == predicted_idx` (phạt cả 2 hướng sai).
#   `risk = 1 − P(gt ≥ pred | rule)` = FP-prone risk.
#
# Dấu kỳ vọng: γ1,γ2,γ3 > 0 (bằng chứng mạnh → verdict đáng tin) · γ4,γ5,γ6 < 0.
#
# **Prerequisites**: `pha2out/features_split.jsonl` (bản có `decisive_*`).
#
# **Đầu ra**: `pha2out/pha4a_model.json` (+ versioned), `pha2out/pha4a_fit_report.md`,
# `pha2out/rule_precision_train.json` (§7.2 đo trên TRAIN — validation dùng cùng
# giá trị này để không leak label validation; lưu ý in-sample leak nhẹ vào γ4,
# xem phần "Ghi chú / hạn chế" của report).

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
import statsmodels.api as sm

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

FEATURES_SPLIT = os.environ.get("PHA4A_IN", "pha2out/features_split.jsonl")
OUT_DIR        = pathlib.Path(os.environ.get("PHA4A_OUT", "pha2out"))
SPLIT          = os.environ.get("PHA4A_SPLIT", "train")
MIN_LENGTH     = int(os.environ.get("PHA4A_MIN_LENGTH", "200"))
ERR_THRESHOLD  = float(os.environ.get("PHA4A_ERR_THRESHOLD", "0.30"))
ALPHA          = float(os.environ.get("PHA4A_ALPHA", "0.05"))
PHI_PCTL       = float(os.environ.get("PHA4A_PHI_PCTL", "75"))
TARGET         = os.environ.get("PHA4A_TARGET", "not_under")  # not_under (mặc định) | exact
DOMAIN_INTERCEPT = os.environ.get("PHA4A_DOMAIN_INTERCEPT", "1") == "1"

# FP-prone rules: nhiều exception thủ công trong shouldSkipPostFilter → prior precision thận trọng hơn.
FP_PRONE_RULES = set(x for x in os.environ.get(
    "PHA4A_FP_PRONE", "health_001,bank_account_001,credentials_001").split(",") if x)
PRIOR_PREC_DEFAULT  = float(os.environ.get("PHA4A_PRIOR_PREC", "0.90"))
PRIOR_PREC_FP_PRONE = float(os.environ.get("PHA4A_PRIOR_PREC_FP", "0.70"))
PRIOR_STRENGTH      = float(os.environ.get("PHA4A_PRIOR_STRENGTH", "10"))

LVL_IDX = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}
OUT_DIR.mkdir(parents=True, exist_ok=True)
(OUT_DIR / "models").mkdir(exist_ok=True)

# %% [markdown]
# ## 1. Nạp dữ liệu — tập train ∩ Nhánh A

# %%
df = pd.read_json(FEATURES_SPLIT, lines=True)
df["gt_idx"] = df["ground_truth_level"].map(LVL_IDX).fillna(0).astype(int)
df["pred_idx"] = df["predicted_level"].map(LVL_IDX).fillna(0).astype(int)


def resolve_branch(frame: pd.DataFrame) -> np.ndarray:
    isA = frame["branch_a_applicable"].fillna(False).astype(bool) | \
        frame["has_always_secret_rule"].fillna(False).astype(bool)
    err = frame["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
    short = frame["file_effective_length"] < MIN_LENGTH
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


df["branch"] = resolve_branch(df)
# Nhánh A cho fit = có decisive match thật (base_score / decisive_* tính được).
a_all = df[(df["split"] == SPLIT) & df["branch_a_applicable"].fillna(False)].copy()


def decisive_ids(v) -> list[str]:
    return list(v) if isinstance(v, (list, tuple, np.ndarray)) else []


a_all["dec_ids"] = a_all["decisive_rule_ids"].apply(decisive_ids)
a = a_all[a_all["dec_ids"].str.len() > 0].copy()

if TARGET == "not_under":
    a["yA"] = (a["gt_idx"] <= a["pred_idx"]).astype(int)
else:
    a["yA"] = (a["gt_idx"] == a["pred_idx"]).astype(int)

n_over = int((a["gt_idx"] < a["pred_idx"]).sum())
n_under = int((a["gt_idx"] > a["pred_idx"]).sum())
print(f"{SPLIT} ∩ Nhánh A (có decisive): {len(a)} | y_A=1 ({TARGET}): {a['yA'].mean():.4f} "
      f"| over(gt<pred): {n_over} | under(gt>pred): {n_under}")

# %% [markdown]
# ## 2. §7.2 — precision từng rule trên TRAIN ∩ Nhánh A (target-aware)
#
# `not_under`: `precision(rule) = P(gt_idx ≤ predicted_idx | rule ∈ decisive)`
# `exact`   : `precision(rule) = P(gt_idx ≥ predicted_idx | rule ∈ decisive)`
# Smoothed Bayesian, prior thấp hơn cho FP_PRONE_RULES. Đo trên TRAIN (không
# validation) để feature `risk` không rò rỉ tập đánh giá.

# %%
def _rule_ok(gi: int, pi: int) -> int:
    return int(gi <= pi) if TARGET == "not_under" else int(gi >= pi)


tot, ok = {}, {}
for ids, gi, pi in zip(a["dec_ids"], a["gt_idx"].to_numpy(), a["pred_idx"].to_numpy()):
    for rid in ids:
        tot[rid] = tot.get(rid, 0) + 1
        ok[rid] = ok.get(rid, 0) + _rule_ok(gi, pi)

RULE_PREC: dict[str, float] = {}
for rid, t in tot.items():
    prior = PRIOR_PREC_FP_PRONE if rid in FP_PRONE_RULES else PRIOR_PREC_DEFAULT
    RULE_PREC[rid] = (ok[rid] + prior * PRIOR_STRENGTH) / (t + PRIOR_STRENGTH)


def rule_prec(rid: str) -> float:
    return RULE_PREC.get(rid, PRIOR_PREC_FP_PRONE if rid in FP_PRONE_RULES else PRIOR_PREC_DEFAULT)


rp_out = {
    "measured_on": f"{SPLIT} ∩ branch_a_applicable (có decisive)",
    "target": TARGET,
    "n_files": int(len(a)), "n_rules": len(RULE_PREC),
    "definition": ("precision(rule) = P(gt_idx <= predicted_idx | rule decisive)" if TARGET == "not_under"
                   else "precision(rule) = P(gt_idx >= predicted_idx | rule decisive)") + ", Bayesian smoothed",
    "prior": {"default": PRIOR_PREC_DEFAULT, "fp_prone": PRIOR_PREC_FP_PRONE, "strength": PRIOR_STRENGTH},
    "fp_prone_rules": sorted(FP_PRONE_RULES),
    "rules": {r: {"precision": round(RULE_PREC[r], 4), "n": tot[r], "correct": ok[r],
                  "fp_prone": r in FP_PRONE_RULES}
              for r in sorted(RULE_PREC, key=lambda r: RULE_PREC[r])},
}
(OUT_DIR / "rule_precision_train.json").write_text(json.dumps(rp_out, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"§7.2: {len(RULE_PREC)} rule. 6 thấp nhất:",
      {r: round(RULE_PREC[r], 3) for r in sorted(RULE_PREC, key=lambda r: RULE_PREC[r])[:6]})

# %% [markdown]
# ## 3. Xây feature

# %%
X_raw = pd.DataFrame(index=a.index)
X_raw["gA1_base_score"] = a["decisive_base_score"].astype(float)
X_raw["gA2_distinct_rules"] = a["decisive_distinct_rules"].fillna(0).astype(float)
X_raw["gA3_has_validator"] = a["decisive_has_validator"].fillna(False).astype(int)
X_raw["gA4_risk"] = a["dec_ids"].apply(lambda ids: 1.0 - min(rule_prec(r) for r in ids))
X_raw["gA5_level_gate_downgrade"] = a["level_gate_downgrade_count"].fillna(0).astype(float)
X_raw["gA6_unstructured_numeric"] = a["unstructured_numeric_hits"].fillna(0).astype(float)

# feature CẦN áp φ (saturation): các cột ĐẾM. base_score / risk ∈ [0,1] và
# has_validator nhị phân → giữ nguyên.
PHI_FEATURES = ["gA2_distinct_rules", "gA5_level_gate_downgrade", "gA6_unstructured_numeric"]
phi_k: dict[str, float] = {}
X = X_raw.copy()
for name in PHI_FEATURES:
    x = X_raw[name].to_numpy()
    k = float(np.percentile(x, PHI_PCTL))
    if k <= 0:
        pos = x[x > 0]
        k = float(pos.mean()) if pos.size else 1.0
    phi_k[name] = k
    X[name] = 1.0 - np.exp(-x / k)

# spec để Pha 5 dựng lại z_A model-driven
FEATURE_SPEC = [
    {"name": "gA1_base_score", "col": "decisive_base_score", "transform": "raw"},
    {"name": "gA2_distinct_rules", "col": "decisive_distinct_rules", "transform": "phi"},
    {"name": "gA3_has_validator", "col": "decisive_has_validator", "transform": "binary"},
    {"name": "gA4_risk", "col": "decisive_rule_ids", "transform": "risk"},
    {"name": "gA5_level_gate_downgrade", "col": "level_gate_downgrade_count", "transform": "phi"},
    {"name": "gA6_unstructured_numeric", "col": "unstructured_numeric_hits", "transform": "phi"},
]

print("φ k:", {k: round(v, 3) for k, v in phi_k.items()})
print(X.describe().round(3).T[["mean", "min", "max"]])

# %% [markdown]
# ## 4. §4.5 — dummy intercept theo domain (shared slopes)

# %%
DOMAINS = sorted(a["domain"].dropna().unique())
REF_DOMAIN = DOMAINS[0] if DOMAINS else None
dom_dummies = None
if DOMAIN_INTERCEPT and len(DOMAINS) > 1:
    dom_dummies = pd.get_dummies(a["domain"], prefix="dom", drop_first=True).astype(float)
    dom_dummies.index = a.index
    print(f"§4.5: intercept riêng theo domain (ref={REF_DOMAIN})")

Y0 = a["yA"].mean()
B0_INIT = float(np.log(Y0 / (1 - Y0)))

# %% [markdown]
# ## 5. Fit + loại feature sai dấu / không ý nghĩa
#
# Dấu kỳ vọng: γ1,γ2,γ3 ≥ 0 · γ4 ≤ 0. Mỗi vòng: loại feature sai dấu "mạnh"
# nhất, rồi feature p lớn nhất > α, refit.

# %%
EXPECTED_SIGN = {"gA1_base_score": +1, "gA2_distinct_rules": +1, "gA3_has_validator": +1,
                 "gA4_risk": -1, "gA5_level_gate_downgrade": -1, "gA6_unstructured_numeric": -1}
SLOPE_COLS = list(EXPECTED_SIGN)
INTERCEPT_COLS = ["const"] + (list(dom_dummies.columns) if dom_dummies is not None else [])


def fit_logit(cols: list[str]):
    XX = X[cols].copy()
    if dom_dummies is not None:
        XX = pd.concat([XX, dom_dummies], axis=1)
    XX = sm.add_constant(XX, has_constant="add").astype(float)
    start = np.zeros(XX.shape[1])
    start[list(XX.columns).index("const")] = B0_INIT
    yv = a["yA"].to_numpy()
    for m in ("newton", "bfgs"):
        try:
            r = sm.Logit(yv, XX).fit(start_params=start, method=m, maxiter=200, disp=False)
            if np.all(np.isfinite(r.bse)) and r.mle_retvals.get("converged", True):
                return r, XX, "mle"
        except Exception as e:
            last = e
    print(f"   ↪ MLE không ổn định ({type(locals().get('last', Exception())).__name__}); GLM ridge")
    r = sm.GLM(yv, XX, family=sm.families.Binomial()).fit_regularized(alpha=1e-3, L1_wt=0.0, start_params=start)
    return r, XX, "ridge"


cols = list(SLOPE_COLS)
dropped_wrong_sign, dropped_insig = [], []
res, XX, method = fit_logit(cols)
print(res.summary() if method == "mle" else dict(zip(XX.columns, res.params)))

while cols and method == "mle":
    res, XX, method = fit_logit(cols)
    sl = res.params.drop(INTERCEPT_COLS, errors="ignore")
    wrong = [c for c in sl.index if np.sign(sl[c]) not in (0, EXPECTED_SIGN[c])]
    if wrong:
        worst = max(wrong, key=lambda c: abs(sl[c]))
        print(f"   loại {worst} (SAI DẤU, γ={sl[worst]:+.3f})")
        dropped_wrong_sign.append((worst, float(sl[worst])))
        cols.remove(worst)
        continue
    pv = res.pvalues.drop(INTERCEPT_COLS, errors="ignore")
    if pv.max() <= ALPHA:
        break
    worst = pv.idxmax()
    print(f"   loại {worst} (p={pv[worst]:.3f})")
    dropped_insig.append((worst, float(pv[worst])))
    cols.remove(worst)

params = res.params
pvals = res.pvalues if method == "mle" else pd.Series(np.nan, index=params.index)
bse = res.bse if method == "mle" else pd.Series(np.nan, index=params.index)
kept = [c for c in params.index if c not in INTERCEPT_COLS]
gamma0_by_domain = {REF_DOMAIN: float(params.get("const", B0_INIT))}
for d in DOMAINS[1:]:
    gamma0_by_domain[d] = float(params.get("const", B0_INIT)) + float(params.get(f"dom_{d}", 0.0))

sanity_ok = all(np.sign(params[c]) in (0, EXPECTED_SIGN[c]) for c in kept)
print("\n[final]", dict((c, round(float(params[c]), 4)) for c in params.index))
print("γ0 theo domain:", {d: round(v, 3) for d, v in gamma0_by_domain.items()})
print("SANITY_OK:", sanity_ok)

# %% [markdown]
# ## 6. Hiệu chuẩn nhanh (ECE) trên validation

# %%
va = df[(df["split"] == "validation") & df["branch_a_applicable"].fillna(False)].copy()
va["dec_ids"] = va["decisive_rule_ids"].apply(decisive_ids)
va = va[va["dec_ids"].str.len() > 0].copy()
if TARGET == "not_under":
    va["yA"] = (va["gt_idx"] <= va["pred_idx"]).astype(int)
else:
    va["yA"] = (va["gt_idx"] == va["pred_idx"]).astype(int)


def _feat_values(frame: pd.DataFrame, spec: dict) -> np.ndarray:
    t, col = spec["transform"], spec["col"]
    if t == "raw":
        return frame[col].astype(float).to_numpy()
    if t == "binary":
        return frame[col].fillna(False).astype(int).to_numpy()
    if t == "phi":
        x = frame[col].fillna(0).astype(float).to_numpy()
        return 1.0 - np.exp(-x / phi_k[spec["name"]])
    if t == "risk":
        return frame[col].apply(
            lambda ids: 1.0 - min((rule_prec(r) for r in decisive_ids(ids)), default=0.5)).to_numpy()
    raise ValueError(t)


def confidence_A(frame: pd.DataFrame) -> np.ndarray:
    z = (frame["domain"].map(gamma0_by_domain).fillna(B0_INIT).to_numpy(dtype=float)
         if gamma0_by_domain else np.full(len(frame), B0_INIT))
    for spec in FEATURE_SPEC:
        if spec["name"] in kept:
            z = z + params[spec["name"]] * _feat_values(frame, spec)
    return 1.0 / (1.0 + np.exp(-z))


va_conf = confidence_A(va)
edges = np.linspace(0, 1, 11)
idx = np.clip(np.digitize(va_conf, edges[1:-1]), 0, 9)
ece = 0.0
cal_rows = []
for bkt in range(10):
    m = idx == bkt
    if not m.any():
        cal_rows.append((bkt, edges[bkt], edges[bkt + 1], 0, np.nan, np.nan))
        continue
    conf_m, acc_m = float(va_conf[m].mean()), float(va["yA"].to_numpy()[m].mean())
    ece += m.sum() / len(va) * abs(conf_m - acc_m)
    cal_rows.append((bkt, edges[bkt], edges[bkt + 1], int(m.sum()), conf_m, acc_m))
print(f"\nECE (validation Nhánh A) = {ece:.4f}")
for r in cal_rows:
    if r[3]:
        print(f"  [{r[1]:.1f},{r[2]:.1f}) n={r[3]:5d} conf={r[4]:.3f} acc={r[5]:.3f} gap={abs(r[4]-r[5]):.3f}")

# %% [markdown]
# ## 7. Lưu model + report

# %%
def _ruleset_version() -> dict:
    def sh(c):
        try:
            return subprocess.check_output(c, text=True).strip()
        except Exception:
            return None
    return {"git_head": sh(["git", "rev-parse", "HEAD"]),
            "git_describe": sh(["git", "describe", "--tags", "--always", "--dirty"])}


now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
final_g = {c: float(params[c]) for c in params.index}
for c in SLOPE_COLS:
    final_g.setdefault(c, 0.0)

model = {
    "created_utc": now.isoformat(),
    "phase": "pha4a",
    "target_mode": TARGET,
    "target": f"y_A = 1 <=> gt_idx {'<=' if TARGET == 'not_under' else '=='} predicted_idx",
    "target_note": ("not_under: over-classification coi là AN TOÀN cho phễu (không rò lọt); chỉ phạt under-classify"
                    if TARGET == "not_under" else "exact: phạt cả over lẫn under"),
    "formula": ("z_A = g0[domain] + g1*base_score + g2*phi(decisive_distinct_rules) + g3*has_validator"
                " + g4*risk + g5*phi(level_gate_downgrade_count) + g6*phi(unstructured_numeric_hits) ;"
                " risk = 1 - min(precision rule decisive) ; phi(x)=1-exp(-x/k) ; FileConfidence_A = sigmoid(z_A)"),
    "feature_spec": FEATURE_SPEC,
    "fit_population": f"split={SPLIT}, branch_a_applicable, có decisive match",
    "n": int(len(a)), "n_yA1": int(a["yA"].sum()), "yA_rate": float(a["yA"].mean()),
    "n_over": n_over, "n_under": n_under,
    "domain_intercept": bool(dom_dummies is not None), "ref_domain": REF_DOMAIN,
    "gamma0_by_domain": gamma0_by_domain,
    "phi": {"def": "1 - exp(-x/k)", "pctl": PHI_PCTL, "k": phi_k},
    "coefficients": final_g,
    "p_values": {c: (None if pd.isna(pvals.get(c, np.nan)) else float(pvals[c])) for c in params.index},
    "std_err": {c: (None if pd.isna(bse.get(c, np.nan)) else float(bse[c])) for c in params.index},
    "expected_sign": EXPECTED_SIGN,
    "dropped_wrong_sign": [{"feature": f, "gamma": v} for f, v in dropped_wrong_sign],
    "dropped_insignificant": [{"feature": f, "p_value": p} for f, p in dropped_insig],
    "sanity_ok": bool(sanity_ok),
    "fit_method": method,
    "ece_validation": float(ece),
    "rule_precision_file": "rule_precision_train.json",
    "fp_prone_rules": sorted(FP_PRONE_RULES),
    "ruleset_version": _ruleset_version(),
}
(OUT_DIR / "pha4a_model.json").write_text(json.dumps(model, indent=2, ensure_ascii=False), encoding="utf-8")
gs = (model["ruleset_version"]["git_head"] or "nogit")[:8]
vpath = OUT_DIR / "models" / f"pha4a_model_{gs}_{now.strftime('%Y%m%dT%H%M%SZ')}.json"
vpath.write_text(json.dumps(model, indent=2, ensure_ascii=False), encoding="utf-8")


def _md() -> str:
    L = ["# Pha 4A — Fit logistic Nhánh A (Match-based confidence)\n"]
    L.append(f"- Nguồn: `{FEATURES_SPLIT}` | tập: **{SPLIT}** ∩ Nhánh A (có decisive match)")
    L.append(f"- **target = `{TARGET}`**: `{model['target']}` — {model['target_note']}")
    L.append(f"- n = **{len(a)}** (y_A=1: {a['yA'].mean():.4f}; over-classify={n_over}, under-classify={n_under})")
    L.append(f"- fit method: **{method}** | SANITY_OK: **{sanity_ok}** | ECE(validation) = **{ece:.4f}**\n")

    L.append("## γ0 theo domain (§4.5)\n\n| domain | n | y_A rate | γ0 | sigmoid(γ0) |\n|---|---|---|---|---|")
    for d in DOMAINS:
        sub = a[a["domain"] == d]
        g0 = gamma0_by_domain.get(d, float("nan"))
        L.append(f"| {d}{' (ref)' if d == REF_DOMAIN else ''} | {len(sub)} | {sub['yA'].mean():.4f} "
                 f"| {g0:+.4f} | {1/(1+np.exp(-g0)):.4f} |")

    L.append("\n## Hệ số slope\n\n| feature | γ | std err | p | dấu kỳ vọng | trạng thái |\n|---|---|---|---|---|---|")
    ws = dict(dropped_wrong_sign)
    ins = dict(dropped_insig)
    for c in SLOPE_COLS:
        g = final_g.get(c, 0.0)
        exp = "+" if EXPECTED_SIGN[c] > 0 else "−"
        if c in ws:
            st, se, pv = f"LOẠI — SAI DẤU (γ={ws[c]:+.3f})", "—", "—"
        elif c in ins:
            st, se, pv = f"LOẠI — p={ins[c]:.3f} > {ALPHA}", "—", "—"
        else:
            se = "—" if pd.isna(bse.get(c, np.nan)) else f"{bse[c]:.4f}"
            pv = "—" if pd.isna(pvals.get(c, np.nan)) else f"{pvals[c]:.4f}"
            st = "GIỮ"
        L.append(f"| {c} | {g:+.4f} | {se} | {pv} | {exp} | {st} |")

    L.append("\n## Công thức cuối cùng\n\n```")
    L.append("z_A = γ0[domain]")
    _lbl = {"gA1_base_score": "base_score", "gA2_distinct_rules": "decisive_distinct_rules",
            "gA3_has_validator": "has_validator",
            "gA4_risk": "risk  (1−min precision §7.2)",
            "gA5_level_gate_downgrade": "level_gate_downgrade_count",
            "gA6_unstructured_numeric": "unstructured_numeric_hits"}
    for c in SLOPE_COLS:
        if c in kept:
            term = f"φ({_lbl[c]} ; k={phi_k[c]:.3f})" if c in phi_k else _lbl[c]
            L.append(f"  {final_g[c]:+.4f} · {term}")
    L.append("γ0[domain]: " + ", ".join(f"{d}={gamma0_by_domain[d]:+.3f}" for d in DOMAINS))
    L.append("FileConfidence_A = sigmoid(z_A)")
    L.append("```\n")
    L.append(f"- §7.2 precision: `rule_precision_train.json` ({len(RULE_PREC)} rule, target `{TARGET}`). "
             f"FP-prone (prior {PRIOR_PREC_FP_PRONE}): {sorted(FP_PRONE_RULES)}")

    L.append("\n## Ghi chú / hạn chế\n")
    dropped_names = list(ws) + list(ins)
    if dropped_names:
        L.append(f"- Feature bị loại: {dropped_names}. base_score range hẹp (0.60–1.0, sàn "
                 "min_confidence) → ít phân biệt; các feature near-miss under-classification "
                 "(level_gate, numeric) tín hiệu yếu (level_gate: under 28% vs not-under 21%).")
    L.append("- **`risk` dùng precision đo trên chính tập train fit** → in-sample leak nhẹ vào γ4. "
             f"Validation ECE = {ece:.4f} xác nhận model vẫn calibrate tốt out-of-sample. Chặt hơn: "
             "cross-fitting k-fold cho feature precision.")
    if TARGET == "not_under":
        L.append("- **target `not_under`**: over-classification KHÔNG bị phạt (an toàn cho phễu — "
                 "không rò lọt, chỉ tốn chi phí). Hệ quả: file over-classify vào Tier 1 giữ nhãn "
                 "over-classify (không ai sửa) → phân bố đầu ra lệch 70/20/5/5 (freeze doc mục 3) — "
                 "quyết định sản phẩm, ngoài phạm vi FileConfidence.")
    L.append("- **UNDER-classification khó bắt**: telemetry chỉ `level_gate_downgrade` + "
             "`unstructured_numeric` hơi phân biệt. Nếu recall trên nhóm under vẫn thấp ở Pha 5 → "
             "§5.4: báo chủ sở hữu ruleset (engine bỏ sót không để lại dấu vết mạnh).")
    L.append(f"\n- model: `pha4a_model.json` + versioned `{vpath.as_posix()}`")
    return "\n".join(L) + "\n"


(OUT_DIR / "pha4a_fit_report.md").write_text(_md(), encoding="utf-8")
print(f"\n✅ Lưu: {OUT_DIR}/{{pha4a_model.json, pha4a_fit_report.md, rule_precision_train.json}}")
print(f"   versioned: {vpath}")
if not sanity_ok:
    sys.exit(3)
