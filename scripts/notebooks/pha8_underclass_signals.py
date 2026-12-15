# %% [markdown]
# # Pha 8 — Tín hiệu near-miss under-classification (Nhánh A): S4 + S2-approx
#
# Triển khai KHÔNG cần rescan engine (tái dựng tín hiệu từ `matches[]` sẵn có):
#   S4  max_under_propensity : per-rule P(under | rule matched), cross-fit 5-fold
#   S2* compound_near_miss    : compound rule đủ N−1/N điều kiện (hoặc đủ tag nhưng
#                               1 điều kiện dưới min_component_level 1 cấp)
#
# Fit lại nhánh A (thêm 2 feature), đo §5.3 + AUC + leak-recall @ Tier1%≈70% trên holdout.
# (S1 escalation-near-miss và S3 validator-in-context CẦN counter engine → ngoài phạm vi file này.)

# %%
from __future__ import annotations
import json, glob, pathlib, sys, re, warnings
import numpy as np, pandas as pd, yaml
import statsmodels.api as sm
from sklearn.metrics import roc_auc_score

warnings.filterwarnings("ignore")
for _s in (sys.stdout, sys.stderr):
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass

ROOT = pathlib.Path(".")
OUT = ROOT / "pha2out"
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
PLVL = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3, "SECRET": 3, "": 0}
DOMAINS = ["finance_banking", "healthcare", "hr", "insurance"]
REF_DOM = "finance_banking"
PROD_PRIOR = [0.70, 0.20, 0.05, 0.05]
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
NFOLD, SEED = 5, 20260908

# ── 1. rule metadata từ YAML ─────────────────────────────────────────────
def rule_prefix(rid):
    m = re.match(r"^(.*)_\d+$", rid)
    return m.group(1) if m else rid

RULE_META = {}
for f in glob.glob("rules/**/*.yaml", recursive=True):
    if f.endswith("rules.yaml"): continue
    try:
        d = yaml.safe_load(pathlib.Path(f).read_text(encoding="utf-8"))
    except Exception:
        continue
    if not isinstance(d, dict) or "id" not in d: continue
    RULE_META[d["id"]] = {"category": d.get("category", ""), "tags": d.get("tags", []) or [],
                          "prefix": rule_prefix(d["id"])}
print(f"rule metadata: {len(RULE_META)} rule")

CUSTOM_TAGS = {"pii_strong", "financial_personal"}
def rule_tags(rid, lvl):
    """tái dựng tag như buildTagSet: category, ruleID, prefix, category_prefix, + custom tags."""
    m = RULE_META.get(rid)
    if not m:
        pf = rule_prefix(rid)
        return {rid, pf}
    cat, pf = m["category"], m["prefix"]
    ts = {cat, rid, pf, f"{cat}_{pf}"}
    for t in m["tags"]:
        if t in CUSTOM_TAGS:
            ts.add(t)
    return ts

# ── 2. compound rules từ rules.yaml ─────────────────────────────────────
_rules_yaml = yaml.safe_load(pathlib.Path("rules/rules.yaml").read_text(encoding="utf-8"))
COMPOUND = []
for cr in _rules_yaml.get("compound_rules", []):
    COMPOUND.append({
        "name": cr["name"],
        "conditions": cr["conditions"],
        "result": PLVL[cr.get("result_level", "")],
        "min_comp": PLVL.get(cr.get("min_component_level", ""), 0),
        "ctx": cr.get("context_conditions", []) or [],
    })
print(f"compound rules: {len(COMPOUND)}")

# ── 3. dữ liệu ─────────────────────────────────────────────────────────
df = pd.read_json("pha2out/features_split.jsonl", lines=True)
df["gi"] = df.ground_truth_level.map(LVL_IDX)
df["pi"] = df.predicted_level.map(LVL_IDX)
df["dec"] = df.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, tuple, np.ndarray)) else [])


def file_tags(matches):
    """matches = list[{rule_id, level, ...}] → (tagset, tag→maxlevel)."""
    tags, tl = set(), {}
    for m in (matches if isinstance(matches, (list, np.ndarray)) else []):
        rid, lv = m.get("rule_id"), int(m.get("level", 0))
        for t in rule_tags(rid, lv):
            tags.add(t)
            tl[t] = max(tl.get(t, 0), lv)
    return tags, tl


def compound_near_miss(matches, cur_level):
    tags, tl = file_tags(matches)
    score = 0.0
    for cr in COMPOUND:
        if cr["result"] <= cur_level:          # compound này không nâng cấp → bỏ
            continue
        conds = cr["conditions"]
        sat = sum(1 for c in conds if c in tags)
        ctx_ok = all(c in tags for c in cr["ctx"]) if cr["ctx"] else True
        if not ctx_ok:
            continue
        if sat == len(conds) - 1:              # thiếu đúng 1 tag
            score += sat / len(conds)
        elif sat == len(conds):                # đủ tag — check min_component_level shortfall
            if cr["min_comp"] > 0:
                short = min((tl.get(c, 0) for c in conds), default=0)
                if short == cr["min_comp"] - 1:
                    score += 0.5
    return score


A = df[df.branch_a_applicable.fillna(False)].copy()
A["cnm"] = [compound_near_miss(m, p) for m, p in zip(A.matches, A.pi)]
A["yA"] = (A.gi <= A.pi).astype(int)          # not_under
print(f"\nbranch A: {len(A)} | compound_near_miss frac>0 = {(A.cnm>0).mean():.3f}  "
      f"mean(under) {A.loc[A.yA==0,'cnm'].mean():.3f} vs mean(ok) {A.loc[A.yA==1,'cnm'].mean():.3f}")

# ── 4. S4 — per-rule under-propensity (cross-fit) ───────────────────────
trA = A[A.split == "train"].copy()
rng = np.random.default_rng(SEED)
fold = pd.Series(rng.integers(0, NFOLD, len(trA)), index=trA.index)


def under_propensity(sub):
    """P(under | rule ∈ matched), Bayesian smoothed prior 0.15 (base under-rate ~0.06)."""
    tot, und = {}, {}
    for ids, y in zip(sub.matched_rule_ids, (sub.gi > sub.pi).astype(int)):
        for r in (ids if isinstance(ids, (list, np.ndarray)) else []):
            tot[r] = tot.get(r, 0) + 1
            und[r] = und.get(r, 0) + y
    return {r: (und[r] + 0.10 * 12) / (tot[r] + 12) for r in tot}  # prior 0.10, strength 12


UP_FULL = under_propensity(trA)
up_cf = pd.Series(index=trA.index, dtype=float)
for k in range(NFOLD):
    up_k = under_propensity(trA[fold != k])
    for i in trA.index[fold == k]:
        ids = trA.at[i, "matched_rule_ids"]
        up_cf[i] = max((up_k.get(r, 0.10) for r in (ids if isinstance(ids, (list, np.ndarray)) else [])), default=0.10)


def up_score(frame):
    return np.array([max((UP_FULL.get(r, 0.10) for r in (ids if isinstance(ids, (list, np.ndarray)) else [])),
                         default=0.10) for ids in frame.matched_rule_ids])


# top rule theo under-propensity
_top = sorted(UP_FULL.items(), key=lambda x: -x[1])[:12]
print("\nrule under-propensity cao nhất (train):", {r: round(v, 3) for r, v in _top})

# ── 5. fit nhánh A ─────────────────────────────────────────────────────
def _rprec(rp, r): return rp.get(r, 0.70 if r in FP_PRONE else 0.90)


def rule_prec(sub):
    tot, ok = {}, {}
    for ids, gi, pi in zip(sub.dec, sub.gi, sub.pi):
        for r in ids:
            tot[r] = tot.get(r, 0) + 1; ok[r] = ok.get(r, 0) + int(gi <= pi)
    return {r: (ok[r] + (0.70 if r in FP_PRONE else 0.90) * 10) / (tot[r] + 10) for r in tot}


RP_FULL = rule_prec(trA)
risk_cf = pd.Series(index=trA.index, dtype=float)
for k in range(NFOLD):
    rp_k = rule_prec(trA[fold != k])
    for i in trA.index[fold == k]:
        risk_cf[i] = 1 - min((_rprec(rp_k, r) for r in trA.at[i, "dec"]), default=0.5)


def risk_full(frame):
    return np.array([1 - min((_rprec(RP_FULL, r) for r in ids), default=0.5) if ids else 0.30 for ids in frame.dec])


def phi(x, k): return 1.0 - np.exp(-np.asarray(x, float) / k)


K_NUM = float(np.percentile(trA.loc[trA.unstructured_numeric_hits.fillna(0) > 0, "unstructured_numeric_hits"], 75))
K_CNM = float(np.percentile(trA.loc[trA.cnm > 0, "cnm"], 75)) if (trA.cnm > 0).any() else 1.0
print(f"\nk: numeric={K_NUM:.3f}  compound_near_miss={K_CNM:.3f}")


def dom_dum(frame):
    d = pd.get_dummies(pd.Categorical(frame.domain, categories=DOMAINS), prefix="dom", drop_first=True)
    d.index = frame.index
    return d.astype(float)


def build_X(frame, risk_v, up_v, cnm_v):
    X = pd.DataFrame(index=frame.index)
    X["risk"] = risk_v
    X["numeric"] = phi(frame.unstructured_numeric_hits.fillna(0).to_numpy(), K_NUM)
    X["under_propensity"] = up_v
    X["compound_near_miss"] = phi(cnm_v, K_CNM)
    return pd.concat([X, dom_dum(frame)], axis=1)


EXP = {"risk": -1, "numeric": -1, "under_propensity": -1, "compound_near_miss": -1}


def fit(cols, y, X):
    XX = sm.add_constant(X[cols], has_constant="add").astype(float)
    st = np.zeros(XX.shape[1]); st[0] = np.log(y.mean() / (1 - y.mean()))
    for m in ("newton", "bfgs"):
        try:
            r = sm.Logit(y, XX).fit(start_params=st, method=m, maxiter=300, disp=False)
            if np.all(np.isfinite(r.params)): return r
        except Exception: pass
    return sm.GLM(y, XX, family=sm.families.Binomial()).fit_regularized(alpha=1e-3, L1_wt=0)


y = trA.yA.to_numpy()
Xtr = build_X(trA, risk_cf.to_numpy(), up_cf.to_numpy(), trA.cnm.to_numpy())

MODELS = {}
for tag, feats in [("V0 (risk+numeric)", ["risk", "numeric"]),
                   ("+S4", ["risk", "numeric", "under_propensity"]),
                   ("+S2", ["risk", "numeric", "compound_near_miss"]),
                   ("+S4+S2", ["risk", "numeric", "under_propensity", "compound_near_miss"])]:
    cols = feats + [c for c in Xtr.columns if c.startswith("dom_")]
    kept = list(feats)
    while True:
        r = fit(kept + [c for c in Xtr.columns if c.startswith("dom_")], y, Xtr)
        p, pv = r.params, r.pvalues
        bad = [c for c in kept if np.sign(p[c]) not in (0, EXP[c])]
        if bad: kept.remove(bad[0]); continue
        weak = [c for c in kept if pv[c] > 0.05]
        if weak: kept.remove(max(weak, key=lambda c: pv[c])); continue
        break
    MODELS[tag] = {"params": {c: float(r.params[c]) for c in r.params.index},
                   "pv": {c: float(r.pvalues[c]) for c in r.pvalues.index}, "kept": kept}
    print(f"\n[{tag}] kept={kept}")
    for c in kept:
        print(f"   {c:20s} γ={r.params[c]:+.3f}  p={r.pvalues[c]:.2e}")

# ── 6. scoring + eval trên holdout ─────────────────────────────────────
LEG = json.loads((OUT / "pha4_model.json").read_text(encoding="utf-8"))
LEGP = json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["platt"]
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])
LRP = {r: v["precision"] for r, v in json.loads((OUT / "rule_precision_train.json").read_text(encoding="utf-8"))["rules"].items()}


def confB_legacy(f):
    z = np.array([LEG["beta0_by_domain"].get(d, LEG["coefficients"]["const"]) for d in f.domain], float)
    bm = LEG["beta_map"]
    for n, k in LEG["phi"]["k"].items():
        bb = LEG["coefficients"].get(n, 0.0)
        if not bb: continue
        col = bm.get(n)
        x = (f[col].astype(float) if col and "+" not in col
             else (f.negation_suppress_count + f.negation_downgrade_count).astype(float))
        z = z + bb * phi(x.to_numpy(), k)
    if LEG["coefficients"].get("b7_doc_context_discount_applied", 0):
        z = z + LEG["coefficients"]["b7_doc_context_discount_applied"] * (f.doc_context_discount_count > 0).to_numpy()
    c = 1 / (1 + np.exp(-z))
    zz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1 / (1 + np.exp(-(LEGP["a"] * zz + LEGP["b"])))


def branch(f):
    isA = f.branch_a_applicable.fillna(False).to_numpy() | f.has_always_secret_rule.fillna(False).to_numpy()
    err = (f.chunk_error_ratio.fillna(0) > 0.30).to_numpy()
    short = (f.file_effective_length < 200).to_numpy()
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


def confA_model(f, M):
    p = M["params"]; kept = M["kept"]
    z = np.full(len(f), p.get("const", 0.0))
    for d in DOMAINS:
        if d == REF_DOM: continue
        z = z + p.get(f"dom_{d}", 0.0) * (f.domain.to_numpy() == d)
    vals = {"risk": risk_full(f),
            "numeric": phi(f.unstructured_numeric_hits.fillna(0).to_numpy(), K_NUM),
            "under_propensity": up_score(f),
            "compound_near_miss": phi(np.array([compound_near_miss(m, pi) for m, pi in zip(f.matches, f.pi)]), K_CNM)}
    for c in kept:
        z = z + p[c] * vals[c]
    return 1 / (1 + np.exp(-z))


ho = df[df.split == "holdout"].copy()
brh = branch(ho)


def score(M):
    out = np.full(len(ho), np.nan)
    mB, mA, mS = brh == "B", brh == "A", brh == "short"
    out[mB] = confB_legacy(ho[mB])
    out[mA] = confA_model(ho[mA], M)
    out[mS] = HIGH_DEFAULT
    return out


def weights(gi):
    freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
    w = np.array([PROD_PRIOR[g] / freq[g] for g in gi]); return w * (len(w) / w.sum())


def cut(conf, thrs=(0.70, 0.80, 0.85, 0.90, 0.94)):
    m = ~np.isnan(conf)
    gi, pi, cc = ho.gi.to_numpy()[m], ho.pi.to_numpy()[m], conf[m]
    w = weights(gi); ua = w[(gi - pi) >= 1].sum(); r = []
    for t in thrs:
        s = cc >= t; ws = w[s].sum()
        if ws == 0: continue
        r.append(dict(thr=t, pct=ws / w.sum(), exact=w[s & (gi == pi)].sum() / ws,
                      over=w[s & (gi < pi)].sum() / ws, under=w[s & (gi > pi)].sum() / ws,
                      leak_recall=1 - w[s & ((gi - pi) >= 1)].sum() / ua))
    return pd.DataFrame(r)


def ece(conf, yv, nb=10):
    conf, yv = np.asarray(conf, float), np.asarray(yv, float)
    e = np.linspace(0, 1, nb + 1); idx = np.clip(np.digitize(conf, e[1:-1]), 0, nb - 1); t = 0.0
    for b in range(nb):
        mm = idx == b
        if mm.any(): t += mm.sum() / len(yv) * abs(conf[mm].mean() - yv[mm].mean())
    return t


def leakrec_at(conf, target=0.70):
    m = ~np.isnan(conf)
    gi, pi, cc = ho.gi.to_numpy()[m], ho.pi.to_numpy()[m], conf[m]
    w = weights(gi); ua = w[(gi - pi) >= 1].sum()
    for t in np.arange(0.50, 0.995, 0.0025):
        s = cc >= t
        if abs(w[s].sum() / w.sum() - target) < 0.006:
            return round(t, 3), round(w[s].sum() / w.sum(), 3), round(1 - w[s & ((gi - pi) >= 1)].sum() / ua, 3)
    return None


hoA = ho[brh == "A"].copy()
yA_ho = (hoA.gi <= hoA.pi).astype(int).to_numpy()

print("\n" + "═" * 74)
print("§5.3 CUT TABLE — HOLDOUT (reweight production)   +   AUC nhánh A")
print("═" * 74)
res = {}
for tag, M in MODELS.items():
    c = score(M)
    tb = cut(c); res[tag] = tb
    cA = confA_model(hoA, M)
    auc = roc_auc_score(yA_ho, cA) if len(set(yA_ho)) > 1 else float("nan")
    lr = leakrec_at(c, 0.70)
    d = tb.copy()
    for x in ["pct", "exact", "over", "under"]: d[x] = (d[x] * 100).round(1)
    d["leak_recall"] = d.leak_recall.round(3)
    print(f"\n[{tag}]   AUC_A={auc:.4f}   ECE_A={ece(cA, yA_ho):.4f}   @Tier1≈70%: {lr}")
    print(d.to_string(index=False))

print("\n── Δ (+S4+S2) − V0, điểm % ──")
b = res["V0 (risk+numeric)"].set_index("thr"); p = res["+S4+S2"].set_index("thr")
dd = ((p[["pct", "exact", "over", "under"]] - b[["pct", "exact", "over", "under"]]) * 100).round(1)
dd["Δleak_recall"] = (p.leak_recall - b.leak_recall).round(3)
print(dd.to_string())

(OUT / "pha8_underclass.json").write_text(json.dumps(
    {"models": {k: v for k, v in MODELS.items()}, "k_numeric": K_NUM, "k_compound_near_miss": K_CNM,
     "compound_near_miss_frac_pos": float((A.cnm > 0).mean()),
     "cut_holdout": {k: v.round(6).to_dict("records") for k, v in res.items()}}, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha8_underclass.json")
