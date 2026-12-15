# %% [markdown]
# # Pha 10 — Refit đầy đủ với counter engine mới (S1/S2/S3 + HR probe)
# Rescan Pha 2 đã emit: escalation_near_miss_score, compound_near_miss_score,
# validator_fail_in_context_count, hr_sensitive_lexicon_no_rule_count.
# Fit lại nhánh A + nhánh B, đo §5.3 sweep 0.05 trên holdout.

# %%
from __future__ import annotations
import json, pathlib, sys, warnings
import numpy as np, pandas as pd
import statsmodels.api as sm
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

warnings.filterwarnings("ignore")
for _s in (sys.stdout, sys.stderr):
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
DOMAINS = ["finance_banking", "healthcare", "hr", "insurance"]
REF_DOM = "finance_banking"
PROD_PRIOR = [0.70, 0.20, 0.05, 0.05]
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
NFOLD, SEED = 5, 20260908
A_FLOOR = 0.97
T1_DOM = {"hr": 0.88, "healthcare": 0.93}

df = pd.read_json("pha2out/features_split.jsonl", lines=True)
df["gi"] = df.ground_truth_level.map(LVL_IDX); df["pi"] = df.predicted_level.map(LVL_IDX)
df["dec"] = df.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, tuple, np.ndarray)) else [])
NEW = ["escalation_near_miss_score", "compound_near_miss_score", "validator_fail_in_context_count", "hr_sensitive_lexicon_no_rule_count"]
for c in NEW:
    if c not in df.columns:
        raise SystemExit(f"⛔ thiếu cột {c} — chạy lại pha2_collect + pha2_split")
    df[c] = df[c].fillna(0.0)

print("── phân bố counter mới (toàn corpus) ──")
for c in NEW:
    print(f"  {c:36s} frac>0={ (df[c]>0).mean():.3f}  mean={df[c].mean():.3f}  max={df[c].max():.2f}")

def phi(x, k): return 1.0 - np.exp(-np.asarray(x, float) / max(k, 1e-9))
def pk75(s):
    s = np.asarray(s, float); pos = s[s > 0]
    return float(np.percentile(pos, 75)) if len(pos) else 1.0
def dom_dum(f):
    d = pd.get_dummies(pd.Categorical(f.domain, categories=DOMAINS), prefix="dom", drop_first=True)
    d.index = f.index; return d.astype(float)
def fit_logit(X, y):
    XX = sm.add_constant(X, has_constant="add").astype(float)
    st = np.zeros(XX.shape[1]); st[0] = np.log(y.mean() / (1 - y.mean()))
    for m in ("newton", "bfgs"):
        try:
            r = sm.Logit(y, XX).fit(start_params=st, method=m, maxiter=400, disp=False)
            if np.all(np.isfinite(r.params)): return r
        except Exception: pass
    return sm.GLM(y, XX, family=sm.families.Binomial()).fit_regularized(alpha=1e-3, L1_wt=0)
def beta0_map(p):
    c = float(p.get("const", 0.0))
    return {REF_DOM: c, **{d: c + float(p.get(f"dom_{d}", 0.0)) for d in DOMAINS if d != REF_DOM}}

def greedy(feats_all, exp, X, y):
    kept = list(feats_all)
    while True:
        cols = kept + [c for c in X.columns if c.startswith("dom_")]
        r = fit_logit(X[cols], y)
        bad = [c for c in kept if np.sign(r.params[c]) not in (0, exp[c])]
        if bad: kept.remove(bad[0]); print(f"   drop sai dấu {bad[0]} ({r.params[bad[0]]:+.2f})"); continue
        weak = [c for c in kept if r.pvalues[c] > 0.05]
        if weak: w = max(weak, key=lambda c: r.pvalues[c]); kept.remove(w); print(f"   drop p>.05 {w} ({r.pvalues[w]:.3f})"); continue
        return r, kept

# ═══════════ BRANCH A ═══════════
print("\n" + "═" * 30 + " BRANCH A " + "═" * 30)
A = df[df.branch_a_applicable.fillna(False)].copy()
A["yA"] = (A.gi <= A.pi).astype(int)
trA = A[A.split == "train"].copy()
rng = np.random.default_rng(SEED); fold = pd.Series(rng.integers(0, NFOLD, len(trA)), index=trA.index)

def _prec(s):
    tot, ok = {}, {}
    for ids, gi, pi in zip(s.dec, s.gi, s.pi):
        for r in ids: tot[r] = tot.get(r, 0) + 1; ok[r] = ok.get(r, 0) + int(gi <= pi)
    return {r: (ok[r] + (0.70 if r in FP_PRONE else 0.90) * 10) / (tot[r] + 10) for r in tot}
def _up(s):
    tot, u = {}, {}
    for ids, y in zip(s.matched_rule_ids, (s.gi > s.pi).astype(int)):
        for r in (ids if isinstance(ids, (list, np.ndarray)) else []):
            tot[r] = tot.get(r, 0) + 1; u[r] = u.get(r, 0) + y
    return {r: (u[r] + 0.10 * 12) / (tot[r] + 12) for r in tot}
def g_prec(rp, r): return rp.get(r, 0.70 if r in FP_PRONE else 0.90)

PREC_F, UP_F = _prec(trA), _up(trA)
risk_cf = pd.Series(index=trA.index, dtype=float); up_cf = pd.Series(index=trA.index, dtype=float)
for k in range(NFOLD):
    pk, uk = _prec(trA[fold != k]), _up(trA[fold != k])
    for i in trA.index[fold == k]:
        risk_cf[i] = 1 - min((g_prec(pk, r) for r in trA.at[i, "dec"]), default=0.5)
        ids = trA.at[i, "matched_rule_ids"]
        up_cf[i] = max((uk.get(r, 0.10) for r in (ids if isinstance(ids, (list, np.ndarray)) else [])), default=0.10)
def risk_full(f): return np.array([1 - min((g_prec(PREC_F, r) for r in ids), default=0.5) if ids else 0.30 for ids in f.dec])
def up_full(f): return np.array([max((UP_F.get(r, 0.10) for r in (ids if isinstance(ids, (list, np.ndarray)) else [])), default=0.10) for ids in f.matched_rule_ids])

KA = {"numeric": pk75(trA.unstructured_numeric_hits), "cnm": pk75(trA.compound_near_miss_score),
      "esc": pk75(trA.escalation_near_miss_score), "vfc": pk75(trA.validator_fail_in_context_count),
      "lgd": pk75(trA.level_gate_downgrade_count)}
print("kA:", {k: round(v, 3) for k, v in KA.items()})

KA["hrp"] = pk75(trA.hr_sensitive_lexicon_no_rule_count)
FA = {
    "risk": lambda f, tr=False: (risk_cf.to_numpy() if tr else risk_full(f)),
    "numeric": lambda f, tr=False: phi(f.unstructured_numeric_hits, KA["numeric"]),
    "under_propensity": lambda f, tr=False: (up_cf.to_numpy() if tr else up_full(f)),
    "compound_near_miss": lambda f, tr=False: phi(f.compound_near_miss_score, KA["cnm"]),
    "escalation_near_miss": lambda f, tr=False: phi(f.escalation_near_miss_score, KA["esc"]),
    "validator_fail_ctx": lambda f, tr=False: phi(f.validator_fail_in_context_count, KA["vfc"]),
    "level_gate_A": lambda f, tr=False: phi(f.level_gate_downgrade_count, KA["lgd"]),
    "hr_probe_A": lambda f, tr=False: phi(f.hr_sensitive_lexicon_no_rule_count, KA["hrp"]),
}
EXP_A = {k: -1 for k in FA}
def XA(f, tr=False):
    X = pd.DataFrame({k: fn(f, tr) for k, fn in FA.items()}, index=f.index)
    return pd.concat([X, dom_dum(f)], axis=1)

rA, keptA = greedy(list(FA), EXP_A, XA(trA, tr=True), trA.yA.to_numpy())
PA = {c: float(rA.params[c]) for c in rA.params.index}
g0A = beta0_map(rA.params)
print(f"\nbranch A kept: {keptA}")
for c in keptA: print(f"  {c:22s} γ={rA.params[c]:+.3f}  p={rA.pvalues[c]:.1e}")

def confA(f, floor=True):
    z = np.array([g0A.get(d, g0A[REF_DOM]) for d in f.domain], float)
    for c in keptA: z = z + PA[c] * FA[c](f)
    c_ = 1 / (1 + np.exp(-z))
    if floor:
        elig = (f.pi.to_numpy() == 3) | f.has_always_secret_rule.fillna(False).to_numpy()
        c_ = np.where(elig, np.maximum(c_, A_FLOOR), c_)
    return c_

# ═══════════ BRANCH B ═══════════
print("\n" + "═" * 30 + " BRANCH B " + "═" * 30)
def resolve_branch(f, route=True):
    isA = f.branch_a_applicable.fillna(False).to_numpy() | f.has_always_secret_rule.fillna(False).to_numpy()
    err = (f.chunk_error_ratio.fillna(0) > 0.30).to_numpy()
    short = (f.file_effective_length < 200).to_numpy()
    if route:
        isA = isA | ((f.match_count.fillna(0).to_numpy() > 0) & (f.pi.to_numpy() > 0) & ~isA & ~err)
    return np.select([isA, err, short], ["A", "error", "short"], default="B")

df["br0"] = resolve_branch(df, route=False)
b = df[(df.split == "train") & (df.br0 == "B")].copy()
b["y"] = (b.ground_truth_level == "PUBLIC").astype(int)
KB = {n: pk75(b[col]) for n, col in [("kw", "keyword_hit_no_match_primary_rules"), ("prox", "proximity_reject_count"),
       ("lgd", "level_gate_downgrade_count"), ("numd", "unstructured_numeric_density"),
       ("hr", "hr_sensitive_lexicon_no_rule_count")]}
FB = {
    "b_kw": lambda f: phi(f.keyword_hit_no_match_primary_rules, KB["kw"]),
    "b_prox": lambda f: phi(f.proximity_reject_count, KB["prox"]),
    "b_lgd": lambda f: phi(f.level_gate_downgrade_count, KB["lgd"]),
    "b_numd": lambda f: phi(f.unstructured_numeric_density, KB["numd"]),
    "b_docctx": lambda f: (f.doc_context_discount_count.fillna(0) > 0).astype(float).to_numpy(),
    "b_hr": lambda f: phi(f.hr_sensitive_lexicon_no_rule_count, KB["hr"]),
}
EXP_B = {k: -1 for k in FB}
def XB(f):
    X = pd.DataFrame({k: fn(f) for k, fn in FB.items()}, index=f.index)
    return pd.concat([X, dom_dum(f)], axis=1)
rB, keptB = greedy(list(FB), EXP_B, XB(b), b.y.to_numpy())
PB = {c: float(rB.params[c]) for c in rB.params.index}
b0B = beta0_map(rB.params)
print(f"\nbranch B kept: {keptB}")
for c in keptB: print(f"  {c:14s} β={rB.params[c]:+.3f}  p={rB.pvalues[c]:.1e}")
print("β0[domain]:", {d: round(v, 3) for d, v in b0B.items()})

# Platt refit trên validation branch-B
val = df[df.split == "validation"].copy(); val["br0"] = resolve_branch(val, route=False)
vb = val[val.br0 == "B"].copy()
def confB_raw(f):
    z = np.array([b0B.get(d, b0B[REF_DOM]) for d in f.domain], float)
    for c in keptB: z = z + PB[c] * FB[c](f)
    return 1 / (1 + np.exp(-z))
craw = confB_raw(vb)
lz = np.log(np.clip(craw, 1e-6, 1 - 1e-6) / (1 - np.clip(craw, 1e-6, 1 - 1e-6)))
lr_ = LogisticRegression(C=1e6).fit(lz.reshape(-1, 1), (vb.ground_truth_level == "PUBLIC").astype(int))
PLATT = {"a": float(lr_.coef_[0][0]), "b": float(lr_.intercept_[0])}
print(f"Platt refit: a={PLATT['a']:.4f} b={PLATT['b']:.4f}")
def confB(f):
    c = confB_raw(f)
    z = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1 / (1 + np.exp(-(PLATT["a"] * z + PLATT["b"])))

HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])

# ═══════════ legacy baseline ═══════════
LEG = json.loads((OUT / "pha4_model_pre_pha8.json").read_text(encoding="utf-8")) if (OUT / "pha4_model_pre_pha8.json").exists() else json.loads((OUT / "pha4_model.json").read_text(encoding="utf-8"))
LEGA = json.loads((OUT / "pha4a_model.json").read_text(encoding="utf-8"))
LEGP0 = json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["platt"]
LRP = {r: v["precision"] for r, v in json.loads((OUT / "rule_precision_train.json").read_text(encoding="utf-8"))["rules"].items()}
def confB_leg(f):
    z = np.array([LEG["beta0_by_domain"].get(d, LEG["coefficients"]["const"]) for d in f.domain], float)
    bm = LEG["beta_map"]
    for n, k in LEG["phi"]["k"].items():
        bb = LEG["coefficients"].get(n, 0.0)
        if not bb: continue
        col = bm.get(n)
        x = (f[col].astype(float) if col and "+" not in col else (f.negation_suppress_count + f.negation_downgrade_count).astype(float))
        z = z + bb * phi(x.to_numpy(), k)
    if LEG["coefficients"].get("b7_doc_context_discount_applied", 0):
        z = z + LEG["coefficients"]["b7_doc_context_discount_applied"] * (f.doc_context_discount_count > 0).to_numpy()
    c = 1 / (1 + np.exp(-z)); zz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1 / (1 + np.exp(-(LEGP0["a"] * zz + LEGP0["b"])))
def confA_leg(f):
    g, g0, pk_ = LEGA["coefficients"], LEGA["gamma0_by_domain"], LEGA["phi"]["k"]
    z = np.array([g0.get(d, g.get("const", 5.0)) for d in f.domain], float)
    for sp in LEGA["feature_spec"]:
        gi = g.get(sp["name"], 0.0)
        if not gi: continue
        if sp["transform"] == "phi": z = z + gi * phi(f[sp["col"]].fillna(0).astype(float).to_numpy(), pk_[sp["name"]])
        elif sp["transform"] == "risk": z = z + gi * np.array([1 - min((LRP.get(r, 0.70 if r in FP_PRONE else 0.90) for r in ids), default=0.5) for ids in f.dec])
    return 1 / (1 + np.exp(-z))

def score(f, new=True):
    br = resolve_branch(f, route=new)
    out = np.full(len(f), np.nan)
    if new:
        out[br == "B"] = confB(f[br == "B"]); out[br == "A"] = confA(f[br == "A"], floor=True)
    else:
        out[br == "B"] = confB_leg(f[br == "B"]); out[br == "A"] = confA_leg(f[br == "A"])
    out[br == "short"] = HIGH_DEFAULT
    return out, br

def weights(gi):
    freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
    w = np.array([PROD_PRIOR[g] / freq[g] for g in gi]); return w * (len(w) / w.sum())
def cut(fr, conf, thrs):
    m = ~np.isnan(conf); gi, pi, cc = fr.gi.to_numpy()[m], fr.pi.to_numpy()[m], conf[m]
    w = weights(gi); ua = w[(gi - pi) >= 1].sum(); rows = []
    for t in thrs:
        s = cc >= t; ws = w[s].sum()
        if ws == 0: continue
        rows.append(dict(thr=round(t, 2), pct=ws / w.sum(), exact=w[s & (gi == pi)].sum() / ws,
                         over=w[s & (gi < pi)].sum() / ws, under=w[s & (gi > pi)].sum() / ws,
                         leak_recall=1 - w[s & ((gi - pi) >= 1)].sum() / ua))
    return pd.DataFrame(rows)
def ece(conf, yv, nb=10):
    conf, yv = np.asarray(conf, float), np.asarray(yv, float)
    e = np.linspace(0, 1, nb + 1); idx = np.clip(np.digitize(conf, e[1:-1]), 0, nb - 1); t = 0.0
    for b_ in range(nb):
        mm = idx == b_
        if mm.any(): t += mm.sum() / len(yv) * abs(conf[mm].mean() - yv[mm].mean())
    return t
def lr_at(fr, conf, tgt):
    m = ~np.isnan(conf); gi, pi, cc = fr.gi.to_numpy()[m], fr.pi.to_numpy()[m], conf[m]
    w = weights(gi); ua = w[(gi - pi) >= 1].sum()
    for t in np.arange(0.5, 0.995, 0.002):
        s = cc >= t
        if abs(w[s].sum() / w.sum() - tgt) < 0.005:
            return round(1 - w[s & ((gi - pi) >= 1)].sum() / ua, 3)
    return None

THRS = [round(x, 2) for x in np.arange(0.50, 0.96, 0.05)]
ho = df[df.split == "holdout"].copy()

print("\n" + "═" * 74 + "\n§5.3 CUT TABLE — HOLDOUT (reweight production), sweep 0.05\n" + "═" * 74)
tabs = {}
for tag, sc in [("V0 LEGACY", score(ho, new=False)[0]), ("V-PHA10 (S1..S3+HR probe, refit A+B)", score(ho, new=True)[0])]:
    d = cut(ho, sc, THRS); tabs[tag] = d
    dd = d.copy()
    for x in ["pct", "exact", "over", "under"]: dd[x] = (dd[x] * 100).round(1)
    dd["leak_recall"] = dd.leak_recall.round(3); dd.columns = ["ngưỡng", "%file", "đúng%", "over%", "under%", "leak-recall"]
    print(f"\n[{tag}]"); print(dd.to_string(index=False))

for part, P in [("validation", df[df.split == "validation"]), ("holdout", ho)]:
    br = resolve_branch(P, route=True)
    PA_ = P[br == "A"]; yA = (PA_.gi <= PA_.pi).astype(int).to_numpy()
    PB_ = P[br == "B"]; yB = (PB_.ground_truth_level == "PUBLIC").astype(int).to_numpy()
    print(f"\n{part}: AUC_A={roc_auc_score(yA, confA(PA_)):.4f} ECE_A={ece(confA(PA_), yA):.4f} | "
          f"AUC_B={roc_auc_score(yB, confB(PB_)):.4f} ECE_B={ece(confB(PB_), yB):.4f}")

print("\n── leak-recall @ Tier1% cố định (holdout) ──")
for tgt in (0.60, 0.70, 0.80):
    print(f"  {tgt:.0%}:  V0={lr_at(ho, score(ho, new=False)[0], tgt)}   V-PHA10={lr_at(ho, score(ho, new=True)[0], tgt)}")

c, br = score(ho, new=True); m = ~np.isnan(c); H = ho[m].copy(); H["c"] = c[m]; w = weights(H.gi.to_numpy())
for t in np.arange(0.5, 0.99, 0.002):
    if abs(w[H.c.to_numpy() >= t].sum() / w.sum() - 0.70) < 0.005: break
print(f"\n── per-domain @ t={t:.3f} (Tier1≈70%) ──")
for d in DOMAINS:
    s = H[H.domain == d]; wd = weights(s.gi.to_numpy()); t1 = s.c.to_numpy() >= t
    und = (s.gi.to_numpy() - s.pi.to_numpy()) >= 1
    print(f"  {d:16s} Tier1={wd[t1].sum()/wd.sum():.3f} leak_recall={1-wd[t1&und].sum()/max(wd[und].sum(),1e-9):.3f} n_under={int(und.sum())}")

(OUT / "pha10_refit.json").write_text(json.dumps({
    "branch_A": {"kept": keptA, "gamma": PA, "gamma0": g0A, "k": KA},
    "branch_B": {"kept": keptB, "beta": PB, "beta0": b0B, "k": KB, "platt": PLATT},
    "cut_holdout_v0": tabs["V0 LEGACY"].round(6).to_dict("records"),
    "cut_holdout_pha10": tabs["V-PHA10 (S1..S3+HR probe, refit A+B)"].round(6).to_dict("records"),
}, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha10_refit.json")
