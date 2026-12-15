# %% [markdown]
# # Pha 8 — Cải thiện FileConfidence (Lối A) + đánh giá lại
#
# Mục tiêu: giảm nhóm "engine ĐÚNG nhưng FC < t1" (35,6% file đúng) và tăng
# leak-recall, **không rescan engine** — chỉ refit lớp FileConfidence trên `train`,
# hiệu chuẩn trên `validation`, đánh giá 1 lần trên `holdout`.
#
# Biến thể:
#   V2   = baseline production (route + A-floor)                — công thức V2 hiện tại
#   A1   = V2 + risk cross-fit(5-fold) + số hạng tương tác risk×corroboration (nhánh A refit)
#   A2   = V2 + t1 theo domain (hr .88 / healthcare .92 / còn lại .94)
#   A3   = V2 + số hạng bằng chứng dương nhánh B (clean_evidence) — nhánh B refit + Platt lại
#   V8   = A1 + A2 + A3
#
# Hard-gate: ECE_B ≤ 0,05 · ECE_A ≤ 0,01 · under% trong Tier1 ≤ mức V2.
#
# Đầu ra: `pha2out/pha8_result.json`, `tailieu/pha8-ket-qua-cai-tien.md`

# %%
from __future__ import annotations
import json, pathlib, sys, hashlib
import numpy as np, pandas as pd
import statsmodels.api as sm

for _s in (sys.stdout, sys.stderr):
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass

OUT = pathlib.Path("pha2out")
J = lambda p: json.loads((OUT / p).read_text(encoding="utf-8"))
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
DOMAINS = ["finance_banking", "healthcare", "hr", "insurance"]
PROD_PRIOR = [0.70, 0.20, 0.05, 0.05]
MIN_LEN, ERR_THR = 200, 0.30
A_FLOOR = 0.97
T1_FLAT = 0.94
T1_DOM = {"hr": 0.88, "healthcare": 0.92}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
PRIOR_DEF, PRIOR_FP, PRIOR_STR = 0.90, 0.70, 10.0
ALPHA = 0.05

mB, mA, pha5 = J("pha4_model.json"), J("pha4a_model.json"), J("pha5_result.json")
PLATT0 = pha5["platt"]
HIGH_DEFAULT = float(pha5["high_default"])
LRP_FULL = {r: v["precision"] for r, v in J("rule_precision_train.json")["rules"].items()}

df = pd.read_json("pha2out/features_split.jsonl", lines=True)
df["gt_idx"] = df.ground_truth_level.map(LVL_IDX)
df["pred_idx"] = df.predicted_level.map(LVL_IDX)
df["dec"] = df.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, tuple, np.ndarray)) else [])

def phi(x, k): return 1.0 - np.exp(-np.asarray(x, float) / k)

def resolve_branch(f, route=True):
    isA = f.branch_a_applicable.fillna(False).to_numpy() | f.has_always_secret_rule.fillna(False).to_numpy()
    err = (f.chunk_error_ratio.fillna(0) > ERR_THR).to_numpy()
    short = (f.file_effective_length < MIN_LEN).to_numpy()
    if route:
        isA = isA | ((f.match_count.fillna(0).to_numpy() > 0) & (f.pred_idx.to_numpy() > 0) & ~isA & ~err)
    return np.select([isA, err, short], ["A", "error", "short"], default="B")

df["branch"] = resolve_branch(df)

def weights(gi):
    freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
    w = np.array([PROD_PRIOR[g] / freq[g] for g in gi])
    return w * (len(w) / w.sum())

def ece(conf, y, nb=10):
    conf, y = np.asarray(conf, float), np.asarray(y, float)
    if len(y) == 0: return float("nan")
    e = np.linspace(0, 1, nb + 1); idx = np.clip(np.digitize(conf, e[1:-1]), 0, nb - 1); tot = 0.0
    for bk in range(nb):
        m = idx == bk
        if m.any(): tot += m.sum() / len(y) * abs(conf[m].mean() - y[m].mean())
    return tot

# %% [markdown]
# ## 1. §7.2 precision — full-train + 5-fold cross-fit (bỏ in-sample leak §9.3)

# %%
def rule_prec_table(sub: pd.DataFrame) -> dict:
    tot, ok = {}, {}
    for ids, gi, pi in zip(sub.dec, sub.gt_idx.to_numpy(), sub.pred_idx.to_numpy()):
        for r in ids:
            tot[r] = tot.get(r, 0) + 1
            ok[r] = ok.get(r, 0) + int(gi <= pi)
    out = {}
    for r, t in tot.items():
        pri = PRIOR_FP if r in FP_PRONE else PRIOR_DEF
        out[r] = (ok[r] + pri * PRIOR_STR) / (t + PRIOR_STR)
    return out

def prec_of(tbl, r): return tbl.get(r, PRIOR_FP if r in FP_PRONE else PRIOR_DEF)

tr_A = df[(df.split == "train") & df.branch_a_applicable.fillna(False) & (df.dec.str.len() > 0)].copy()
tr_A["yA"] = (tr_A.gt_idx <= tr_A.pred_idx).astype(int)

def fold_of(doc_id):
    return int(hashlib.md5(str(doc_id).encode()).hexdigest(), 16) % 5

tr_A["fold"] = tr_A.doc_id.map(fold_of)
# cross-fit risk cho train: mỗi fold dùng precision đo trên 4 fold còn lại
cf_risk = np.zeros(len(tr_A))
for k in range(5):
    tbl = rule_prec_table(tr_A[tr_A.fold != k])
    mask = (tr_A.fold == k).to_numpy()
    cf_risk[mask] = [1.0 - min((prec_of(tbl, r) for r in ids), default=0.5) for ids in tr_A.dec[mask]]
tr_A["risk_cf"] = cf_risk
tr_A["risk_full"] = [1.0 - min((prec_of(LRP_FULL, r) for r in ids), default=0.5) for ids in tr_A.dec]
print(f"risk cross-fit vs full-train (train∩A, n={len(tr_A)}): "
      f"mean cf={tr_A.risk_cf.mean():.4f}  full={tr_A.risk_full.mean():.4f}  "
      f"corr={np.corrcoef(tr_A.risk_cf, tr_A.risk_full)[0,1]:.4f}")

# %% [markdown]
# ## 2. A1 — refit nhánh A với risk_cf + tương tác risk×corroboration
#
# corrob ∈ [0,1] = trung bình 3 tín hiệu corroboration đã chuẩn hóa.
# z_A = γ0[domain] + γr·risk + γrc·(risk·corrob) + γu·φ(unstructured_numeric_hits)
# Kỳ vọng: γr < 0 · γrc > 0 (corroboration làm DỊU phạt risk) · γu < 0.

# %%
UN_K = mA["phi"]["k"]["gA6_unstructured_numeric"]

def corrob(f):
    dr = np.clip(f.decisive_distinct_rules.fillna(0).to_numpy(), 0, 3) / 3.0
    hv = f.decisive_has_validator.fillna(False).astype(float).to_numpy()
    bs = np.clip(f.decisive_base_score.fillna(0).to_numpy(), 0, 1)
    return (dr + hv + bs) / 3.0

tr_A["corrob"] = corrob(tr_A)
tr_A["un_phi"] = phi(tr_A.unstructured_numeric_hits.fillna(0).to_numpy(), UN_K)

Xa = pd.DataFrame(index=tr_A.index)
Xa["risk"] = tr_A.risk_cf
Xa["risk_x_corrob"] = tr_A.risk_cf * tr_A.corrob
Xa["un_phi"] = tr_A.un_phi
dom_d = pd.get_dummies(tr_A.domain, prefix="dom", drop_first=True).astype(float)
dom_d.index = tr_A.index
Xa_full = sm.add_constant(pd.concat([Xa, dom_d], axis=1), has_constant="add").astype(float)
y0 = tr_A.yA.mean(); start = np.zeros(Xa_full.shape[1])
start[list(Xa_full.columns).index("const")] = np.log(y0 / (1 - y0))
resA = sm.Logit(tr_A.yA.to_numpy(), Xa_full).fit(start_params=start, method="newton", maxiter=200, disp=False)
print(resA.summary2().tables[1].round(4).to_string())

EXP_A = {"risk": -1, "risk_x_corrob": +1, "un_phi": -1}
sanityA = all(np.sign(resA.params[c]) in (0, EXP_A[c]) for c in EXP_A)
pA = {c: float(resA.pvalues[c]) for c in EXP_A}
print(f"A1 sanity(dấu)={sanityA}  p-values={ {k: round(v,4) for k,v in pA.items()} }")

gA_new = {c: float(resA.params[c]) for c in resA.params.index}
gammaA0_new = {DOMAINS[0]: gA_new["const"]}
for d in DOMAINS[1:]:
    gammaA0_new[d] = gA_new["const"] + gA_new.get(f"dom_{d}", 0.0)

def confA_new(f, floor=True):
    r_full = np.array([1.0 - min((prec_of(LRP_FULL, r) for r in ids), default=0.5) for ids in f.dec])
    cr = corrob(f)
    z = f.domain.map(gammaA0_new).fillna(gA_new["const"]).to_numpy(float)
    z = z + gA_new["risk"] * r_full + gA_new["risk_x_corrob"] * (r_full * cr)
    z = z + gA_new["un_phi"] * phi(f.unstructured_numeric_hits.fillna(0).to_numpy(), UN_K)
    c = 1 / (1 + np.exp(-z))
    if floor:
        elig = (f.pred_idx.to_numpy() == 3) | f.has_always_secret_rule.fillna(False).to_numpy()
        c = np.where(elig, np.maximum(c, A_FLOOR), c)
    return c

# %% [markdown]
# ## 3. A3 — refit nhánh B + số hạng bằng chứng dương `clean_evidence`
#
# clean_evidence = φ(file_effective_length ; k=p75 train-B) · 1[Σ near-miss counts == 0]
# Kỳ vọng β_clean > 0 (file dài & tuyệt đối sạch → leo TRÊN β0[domain]).

# %%
# chỉ tín hiệu near-miss "mạnh" — KHÔNG gồm keyword_hit_no_match_primary (fire 97%,
# gần như bias phổ quát → "all-zero kèm kw" chỉ 51/3910 file, wrong-sign do nhiễu).
NM_COLS = ["proximity_reject_count", "level_gate_downgrade_count",
           "unstructured_numeric_hits", "validator_fail_count", "negation_suppress_count",
           "negation_downgrade_count", "doc_context_discount_count"]
tr_B = df[(df.split == "train") & (df.branch == "B")].copy()
tr_B["y"] = (tr_B.ground_truth_level == "PUBLIC").astype(int)
EFFLEN_K = float(np.percentile(tr_B.file_effective_length.clip(upper=20000), 75))

def clean_ev(f):
    allzero = np.ones(len(f), bool)
    for c in NM_COLS:
        allzero &= (f[c].fillna(0).to_numpy() == 0)
    return phi(f.file_effective_length.clip(upper=20000).to_numpy(), EFFLEN_K) * allzero

bk = mB["phi"]["k"]; bmap = mB["beta_map"]
def bfeat(f):
    d = {}
    d["kw"] = phi(f.keyword_hit_no_match_primary_rules.fillna(0).to_numpy(), bk["b1_keyword_hit_no_match_primary"])
    d["prox"] = phi(f.proximity_reject_count.fillna(0).to_numpy(), bk["b4_proximity_reject"])
    d["gate"] = phi(f.level_gate_downgrade_count.fillna(0).to_numpy(), bk["b6_level_gate_downgrade"])
    d["numden"] = phi(f.unstructured_numeric_density.fillna(0).to_numpy(), bk["b8_unstructured_numeric_density"])
    d["doc"] = (f.doc_context_discount_count.fillna(0).to_numpy() > 0).astype(float)
    d["clean_ev"] = clean_ev(f)
    return pd.DataFrame(d, index=f.index)

Xb = bfeat(tr_B)
domb = pd.get_dummies(tr_B.domain, prefix="dom", drop_first=True).astype(float); domb.index = tr_B.index
Xb_full = sm.add_constant(pd.concat([Xb, domb], axis=1), has_constant="add").astype(float)
yb0 = tr_B.y.mean(); sb = np.zeros(Xb_full.shape[1]); sb[list(Xb_full.columns).index("const")] = np.log(yb0/(1-yb0))
resB = sm.Logit(tr_B.y.to_numpy(), Xb_full).fit(start_params=sb, method="newton", maxiter=200, disp=False)
print(resB.summary2().tables[1].round(4).to_string())
EXP_B = {"kw": -1, "prox": -1, "gate": -1, "numden": -1, "doc": -1, "clean_ev": +1}
sanityB = all(np.sign(resB.params[c]) in (0, EXP_B[c]) for c in EXP_B)
print(f"A3 sanity(dấu)={sanityB}  p(clean_ev)={float(resB.pvalues['clean_ev']):.4f}")

gB_new = {c: float(resB.params[c]) for c in resB.params.index}
betaB0_new = {DOMAINS[0]: gB_new["const"]}
for d in DOMAINS[1:]:
    betaB0_new[d] = gB_new["const"] + gB_new.get(f"dom_{d}", 0.0)

# re-Platt trên validation ∩ B
va_B = df[(df.split == "validation") & (df.branch == "B")].copy()
va_B["y"] = (va_B.ground_truth_level == "PUBLIC").astype(int)
def confB_raw_new(f):
    Xf = bfeat(f)
    z = f.domain.map(betaB0_new).fillna(gB_new["const"]).to_numpy(float)
    for c in EXP_B: z = z + gB_new[c] * Xf[c].to_numpy()
    return 1 / (1 + np.exp(-z))
craw_va = np.clip(confB_raw_new(va_B), 1e-6, 1-1e-6)
lz = np.log(craw_va/(1-craw_va))
platt = sm.Logit(va_B.y.to_numpy(), sm.add_constant(lz)).fit(disp=False)
PLATT_NEW = {"a": float(platt.params[1]), "b": float(platt.params[0])}
print(f"A3 Platt lại (validation∩B): a={PLATT_NEW['a']:.4f} b={PLATT_NEW['b']:.4f}")

def confB_new(f):
    craw = np.clip(confB_raw_new(f), 1e-6, 1-1e-6)
    z = np.log(craw/(1-craw))
    return 1/(1+np.exp(-(PLATT_NEW["a"]*z + PLATT_NEW["b"])))

# %% [markdown]
# ## 4. Baseline V2 (công thức hiện tại) — để so sánh

# %%
LRP = LRP_FULL
def confB_v2(f):
    z = f.domain.map(mB["beta0_by_domain"]).fillna(mB["coefficients"]["const"]).to_numpy(float)
    for n, k in mB["phi"]["k"].items():
        bb = mB["coefficients"].get(n, 0.0)
        if not bb: continue
        col = bmap.get(n)
        x = (f[col].astype(float).to_numpy() if col and "+" not in col
             else (f.negation_suppress_count + f.negation_downgrade_count).astype(float).to_numpy())
        z = z + bb * phi(x, k)
    if mB["coefficients"].get("b7_doc_context_discount_applied", 0):
        z = z + mB["coefficients"]["b7_doc_context_discount_applied"] * (f.doc_context_discount_count > 0).to_numpy()
    c = np.clip(1/(1+np.exp(-z)), 1e-6, 1-1e-6)
    z2 = np.log(c/(1-c))
    return 1/(1+np.exp(-(PLATT0["a"]*z2 + PLATT0["b"])))

def confA_v2(f, floor=True):
    g, g0, pk = mA["coefficients"], mA["gamma0_by_domain"], mA["phi"]["k"]
    z = f.domain.map(g0).fillna(g.get("const", 5.0)).to_numpy(float)
    z = z + g["gA4_risk"] * np.array([1 - min((prec_of(LRP, r) for r in ids), default=0.5) if ids else 0.30 for ids in f.dec])
    z = z + g["gA6_unstructured_numeric"] * phi(f.unstructured_numeric_hits.fillna(0).to_numpy(), pk["gA6_unstructured_numeric"])
    c = 1/(1+np.exp(-z))
    if floor:
        elig = (f.pred_idx.to_numpy() == 3) | f.has_always_secret_rule.fillna(False).to_numpy()
        c = np.where(elig, np.maximum(c, A_FLOOR), c)
    return c

# %% [markdown]
# ## 5. Chấm điểm + đánh giá holdout

# %%
def score(f, confA_fn, confB_fn):
    br = f.branch.to_numpy()
    out = np.full(len(f), np.nan)
    mA_ = br == "A"; mB_ = br == "B"; mS_ = br == "short"
    if mA_.any(): out[mA_] = confA_fn(f[mA_])
    if mB_.any(): out[mB_] = confB_fn(f[mB_])
    if mS_.any(): out[mS_] = HIGH_DEFAULT
    return out, br

ho = df[df.split == "holdout"].copy()

VARIANTS = {
    "V2 baseline": (confA_v2, confB_v2, T1_FLAT),
    "A1 risk-refit": (confA_new, confB_v2, T1_FLAT),
    "A2 domain-t1": (confA_v2, confB_v2, T1_DOM),
    "A3 B-refit": (confA_v2, confB_new, T1_FLAT),
    "V8 A2+A3": (confA_v2, confB_new, T1_DOM),
}

def t1_arr(dom, t1):
    return np.array([t1.get(d, T1_FLAT) for d in dom]) if isinstance(t1, dict) else np.full(len(dom), t1)

def evaluate(name, confA_fn, confB_fn, t1):
    c, br = score(ho, confA_fn, confB_fn)
    m = ~np.isnan(c)
    g = ho[m].copy(); g["c"] = c[m]; g["br"] = br[m]
    gi, pi = g.gt_idx.to_numpy(), g.pred_idx.to_numpy()
    w = weights(gi); und = (gi - pi) >= 1
    T1 = t1_arr(g.domain.to_numpy(), t1)
    tier1 = g.c.to_numpy() >= T1

    # cut table (reweight) tại các mốc cố định của FC
    rows = []
    for t in (0.70, 0.80, 0.85, 0.90, 0.94):
        s = c[m] >= t; ws = w[s].sum()
        if ws == 0: continue
        rows.append(dict(thr=t, pct=ws/w.sum(), exact=w[s & (gi==pi)].sum()/ws,
                         over=w[s & (gi<pi)].sum()/ws, under=w[s & und].sum()/ws,
                         leak_recall=1 - w[s & und].sum()/w[und].sum()))
    cut = pd.DataFrame(rows)

    # tại Tier1 thực tế (t1 có thể theo domain)
    tier1_pct = w[tier1].sum()/w.sum()
    leak_recall_t1 = 1 - w[tier1 & und].sum()/w[und].sum()
    under_in_t1 = w[tier1 & und].sum()/w[tier1].sum()
    exact_in_t1 = w[tier1 & (gi==pi)].sum()/w[tier1].sum()

    # nhóm "đúng nhưng < t1" (raw count, không reweight)
    correct = gi == pi
    correct_low = correct & ~tier1
    cl_pct = correct_low.sum()/correct.sum()
    cl_by_dom = {d: int((correct_low & (g.domain.to_numpy()==d)).sum()) for d in DOMAINS}

    # under caught/missed (raw)
    n_under = int(und.sum())
    missed = int((und & tier1).sum())
    missed_by_dom = {d: int((und & tier1 & (g.domain.to_numpy()==d)).sum()) for d in DOMAINS}

    # leak_recall tại Tier1 CỐ ĐỊNH = 70% (apples-to-apples, quét ngưỡng)
    lr_at_70 = None
    cc = c[m]
    for tt in np.arange(0.50, 0.995, 0.0025):
        s = cc >= tt
        if abs(w[s].sum()/w.sum() - 0.70) < 0.006:
            lr_at_70 = 1 - w[s & und].sum()/w[und].sum()
            break

    # ECE per branch
    mBk = g.br.to_numpy() == "B"; mAk = g.br.to_numpy() == "A"
    yB = (g.ground_truth_level.to_numpy()[mBk] == "PUBLIC").astype(int)
    yA = (gi[mAk] <= pi[mAk]).astype(int)
    eceB, eceA = ece(g.c.to_numpy()[mBk], yB), ece(g.c.to_numpy()[mAk], yA)

    return dict(name=name, cut=cut, tier1_pct=tier1_pct, leak_recall_t1=leak_recall_t1, lr_at_70=lr_at_70,
                under_in_t1=under_in_t1, exact_in_t1=exact_in_t1, cl_pct=cl_pct,
                cl_by_dom=cl_by_dom, n_under=n_under, missed=missed, missed_by_dom=missed_by_dom,
                eceB=eceB, eceA=eceA)

results = {name: evaluate(name, *v) for name, v in VARIANTS.items()}

print("\n" + "═"*92)
print(f"{'variant':16s} {'Tier1%':>7} {'lr@t1':>7} {'lr@70%':>7} {'under@T1':>9} {'exact@T1':>9} "
      f"{'đúng<t1':>8} {'LỌT':>5} {'ECE_B':>7} {'ECE_A':>7}  gate")
print("═"*100)
base = results["V2 baseline"]
SIGN_OK = {"V2 baseline": True, "A1 risk-refit": sanityA, "A2 domain-t1": True,
           "A3 B-refit": sanityB, "V8 A2+A3": sanityB}
for name, r in results.items():
    ok = (r["eceB"] <= 0.05 and r["eceA"] <= 0.01 and SIGN_OK[name]
          and (r["lr_at_70"] is None or r["lr_at_70"] >= base["lr_at_70"] - 1e-3))
    gate = "OK" if ok else "FAIL"
    lr70 = f"{r['lr_at_70']:.3f}" if r["lr_at_70"] is not None else "  —  "
    print(f"{name:16s} {r['tier1_pct']*100:6.1f}% {r['leak_recall_t1']:7.3f} {lr70:>7} {r['under_in_t1']*100:8.3f}% "
          f"{r['exact_in_t1']*100:8.1f}% {r['cl_pct']*100:7.1f}% {r['missed']:5d} {r['eceB']:7.4f} {r['eceA']:7.4f}  {gate}")

print("\n── §5.3 cut table (holdout, reweight) ──")
for name, r in results.items():
    d = r["cut"].copy()
    for x in ["pct","exact","over","under"]: d[x] = (d[x]*100).round(1)
    d["leak_recall"] = d.leak_recall.round(3)
    print(f"\n[{name}]"); print(d.to_string(index=False))

print("\n── nhóm 'đúng nhưng < t1' theo domain (holdout raw count) ──")
for name, r in results.items():
    print(f"  {name:16s} tổng {sum(r['cl_by_dom'].values()):4d}  {r['cl_by_dom']}")
print("\n── under LỌT (fc≥t1) theo domain (holdout raw) ──")
for name, r in results.items():
    print(f"  {name:16s} tổng {r['missed']:3d}/{r['n_under']}  {r['missed_by_dom']}")

# %%
out = {
    "created": pd.Timestamp.utcnow().isoformat(),
    "note": "Lối A — refit lớp FileConfidence, không rescan engine",
    "A1": {"coef": gA_new, "gamma0_by_domain": gammaA0_new, "p_values": pA,
           "sanity_sign": bool(sanityA), "risk_source": "cross-fit 5-fold trên train, eval dùng full-train",
           "corrob_def": "mean(clip(distinct_rules,0,3)/3, has_validator, clip(base_score,0,1))"},
    "A2": {"t1_domain": T1_DOM},
    "A3": {"coef": gB_new, "beta0_by_domain": betaB0_new, "platt": PLATT_NEW,
           "efflen_k": EFFLEN_K, "sanity_sign": bool(sanityB),
           "p_clean_ev": float(resB.pvalues["clean_ev"]),
           "clean_ev_def": "phi(file_effective_length; k=p75 train-B) * 1[tất cả near-miss counts == 0]"},
    "holdout_eval": {name: {k: (v.to_dict("records") if isinstance(v, pd.DataFrame) else v)
                            for k, v in r.items()} for name, r in results.items()},
    "hard_gate": {"ece_B_max": 0.05, "ece_A_max": 0.01},
}
(OUT / "pha8_result.json").write_text(json.dumps(out, indent=2, ensure_ascii=False, default=float), encoding="utf-8")
print("\n✅ pha2out/pha8_result.json")
