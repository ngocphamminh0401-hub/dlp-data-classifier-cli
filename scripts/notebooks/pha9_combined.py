# %% [markdown]
# # Pha 9 — Mô hình kết hợp: A-floor + routing + S4 + S2 (+ level_gate branch A)
# Đo lại §5.3 sweep 0.05 trên holdout. Tất cả KHÔNG cần rescan engine.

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

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
PLVL = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3, "SECRET": 3, "": 0}
DOMAINS = ["finance_banking", "healthcare", "hr", "insurance"]
REF_DOM = "finance_banking"
PROD_PRIOR = [0.70, 0.20, 0.05, 0.05]
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
NFOLD, SEED = 5, 20260908
A_FLOOR = 0.97
T1_DOM = {"hr": 0.88, "healthcare": 0.93}

# ── rule metadata + compound ──
def rpfx(rid):
    m = re.match(r"^(.*)_\d+$", rid); return m.group(1) if m else rid
RULE_META = {}
for f in glob.glob("rules/**/*.yaml", recursive=True):
    if f.endswith("rules.yaml"): continue
    try: d = yaml.safe_load(pathlib.Path(f).read_text(encoding="utf-8"))
    except Exception: continue
    if isinstance(d, dict) and "id" in d:
        RULE_META[d["id"]] = {"category": d.get("category", ""), "tags": d.get("tags", []) or [], "prefix": rpfx(d["id"])}
CUSTOM_TAGS = {"pii_strong", "financial_personal"}
def rule_tags(rid):
    m = RULE_META.get(rid)
    if not m: return {rid, rpfx(rid)}
    ts = {m["category"], rid, m["prefix"], f'{m["category"]}_{m["prefix"]}'}
    return ts | {t for t in m["tags"] if t in CUSTOM_TAGS}
_ry = yaml.safe_load(pathlib.Path("rules/rules.yaml").read_text(encoding="utf-8"))
COMPOUND = [{"conditions": c["conditions"], "result": PLVL[c.get("result_level", "")],
             "min_comp": PLVL.get(c.get("min_component_level", ""), 0),
             "ctx": c.get("context_conditions", []) or []} for c in _ry.get("compound_rules", [])]

df = pd.read_json("pha2out/features_split.jsonl", lines=True)
df["gi"] = df.ground_truth_level.map(LVL_IDX); df["pi"] = df.predicted_level.map(LVL_IDX)
df["dec"] = df.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, tuple, np.ndarray)) else [])

def cnm(matches, cur):
    tags, tl = set(), {}
    for m in (matches if isinstance(matches, (list, np.ndarray)) else []):
        lv = int(m.get("level", 0))
        for t in rule_tags(m.get("rule_id")):
            tags.add(t); tl[t] = max(tl.get(t, 0), lv)
    s = 0.0
    for cr in COMPOUND:
        if cr["result"] <= cur: continue
        cs = cr["conditions"]
        if cr["ctx"] and not all(c in tags for c in cr["ctx"]): continue
        sat = sum(1 for c in cs if c in tags)
        if sat == len(cs) - 1: s += sat / len(cs)
        elif sat == len(cs) and cr["min_comp"] > 0 and min((tl.get(c, 0) for c in cs), default=0) == cr["min_comp"] - 1:
            s += 0.5
    return s

df["cnm"] = [cnm(m, p) for m, p in zip(df.matches, df.pi)]

# ── cross-fit per-rule stats on train∩A ──
A = df[df.branch_a_applicable.fillna(False)].copy()
A["yA"] = (A.gi <= A.pi).astype(int)
trA = A[A.split == "train"].copy()
rng = np.random.default_rng(SEED)
fold = pd.Series(rng.integers(0, NFOLD, len(trA)), index=trA.index)

def _prec(sub):
    tot, ok = {}, {}
    for ids, gi, pi in zip(sub.dec, sub.gi, sub.pi):
        for r in ids: tot[r] = tot.get(r, 0) + 1; ok[r] = ok.get(r, 0) + int(gi <= pi)
    return {r: (ok[r] + (0.70 if r in FP_PRONE else 0.90) * 10) / (tot[r] + 10) for r in tot}
def _up(sub):
    tot, u = {}, {}
    for ids, y in zip(sub.matched_rule_ids, (sub.gi > sub.pi).astype(int)):
        for r in (ids if isinstance(ids, (list, np.ndarray)) else []):
            tot[r] = tot.get(r, 0) + 1; u[r] = u.get(r, 0) + y
    return {r: (u[r] + 0.10 * 12) / (tot[r] + 12) for r in tot}

PREC_F, UP_F = _prec(trA), _up(trA)
def g_prec(rp, r): return rp.get(r, 0.70 if r in FP_PRONE else 0.90)
risk_cf = pd.Series(index=trA.index, dtype=float); up_cf = pd.Series(index=trA.index, dtype=float)
for k in range(NFOLD):
    pk, uk = _prec(trA[fold != k]), _up(trA[fold != k])
    for i in trA.index[fold == k]:
        risk_cf[i] = 1 - min((g_prec(pk, r) for r in trA.at[i, "dec"]), default=0.5)
        ids = trA.at[i, "matched_rule_ids"]
        up_cf[i] = max((uk.get(r, 0.10) for r in (ids if isinstance(ids, (list, np.ndarray)) else [])), default=0.10)

def risk_full(f):
    return np.array([1 - min((g_prec(PREC_F, r) for r in ids), default=0.5) if ids else 0.30 for ids in f.dec])
def up_full(f):
    return np.array([max((UP_F.get(r, 0.10) for r in (ids if isinstance(ids, (list, np.ndarray)) else [])), default=0.10)
                     for ids in f.matched_rule_ids])

def phi(x, k): return 1.0 - np.exp(-np.asarray(x, float) / k)
K_NUM = float(np.percentile(trA.loc[trA.unstructured_numeric_hits.fillna(0) > 0, "unstructured_numeric_hits"], 75))
K_CNM = float(np.percentile(trA.loc[trA.cnm > 0, "cnm"], 75))
K_LGD = float(np.percentile(trA.loc[trA.level_gate_downgrade_count.fillna(0) > 0, "level_gate_downgrade_count"], 75))

# ── fit branch A ──
def dom_dum(f):
    d = pd.get_dummies(pd.Categorical(f.domain, categories=DOMAINS), prefix="dom", drop_first=True)
    d.index = f.index; return d.astype(float)

FEAT_A = {
    "risk": lambda f, cf=None: (risk_cf.to_numpy() if cf == "tr" else risk_full(f)),
    "numeric": lambda f, cf=None: phi(f.unstructured_numeric_hits.fillna(0).to_numpy(), K_NUM),
    "under_propensity": lambda f, cf=None: (up_cf.to_numpy() if cf == "tr" else up_full(f)),
    "compound_near_miss": lambda f, cf=None: phi(f.cnm.to_numpy(), K_CNM),
    "level_gate_A": lambda f, cf=None: phi(f.level_gate_downgrade_count.fillna(0).to_numpy(), K_LGD),
}
EXP_A = {"risk": -1, "numeric": -1, "under_propensity": -1, "compound_near_miss": -1, "level_gate_A": -1}

def build_XA(f, tr=False):
    X = pd.DataFrame(index=f.index)
    for n, fn in FEAT_A.items():
        X[n] = fn(f, "tr" if tr else None)
    return pd.concat([X, dom_dum(f)], axis=1)

y = trA.yA.to_numpy()
XA = build_XA(trA, tr=True)
kept = ["risk", "numeric", "under_propensity", "compound_near_miss", "level_gate_A"]
while True:
    cols = kept + [c for c in XA.columns if c.startswith("dom_")]
    XX = sm.add_constant(XA[cols], has_constant="add").astype(float)
    st = np.zeros(XX.shape[1]); st[0] = np.log(y.mean() / (1 - y.mean()))
    r = sm.Logit(y, XX).fit(start_params=st, method="newton", maxiter=300, disp=False)
    bad = [c for c in kept if np.sign(r.params[c]) not in (0, EXP_A[c])]
    if bad: kept.remove(bad[0]); print(f"drop sai dấu {bad[0]}"); continue
    weak = [c for c in kept if r.pvalues[c] > 0.05]
    if weak: w = max(weak, key=lambda c: r.pvalues[c]); kept.remove(w); print(f"drop p>0.05 {w} ({r.pvalues[w]:.3f})"); continue
    break
PA = {c: float(r.params[c]) for c in r.params.index}
print(f"\nbranch A kept: {kept}")
for c in kept: print(f"  {c:20s} γ={r.params[c]:+.3f}  p={r.pvalues[c]:.1e}")

def confA(f, floor=True):
    z = np.full(len(f), PA.get("const", 0.0))
    for d in DOMAINS:
        if d != REF_DOM: z = z + PA.get(f"dom_{d}", 0.0) * (f.domain.to_numpy() == d)
    for c in kept: z = z + PA[c] * FEAT_A[c](f)
    c_ = 1 / (1 + np.exp(-z))
    if floor:
        elig = (f.pi.to_numpy() == 3) | f.has_always_secret_rule.fillna(False).to_numpy()
        c_ = np.where(elig, np.maximum(c_, A_FLOOR), c_)
    return c_

# ── branch B legacy ──
LEG = json.loads((OUT / "pha4_model.json").read_text(encoding="utf-8"))
LEGP = json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["platt"]
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])
def confB(f):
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

def branch(f, route=True):
    isA = f.branch_a_applicable.fillna(False).to_numpy() | f.has_always_secret_rule.fillna(False).to_numpy()
    err = (f.chunk_error_ratio.fillna(0) > 0.30).to_numpy()
    short = (f.file_effective_length < 200).to_numpy()
    if route:
        isA = isA | ((f.match_count.fillna(0).to_numpy() > 0) & (f.pi.to_numpy() > 0) & ~isA & ~err)
    return np.select([isA, err, short], ["A", "error", "short"], default="B")

def score(f, route=True, floor=True):
    br = branch(f, route)
    out = np.full(len(f), np.nan)
    out[br == "B"] = confB(f[br == "B"])
    out[br == "A"] = confA(f[br == "A"], floor)
    out[br == "short"] = HIGH_DEFAULT
    return out, br

def weights(gi):
    freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
    w = np.array([PROD_PRIOR[g] / freq[g] for g in gi]); return w * (len(w) / w.sum())

def cut(fr, conf, thrs):
    m = ~np.isnan(conf)
    gi, pi, cc = fr.gi.to_numpy()[m], fr.pi.to_numpy()[m], conf[m]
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
    for b in range(nb):
        mm = idx == b
        if mm.any(): t += mm.sum() / len(yv) * abs(conf[mm].mean() - yv[mm].mean())
    return t

THRS = [round(x, 2) for x in np.arange(0.50, 0.96, 0.05)]
ho = df[df.split == "holdout"].copy()
val = df[df.split == "validation"].copy()

# baseline: legacy everything
LEGA = json.loads((OUT / "pha4a_model.json").read_text(encoding="utf-8"))
LRP = {r: v["precision"] for r, v in json.loads((OUT / "rule_precision_train.json").read_text(encoding="utf-8"))["rules"].items()}
def confA_legacy(f):
    g, g0, pk = LEGA["coefficients"], LEGA["gamma0_by_domain"], LEGA["phi"]["k"]
    z = np.array([g0.get(d, g.get("const", 5.0)) for d in f.domain], float)
    for sp in LEGA["feature_spec"]:
        gi = g.get(sp["name"], 0.0)
        if not gi: continue
        if sp["transform"] == "phi":
            z = z + gi * phi(f[sp["col"]].fillna(0).astype(float).to_numpy(), pk[sp["name"]])
        elif sp["transform"] == "risk":
            z = z + gi * np.array([1 - min((LRP.get(r, 0.70 if r in FP_PRONE else 0.90) for r in ids), default=0.5) for ids in f.dec])
    return 1 / (1 + np.exp(-z))
def score_legacy(f):
    br = branch(f, route=False)
    out = np.full(len(f), np.nan)
    out[br == "B"] = confB(f[br == "B"]); out[br == "A"] = confA_legacy(f[br == "A"]); out[br == "short"] = HIGH_DEFAULT
    return out, br

print("\n" + "═" * 78)
print("§5.3 CUT TABLE — HOLDOUT (reweight production), sweep 0.05")
print("═" * 78)
for tag, sc in [("V0 LEGACY", score_legacy(ho)[0]), ("V-FINAL (A-floor+routing+S4+S2+lgA)", score(ho)[0])]:
    d = cut(ho, sc, THRS).copy()
    for x in ["pct", "exact", "over", "under"]: d[x] = (d[x] * 100).round(1)
    d["leak_recall"] = d.leak_recall.round(3)
    d.columns = ["ngưỡng", "%file", "đúng%", "over%", "under%", "leak-recall"]
    print(f"\n[{tag}]"); print(d.to_string(index=False))

# AUC / ECE / gap
for part, P in [("validation", val), ("holdout", ho)]:
    br = branch(P); PA_ = P[br == "A"]; yv = (PA_.gi <= PA_.pi).astype(int).to_numpy()
    cA = confA(PA_, floor=True)
    print(f"\n{part:11s}: AUC_A={roc_auc_score(yv, cA):.4f}  ECE_A={ece(cA, yv):.4f}  n_A={len(PA_)}")

# leak-recall @ fixed Tier1%
def lr_at(fr, conf, tgt):
    m = ~np.isnan(conf); gi, pi, cc = fr.gi.to_numpy()[m], fr.pi.to_numpy()[m], conf[m]
    w = weights(gi); ua = w[(gi - pi) >= 1].sum()
    for t in np.arange(0.5, 0.995, 0.002):
        s = cc >= t
        if abs(w[s].sum() / w.sum() - tgt) < 0.005:
            return round(t, 3), round(1 - w[s & ((gi - pi) >= 1)].sum() / ua, 3)
    return None
print("\n── leak-recall tại Tier1% cố định (holdout) ──")
for tgt in (0.60, 0.70, 0.80):
    a = lr_at(ho, score_legacy(ho)[0], tgt); b = lr_at(ho, score(ho)[0], tgt)
    print(f"  Tier1%={tgt:.2f}:  V0 {a}   →   V-FINAL {b}")

# per-domain @ Tier1≈70%
c, br = score(ho); m = ~np.isnan(c); H = ho[m].copy(); H["c"] = c[m]; w = weights(H.gi.to_numpy())
for t in np.arange(0.5, 0.99, 0.002):
    if abs(w[H.c.to_numpy() >= t].sum() / w.sum() - 0.70) < 0.005: break
print(f"\n── per-domain @ t={t:.3f} (Tier1≈70%, holdout) ──")
for d in DOMAINS:
    s = H[H.domain == d]; wd = weights(s.gi.to_numpy()); t1 = s.c.to_numpy() >= t
    und = (s.gi.to_numpy() - s.pi.to_numpy()) >= 1
    print(f"  {d:16s} Tier1={wd[t1].sum()/wd.sum():.3f}  leak_recall={1-wd[t1&und].sum()/max(wd[und].sum(),1e-9):.3f}  n_under={int(und.sum())}")

# V-FINAL + t1 theo domain
print("\n── V-FINAL + t1 theo domain (hr .88 / hc .93 / else .94) ──")
t1v = np.array([T1_DOM.get(d, 0.94) for d in H.domain]); tier1 = H.c.to_numpy() >= t1v
gi, pi = H.gi.to_numpy(), H.pi.to_numpy(); w = weights(gi); und = (gi - pi) >= 1
print(f"  Tier1%={w[tier1].sum()/w.sum():.3f}  leak_recall={1-w[tier1&und].sum()/w[und].sum():.3f}  under_in_T1={w[tier1&und].sum()/w[tier1].sum():.4f}")

out = {"branch_A_kept": kept, "gamma_A": PA, "k": {"numeric": K_NUM, "cnm": K_CNM, "lgd": K_LGD},
       "cut_holdout_final": cut(ho, score(ho)[0], THRS).round(6).to_dict("records"),
       "cut_holdout_v0": cut(ho, score_legacy(ho)[0], THRS).round(6).to_dict("records")}
(OUT / "pha9_combined.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha9_combined.json")
