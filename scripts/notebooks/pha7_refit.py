# %% [markdown]
# # Pha 7 — Cải tiến FileConfidence & đo lại §5.3 (holdout)
#
# Kết quả khảo sát refit (xem cuối file / notes):
#  - **cross-fit `risk`** (5-fold): γ4 gần như KHÔNG đổi (−9,75 vs −9,73) → in-sample
#    leak §9.3 không đáng kể → giữ nguyên.
#  - **rate-normalize branch B** (÷ chunk_count): 99,96% file corpus = 1 chunk → **no-op**.
#  - **term dương `pred_idx`** (branch A, target not_under): fit ÂM (−0,39) — vì
#    pred=CONFIDENTIAL là nhóm hay under nhất (not_under 0,89 < pred=INTERNAL 0,95).
#  - **`always_secret` / `pred==RESTRICTED`**: not_under = **1,000 tuyệt đối** (4163 +
#    5056 file) → perfect separation, KHÔNG fit được bằng logistic → xử lý bằng
#    **hard floor** ngoài mô hình.
#
# Vậy cải tiến an toàn (giữ target not_under, không đụng engine):
#   V1  A-floor : file branch-A có (pred==RESTRICTED ∨ always_secret) → conf ≥ 0,97
#                 (structurally không thể under-classify → 0 rủi ro rò lọt)
#   V2  +routing: file bằng chứng mạnh (match_count>0, pred>PUBLIC, ¬branch_a) → chấm branch A
#   V3  +t1 theo domain : t1[hr]=0,88 · t1[healthcare]=0,93 · còn lại 0,94
#                         (lever minh bạch cho trần cấu trúc HR — đánh đổi leak-recall)

# %%
from __future__ import annotations
import json, pathlib, sys
import numpy as np, pandas as pd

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
T1_DOM = {"hr": 0.88, "healthcare": 0.93}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}

mB, mA, pha5 = J("pha4_model.json"), J("pha4a_model.json"), J("pha5_result.json")
PLATT = pha5["platt"]
LRP = {r: v["precision"] for r, v in J("rule_precision_train.json")["rules"].items()}
HIGH_DEFAULT = float(pha5["high_default"])

df = pd.read_json("pha2out/features_split.jsonl", lines=True)
df["gt_idx"] = df.ground_truth_level.map(LVL_IDX)
df["pred_idx"] = df.predicted_level.map(LVL_IDX)
df["dec"] = df.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, tuple, np.ndarray)) else [])


def phi(x, k): return 1.0 - np.exp(-np.asarray(x, float) / k)


def resolve_branch(f, route=False):
    isA = f.branch_a_applicable.fillna(False).to_numpy() | f.has_always_secret_rule.fillna(False).to_numpy()
    err = (f.chunk_error_ratio.fillna(0) > ERR_THR).to_numpy()
    short = (f.file_effective_length < MIN_LEN).to_numpy()
    if route:
        isA = isA | ((f.match_count.fillna(0).to_numpy() > 0) & (f.pred_idx.to_numpy() > 0) & ~isA & ~err)
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


def _rprec(r): return LRP.get(r, 0.70 if r in FP_PRONE else 0.90)


def confB(f):
    z = np.array([mB["beta0_by_domain"].get(d, mB["coefficients"]["const"]) for d in f.domain], float)
    bm = mB["beta_map"]
    for n, k in mB["phi"]["k"].items():
        bb = mB["coefficients"].get(n, 0.0)
        if not bb: continue
        col = bm.get(n)
        x = (f[col].astype(float) if col and "+" not in col
             else (f.negation_suppress_count + f.negation_downgrade_count).astype(float))
        z = z + bb * phi(x.to_numpy(), k)
    if mB["coefficients"].get("b7_doc_context_discount_applied", 0):
        z = z + mB["coefficients"]["b7_doc_context_discount_applied"] * (f.doc_context_discount_count > 0).to_numpy()
    c = 1 / (1 + np.exp(-z))
    zz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1 / (1 + np.exp(-(PLATT["a"] * zz + PLATT["b"])))


def confA(f, floor=False):
    g, g0, pk = mA["coefficients"], mA["gamma0_by_domain"], mA["phi"]["k"]
    z = np.array([g0.get(d, g.get("const", 5.0)) for d in f.domain], float)
    for sp in mA["feature_spec"]:
        gi = g.get(sp["name"], 0.0)
        if not gi: continue
        if sp["transform"] == "phi":
            z = z + gi * phi(f[sp["col"]].fillna(0).astype(float).to_numpy(), pk[sp["name"]])
        elif sp["transform"] == "risk":
            z = z + gi * np.array([1 - min((_rprec(r) for r in ids), default=0.5) if ids else 0.30 for ids in f.dec])
    c = 1 / (1 + np.exp(-z))
    if floor:
        elig = (f.pred_idx.to_numpy() == 3) | f.has_always_secret_rule.fillna(False).to_numpy()
        c = np.where(elig, np.maximum(c, A_FLOOR), c)
    return c


def score(f, route=False, a_floor=False):
    br = resolve_branch(f, route)
    out = np.full(len(f), np.nan)
    for b, fn in [("B", lambda s: confB(s)), ("A", lambda s: confA(s, a_floor)), ("short", None)]:
        m = br == b
        if not m.any(): continue
        out[m] = HIGH_DEFAULT if b == "short" else fn(f[m])
    return out, br


def weights(gi):
    freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
    w = np.array([PROD_PRIOR[g] / freq[g] for g in gi])
    return w * (len(w) / w.sum())


def cut_table(f, conf, thrs=(0.70, 0.80, 0.85, 0.90, 0.94)):
    m = ~np.isnan(conf)
    gi, pi, cc = f.gt_idx.to_numpy()[m], f.pred_idx.to_numpy()[m], conf[m]
    w = weights(gi); ua = w[(gi - pi) >= 1].sum()
    r = []
    for t in thrs:
        s = cc >= t; ws = w[s].sum()
        if ws == 0: continue
        r.append(dict(thr=t, pct=ws / w.sum(), exact=w[s & (gi == pi)].sum() / ws,
                      over=w[s & (gi < pi)].sum() / ws, under=w[s & (gi > pi)].sum() / ws,
                      leak_recall=1 - w[s & ((gi - pi) >= 1)].sum() / ua))
    return pd.DataFrame(r)


def ece(conf, y, nb=10):
    conf, y = np.asarray(conf, float), np.asarray(y, float)
    e = np.linspace(0, 1, nb + 1); idx = np.clip(np.digitize(conf, e[1:-1]), 0, nb - 1); tot = 0.0
    for bk in range(nb):
        mm = idx == bk
        if mm.any(): tot += mm.sum() / len(y) * abs(conf[mm].mean() - y[mm].mean())
    return tot


def leakrec_at_tier1(f, conf, target=0.70):
    m = ~np.isnan(conf)
    gi, pi, cc = f.gt_idx.to_numpy()[m], f.pred_idx.to_numpy()[m], conf[m]
    w = weights(gi); ua = w[(gi - pi) >= 1].sum()
    for t in np.arange(0.50, 0.995, 0.0025):
        s = cc >= t
        if abs(w[s].sum() / w.sum() - target) < 0.008:
            return round(t, 3), round(w[s].sum() / w.sum(), 3), round(1 - w[s & ((gi - pi) >= 1)].sum() / ua, 3)
    return None


ho = df[df.split == "holdout"].copy()
VARIANTS = [
    ("V0 LEGACY", dict(route=False, a_floor=False)),
    ("V1 +A-floor", dict(route=False, a_floor=True)),
    ("V2 +routing", dict(route=True, a_floor=True)),
]

print("═" * 74)
print("§5.3 CUT TABLE — HOLDOUT (reweight production 70/20/5/5)   [t1 phẳng]")
print("═" * 74)
tables = {}
for name, kw in VARIANTS:
    c, _ = score(ho, **kw)
    tb = cut_table(ho, c); tables[name] = tb
    d = tb.copy()
    for x in ["pct", "exact", "over", "under"]: d[x] = (d[x] * 100).round(1)
    d["leak_recall"] = d.leak_recall.round(3)
    print(f"\n[{name}]"); print(d.to_string(index=False))

print("\n── Δ vs V0 (điểm %) ──")
b = tables["V0 LEGACY"].set_index("thr")
for name in ["V1 +A-floor", "V2 +routing"]:
    p = tables[name].set_index("thr")
    dd = ((p[["pct", "exact", "over", "under"]] - b[["pct", "exact", "over", "under"]]) * 100).round(1)
    dd["Δleak_recall"] = (p.leak_recall - b.leak_recall).round(3)
    print(f"\n{name}:"); print(dd.to_string())

print("\n" + "═" * 74)
print("HARD GATES")
print("═" * 74)
for name, kw in VARIANTS:
    c, br = score(ho, **kw)
    # ECE per branch
    mB_ = br == "B"; mA_ = br == "A"
    yB = (ho.ground_truth_level.to_numpy()[mB_] == "PUBLIC").astype(int)
    yA = (ho.gt_idx.to_numpy()[mA_] <= ho.pred_idx.to_numpy()[mA_]).astype(int)
    eceB, eceA = ece(c[mB_], yB), ece(c[mA_], yA)
    lr = leakrec_at_tier1(ho, c, 0.70)
    print(f"  {name:14s}  ECE_B={eceB:.4f}  ECE_A={eceA:.4f}  | @Tier1≈70%: t={lr[0]} pct={lr[1]} leak_recall={lr[2]}")

print("\n" + "═" * 74)
print("V3 = V2 + t1 THEO DOMAIN (hr .88 / healthcare .93 / còn lại .94)")
print("═" * 74)
c, br = score(ho, route=True, a_floor=True)
m = ~np.isnan(c)
hod = ho[m].copy(); hod["c"] = c[m]; hod["brr"] = br[m]
for label, t1map in [("t1 phẳng .94", {}), ("t1 theo domain", T1_DOM)]:
    t1 = np.array([t1map.get(d, T1_FLAT) for d in hod.domain])
    tier1 = hod.c.to_numpy() >= t1
    gi, pi = hod.gt_idx.to_numpy(), hod.pred_idx.to_numpy()
    w = weights(gi); und = (gi - pi) >= 1
    print(f"\n[{label}]  Tier1%={w[tier1].sum()/w.sum():.3f}  "
          f"leak_recall(global)={1 - w[tier1 & und].sum() / w[und].sum():.3f}  "
          f"under_in_Tier1={w[tier1 & und].sum()/w[tier1].sum():.4f}")
    for d in DOMAINS:
        sm = hod.domain.to_numpy() == d
        wd = weights(gi[sm]); t1d = tier1[sm]; udd = und[sm]
        print(f"    {d:16s} Tier1%={wd[t1d].sum()/wd.sum():.3f}  "
              f"leak_recall={1 - wd[t1d & udd].sum()/max(wd[udd].sum(),1e-9):.3f}  n_under={int(udd.sum())}")

# A-floor detail
c0, br0 = score(ho, route=False, a_floor=False)
c1, _ = score(ho, route=False, a_floor=True)
elig = ((ho.pred_idx.to_numpy() == 3) | ho.has_always_secret_rule.fillna(False).to_numpy()) & (br0 == "A")
lifted = elig & (c0 < 0.94) & (c1 >= 0.94)
print(f"\n── A-floor: {elig.sum()} file eligible, {lifted.sum()} được nâng lên ≥0,94 ──")
sub = ho[lifted]
print(f"   not_under: {(sub.gt_idx<=sub.pred_idx).mean():.3f}  exact: {(sub.gt_idx==sub.pred_idx).mean():.3f}  "
      f"(0 rủi ro rò lọt vì pred=RESTRICTED hoặc always_secret)")

out = {"a_floor": A_FLOOR, "t1_flat": T1_FLAT, "t1_domain": T1_DOM,
       "cut_holdout": {k: v.round(6).to_dict("records") for k, v in tables.items()}}
(OUT / "pha7_refit.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha7_refit.json")
