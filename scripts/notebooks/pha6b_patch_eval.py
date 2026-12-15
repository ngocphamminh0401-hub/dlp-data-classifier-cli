# %% [markdown]
# # Pha 6c — Ước lượng tác động các [PATCH] Bậc 1 + N3-cap lên FileConfidence
#
# Áp các thay đổi KHÔNG cần rescan/refit, đo lại bảng §5.3 trên holdout:
#   N2  — β1 (keyword_hit_no_match_primary) = 0 + re-center intercept per-domain
#   N3c — cap risk (branch A) ở 0.40
#   N5  — routing: file có bằng chứng mạnh (match_count>0, predicted>PUBLIC,
#         predicted==final, không branch_a_applicable) → chấm bằng công thức branch A
#   N1i — (tùy chọn) ngưỡng t1 riêng theo domain: hr 0.88, healthcare 0.93, còn lại 0.94
#
# ⚠️ Đây là ƯỚC LƯỢNG mức patch (giữ nguyên β/γ đã fit, chỉ dịch/scale). Con số
# cuối cùng cần [REFIT]. Mục tiêu: xác nhận HƯỚNG + độ lớn sơ bộ, và các cổng cứng
# (under_leak không tăng, leak_recall không giảm).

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
PROD_PRIOR = [0.70, 0.20, 0.05, 0.05]
T1_FLAT = 0.94
T1_DOMAIN = {"hr": 0.88, "healthcare": 0.93}          # N1i
RISK_CAP = 0.40                                        # N3c

mB, mA, pha5 = J("pha4_model.json"), J("pha4a_model.json"), J("pha5_result.json")
platt = pha5["platt"]
rp = J("rule_precision_train.json"); RULE_PREC = {r: v["precision"] for r, v in rp["rules"].items()}
FP_PRONE = set(mA.get("fp_prone_rules", []))
BETA, PHI_K, BMAP = mB["coefficients"], mB["phi"]["k"], mB["beta_map"]
B0, B0F = dict(mB["beta0_by_domain"]), float(BETA.get("const", 2.0))
HIGH_DEFAULT = float(pha5["high_default"])

df = pd.read_json("pha2out/features_split.jsonl", lines=True)

# ── re-center constant cho N2: -β1 * mean φ(kw) trên train-B, per domain ──
_tb = df[df.split == "train"].copy()
_isA = _tb.branch_a_applicable.fillna(False).astype(bool) | _tb.has_always_secret_rule.fillna(False).astype(bool)
_tb = _tb[~_isA & (_tb.chunk_error_ratio.fillna(0) <= 0.3) & (_tb.file_effective_length >= 200)]
_k1 = PHI_K["b1_keyword_hit_no_match_primary"]
_tb["_phi"] = 1 - np.exp(-_tb.keyword_hit_no_match_primary_rules.fillna(0) / _k1)
RECENTER = (-BETA["b1_keyword_hit_no_match_primary"] * _tb.groupby("domain")["_phi"].mean()).to_dict()
print("N2 re-center (+ vào β0):", {k: round(v, 3) for k, v in RECENTER.items()})


def _raw(fr, n):
    c = BMAP.get(n)
    if c and "+" not in c: return fr[c].astype(float)
    return (fr.negation_suppress_count + fr.negation_downgrade_count).astype(float)


def conf_B(fr, patch=False):
    b0 = fr.domain.map(B0).fillna(B0F).to_numpy(float)
    if patch:
        b0 = b0 + fr.domain.map(RECENTER).fillna(0).to_numpy(float)
    z = b0.copy()
    for n, k in PHI_K.items():
        b = BETA.get(n, 0.0)
        if not b: continue
        if patch and n == "b1_keyword_hit_no_match_primary":   # N2
            continue
        z = z + b * (1 - np.exp(-_raw(fr, n).to_numpy() / k))
    if BETA.get("b7_doc_context_discount_applied", 0):
        z = z + BETA["b7_doc_context_discount_applied"] * (fr.doc_context_discount_count > 0).to_numpy()
    c = 1 / (1 + np.exp(-z))
    lz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1 / (1 + np.exp(-(platt["a"] * lz + platt["b"])))


def _rprec(r): return RULE_PREC.get(r, 0.70 if r in FP_PRONE else 0.90)
def _ids(v): return list(v) if isinstance(v, (list, tuple, np.ndarray)) else []


def conf_A(fr, patch=False):
    g, g0 = mA["coefficients"], mA["gamma0_by_domain"]
    g0f, pk = float(g.get("const", 1.0)), mA["phi"]["k"]
    z = fr.domain.map(g0).fillna(g0f).to_numpy(float)
    for sp in mA["feature_spec"]:
        gi = g.get(sp["name"], 0.0)
        if not gi: continue
        t, col = sp["transform"], sp["col"]
        if t == "phi":
            x = fr[col].fillna(0).astype(float).to_numpy(); v = 1 - np.exp(-x / pk[sp["name"]])
        elif t == "risk":
            v = np.array([1 - min((_rprec(r) for r in _ids(x)), default=0.5) for x in fr[col].tolist()])
            if patch: v = np.minimum(v, RISK_CAP)          # N3c
        z = z + gi * v
    return 1 / (1 + np.exp(-z))


def route_and_score(d: pd.DataFrame, patch=False) -> np.ndarray:
    isA = d.branch_a_applicable.fillna(False).astype(bool) | d.has_always_secret_rule.fillna(False).astype(bool)
    err = d.chunk_error_ratio.fillna(0) > 0.3
    short = d.file_effective_length < 200
    if patch:                                              # N5
        pidx = d.predicted_level.map(LVL_IDX).fillna(0).astype(int)
        evid = (d.match_count.fillna(0) > 0) & (pidx > 0) & ~isA & ~err
        isA = isA | evid
    branch = np.select([isA, err, short], ["A", "error", "short"], default="B")
    out = np.full(len(d), np.nan)
    if (branch == "B").any(): out[branch == "B"] = conf_B(d[branch == "B"], patch)
    if (branch == "A").any(): out[branch == "A"] = conf_A(d[branch == "A"], patch)
    out[branch == "short"] = HIGH_DEFAULT
    return out, branch


PATCH_FLAGS = {"N2": True, "N3c": True, "N5": True}   # bật/tắt từng patch (ablation)


def route_and_score2(d, N2=False, N3c=False, N5=False):
    isA = d.branch_a_applicable.fillna(False).astype(bool) | d.has_always_secret_rule.fillna(False).astype(bool)
    err = d.chunk_error_ratio.fillna(0) > 0.3
    short = d.file_effective_length < 200
    if N5:
        pidx = d.predicted_level.map(LVL_IDX).fillna(0).astype(int)
        isA = isA | ((d.match_count.fillna(0) > 0) & (pidx > 0) & ~isA & ~err)
    branch = np.select([isA, err, short], ["A", "error", "short"], default="B")
    out = np.full(len(d), np.nan)
    if (branch == "B").any(): out[branch == "B"] = conf_B(d[branch == "B"], patch=N2)
    if (branch == "A").any(): out[branch == "A"] = conf_A(d[branch == "A"], patch=N3c)
    out[branch == "short"] = HIGH_DEFAULT
    return out, branch


ho = df[df.split == "holdout"].copy().reset_index(drop=True)
ho["gi"] = ho.ground_truth_level.map(LVL_IDX)
ho["pi"] = ho.predicted_level.map(LVL_IDX)
ho["conf_base"], ho["br_base"] = route_and_score2(ho)
ho["conf_patch"], ho["br_patch"] = route_and_score2(ho, **PATCH_FLAGS)

gi = ho.gi.to_numpy(); pi = ho.pi.to_numpy()
freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
w = np.array([PROD_PRIOR[g] / freq[g] for g in gi]); w = w * (len(w) / w.sum())

THR = [0.70, 0.80, 0.85, 0.90, 0.94]


def cut(conf, tag):
    f = ho.br_base != "error"
    cc, g2, p2, ww = conf[f.to_numpy()], gi[f.to_numpy()], pi[f.to_numpy()], w[f.to_numpy()]
    under_all = ww[(g2 - p2) >= 1].sum()
    rows = []
    for t in THR:
        s = cc >= t; ws = ww[s].sum()
        if ws == 0: continue
        rows.append(dict(thr=t, pct=ws / ww.sum(),
                         exact=ww[s & (g2 == p2)].sum() / ws,
                         over=ww[s & (g2 < p2)].sum() / ws,
                         under=ww[s & (g2 > p2)].sum() / ws,
                         leakrec=1 - ww[s & ((g2 - p2) >= 1)].sum() / under_all))
    r = pd.DataFrame(rows); r.insert(0, "variant", tag)
    return r


def per_domain_funnel(conf, t1map, tag):
    f = (ho.br_base != "error").to_numpy()
    cc, dd, g2, p2, ww = conf[f], ho.domain.to_numpy()[f], gi[f], pi[f], w[f]
    t1 = np.array([t1map.get(d, T1_FLAT) for d in dd])
    tier1 = cc >= t1
    under = (g2 - p2) >= 1
    out = {"variant": tag, "Tier1%": (ww[tier1].sum() / ww.sum()),
           "leak_recall": 1 - ww[tier1 & under].sum() / ww[under].sum(),
           "under_in_tier1%": ww[tier1 & under].sum() / ww[tier1].sum()}
    dom = {}
    for d in ["hr", "healthcare", "insurance", "finance_banking"]:
        m = dd == d
        if not m.any(): continue
        t1d = tier1[m]; und = under[m]; wd = ww[m]
        dom[d] = dict(t1=round(wd[t1d].sum() / wd.sum(), 3),
                      leakrec=round(1 - wd[t1d & und].sum() / max(wd[und].sum(), 1e-9), 3),
                      n_under=int(und.sum()))
    out["by_domain"] = dom
    return out


print("\n================ ABLATION: từng patch riêng lẻ (cut table gọn) ================")
def cut_short(conf):
    f = (ho.br_base != "error").to_numpy()
    cc, g2, p2, ww = conf[f], gi[f], pi[f], w[f]
    ua = ww[(g2 - p2) >= 1].sum(); rr = []
    for t in [0.85, 0.90, 0.94]:
        s = cc >= t; ws = ww[s].sum()
        rr.append(f"t{t}: pct={ws/ww.sum()*100:4.1f} exact={ww[s&(g2==p2)].sum()/ws*100:4.1f} "
                  f"under={ww[s&(g2>p2)].sum()/ws*100:4.2f} leakrec={1-ww[s&((g2-p2)>=1)].sum()/ua:.3f}")
    return rr
for combo in [dict(), dict(N2=True), dict(N3c=True), dict(N5=True),
              dict(N2=True, N5=True), dict(N2=True, N3c=True, N5=True)]:
    cf, _ = route_and_score2(ho, **combo)
    name = "BASE" if not combo else "+".join(sorted(combo))
    print(f"\n[{name}]")
    for line in cut_short(cf): print("   ", line)

print("\n================ §5.3 cut table — holdout (reweight production) ================")
tb = pd.concat([cut(ho.conf_base.to_numpy(), "BASE"), cut(ho.conf_patch.to_numpy(), "PATCH")])
for v in ["BASE", "PATCH"]:
    print(f"\n[{v}]")
    x = tb[tb.variant == v].drop(columns="variant").copy()
    for c in ["pct", "exact", "over", "under"]: x[c] = (x[c] * 100).round(1)
    x["leakrec"] = x["leakrec"].round(3)
    print(x.to_string(index=False))

print("\n================ Δ PATCH − BASE (điểm %) ================")
b = tb[tb.variant == "BASE"].set_index("thr"); p = tb[tb.variant == "PATCH"].set_index("thr")
d = ((p[["pct", "exact", "over", "under"]] - b[["pct", "exact", "over", "under"]]) * 100).round(1)
d["Δleakrec"] = (p["leakrec"] - b["leakrec"]).round(3)
print(d.to_string())

print("\n================ Phễu: t1 phẳng 0.94 vs t1 theo domain (hr .88 / hc .93) ================")
for conf, cname in [(ho.conf_base.to_numpy(), "BASE"), (ho.conf_patch.to_numpy(), "PATCH")]:
    for t1map, mname in [({}, "t1=0.94 phẳng"), (T1_DOMAIN, "t1 theo domain")]:
        r = per_domain_funnel(conf, t1map, f"{cname} · {mname}")
        print(f"\n{r['variant']}: Tier1%={r['Tier1%']:.3f}  leak_recall(global)={r['leak_recall']:.3f}  "
              f"under_in_Tier1={r['under_in_tier1%']:.4f}")
        for dn, dv in r["by_domain"].items():
            print(f"    {dn:16s} Tier1={dv['t1']:.3f}  leak_recall={dv['leakrec']:.3f}  (n_under={dv['n_under']})")

# routing N5: kiểm tra tập bị move
moved = ho[(ho.br_base == "B") & (ho.br_patch == "A")]
if len(moved):
    print(f"\n================ N5 routing: {len(moved)} file B→A ================")
    print(f"  exact(gt==pred): {(moved.gi==moved.pi).mean():.3f}  "
          f"under(gt>pred): {(moved.gi>moved.pi).mean():.3f}  (ngưỡng an toàn ≤ 0.06)")
    print(f"  conf: base {moved.conf_base.mean():.3f} → patch {moved.conf_patch.mean():.3f}")

out = {"t1_flat": T1_FLAT, "t1_domain": T1_DOMAIN, "risk_cap": RISK_CAP,
       "recenter": RECENTER, "cut_base": cut(ho.conf_base.to_numpy(), "BASE").to_dict("records"),
       "cut_patch": cut(ho.conf_patch.to_numpy(), "PATCH").to_dict("records"),
       "n_moved_B_to_A": int(len(moved)),
       "moved_under_rate": float((moved.gi > moved.pi).mean()) if len(moved) else None}
(OUT / "pha6b_patch_eval.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha6b_patch_eval.json")
