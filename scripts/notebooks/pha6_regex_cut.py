# %% [markdown]
# # Pha 6b — Lớp regexing: bảng cut FileConfidence theo ngưỡng (bước 0.05)
#
# Tái tạo bảng §5.3 (pha5) nhưng quét ngưỡng mịn 0.50→0.95 step 0.05.
# KHÔNG dùng LLM — chỉ engine (regex) + FileConfidence.
#
#   ngưỡng | % file | đúng | over (an toàn) | under (rò lọt) | leak-recall
#
# - `% file`       : Σw(conf≥t) / Σw(all)              — tỷ lệ file ở Tier-1
# - `đúng`         : trong nhóm conf≥t, Σw(pred==gt)/Σw(nhóm)
# - `over (an toàn)`: Σw(pred>gt)/Σw(nhóm)             — engine chấm CAO hơn thật
# - `under (rò lọt)`: Σw(pred<gt)/Σw(nhóm)             — engine chấm THẤP hơn thật
# - `leak-recall`  : 1 − Σw(under & conf≥t)/Σw(under toàn tập)
#
# reweight về phân bố production 70/20/5/5 (giống pha5). `PHA6_REWEIGHT=0` = corpus thô.
# `PHA6_RESCAN=1` → quét lại engine (go) và dùng predicted_level MỚI thay vì features_split.

# %%
from __future__ import annotations
import json, os, pathlib, subprocess, sys
import numpy as np, pandas as pd

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT      = pathlib.Path(__file__).resolve().parents[2]
FEATURES  = ROOT / "pha2out" / "features_split.jsonl"
OUT_DIR   = ROOT / "pha2out"
SPLITS    = os.environ.get("PHA6_SPLITS", "holdout,validation").split(",")
REWEIGHT  = os.environ.get("PHA6_REWEIGHT", "1") != "0"
RESCAN    = os.environ.get("PHA6_RESCAN", "0") == "1"
STEP      = float(os.environ.get("PHA6_STEP", "0.05"))
LO, HI    = float(os.environ.get("PHA6_LO", "0.50")), float(os.environ.get("PHA6_HI", "0.95"))
MIN_LENGTH, ERR_THRESHOLD = 200, 0.30
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
PROD_PRIOR = [0.70, 0.20, 0.05, 0.05]

mB = json.loads((OUT_DIR / "pha4_model.json").read_text(encoding="utf-8"))
mA = json.loads((OUT_DIR / "pha4a_model.json").read_text(encoding="utf-8"))
pha5 = json.loads((OUT_DIR / "pha5_result.json").read_text(encoding="utf-8"))
platt = pha5.get("platt")
rp = json.loads((OUT_DIR / "rule_precision_train.json").read_text(encoding="utf-8"))
RULE_PREC = {r: v["precision"] for r, v in rp["rules"].items()}
FP_PRONE = set(mA.get("fp_prone_rules", []))
BETA, PHI_K, BETA_MAP = mB["coefficients"], mB["phi"]["k"], mB["beta_map"]
BETA0_B, BETA0_FB = mB["beta0_by_domain"], float(mB["coefficients"].get("const", 2.0))
BIN_FEAT = "b7_doc_context_discount_applied"
HIGH_DEFAULT = float(pha5["high_default"])


def _raw(frame, name):
    col = BETA_MAP.get(name)
    if col and "+" not in col:
        return frame[col].astype(float)
    return (frame["negation_suppress_count"] + frame["negation_downgrade_count"]).astype(float)


def conf_B(frame):
    z = frame["domain"].map(BETA0_B).fillna(BETA0_FB).to_numpy(float)
    for name, k in PHI_K.items():
        b = BETA.get(name, 0.0)
        if b:
            z = z + b * (1.0 - np.exp(-_raw(frame, name).to_numpy() / k))
    if BETA.get(BIN_FEAT, 0.0):
        z = z + BETA[BIN_FEAT] * (frame["doc_context_discount_count"] > 0).to_numpy()
    c = 1.0 / (1.0 + np.exp(-z))
    if platt:
        lz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
        c = 1.0 / (1.0 + np.exp(-(platt["a"] * lz + platt["b"])))
    return c


def _rule_prec(rid):
    return RULE_PREC.get(rid, 0.70 if rid in FP_PRONE else 0.90)


def _feat_A(frame, spec, phi_k):
    t, col = spec["transform"], spec["col"]
    if t == "raw":
        return frame[col].astype(float).to_numpy()
    if t == "binary":
        return frame[col].fillna(False).astype(int).to_numpy()
    if t == "phi":
        x = frame[col].fillna(0).astype(float).to_numpy()
        return 1.0 - np.exp(-x / phi_k[spec["name"]])
    if t == "risk":
        def _ids(v):
            return list(v) if isinstance(v, (list, tuple, np.ndarray)) else []
        return np.array([1.0 - min((_rule_prec(r) for r in _ids(ids)), default=0.5)
                         for ids in frame[col].tolist()])
    raise ValueError(t)


def conf_A(frame):
    g, g0 = mA["coefficients"], mA["gamma0_by_domain"]
    g0fb, phi_k = float(g.get("const", 1.0)), mA["phi"]["k"]
    z = frame["domain"].map(g0).fillna(g0fb).to_numpy(float)
    for spec in mA["feature_spec"]:
        gi = g.get(spec["name"], 0.0)
        if gi:
            z = z + gi * _feat_A(frame, spec, phi_k)
    return 1.0 / (1.0 + np.exp(-z))


# %% ── nạp dữ liệu ─────────────────────────────────────────────────────────
df = pd.read_json(FEATURES, lines=True)

if RESCAN:
    allids = df[df["split"].isin(SPLITS)]["file_id"].tolist()
    lst = OUT_DIR / "pha6_rescan_filelist.txt"
    lst.write_text("\n".join(allids), encoding="utf-8")
    dst = OUT_DIR / "pha6_rescan.jsonl"
    print(f"→ quét lại engine cho {len(allids)} file (go run scripts/pha6_rescan.go)…")
    with open(dst, "w", encoding="utf-8") as out:
        pr = subprocess.run(["go", "run", "scripts/pha6_rescan.go", str(lst)],
                            cwd=ROOT, stdout=out, text=True)
    if pr.returncode != 0:
        raise SystemExit("rescan lỗi")
    new = {}
    for line in dst.read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            if not r.get("error"):
                new[r["file_id"]] = r["level"]
    old_pred = df.set_index("file_id")["predicted_level"].to_dict()
    diff = sum(1 for k, v in new.items() if k in old_pred and old_pred[k] != v)
    print(f"rescan: {len(new)} file OK | predicted_level KHÁC features_split: {diff} "
          f"({diff/max(len(new),1):.2%})")
    df["predicted_level"] = df["file_id"].map(lambda f: new.get(f)) .fillna(df["predicted_level"])

# route §4.3 + FileConfidence
isA = df["branch_a_applicable"].fillna(False).astype(bool) | df["has_always_secret_rule"].fillna(False).astype(bool)
err = df["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
short = df["file_effective_length"] < MIN_LENGTH
df["branch"] = np.select([isA, err, short], ["A", "error", "short"], default="B")
c = np.full(len(df), np.nan)
m = df["branch"].to_numpy()
if (m == "B").any():
    c[m == "B"] = conf_B(df[m == "B"])
if (m == "A").any():
    c[m == "A"] = conf_A(df[m == "A"])
c[m == "short"] = HIGH_DEFAULT
df["file_confidence"] = c
df["gt_idx"] = df["ground_truth_level"].map(LVL_IDX)
df["pred_idx"] = df["predicted_level"].map(LVL_IDX)

THRS = [round(x, 2) for x in np.arange(LO, HI + 1e-9, STEP)]


def cut_table(frame: pd.DataFrame) -> pd.DataFrame:
    f = frame[frame["branch"] != "error"].copy()
    cc = f["file_confidence"].to_numpy()
    gi, pi = f["gt_idx"].to_numpy(), f["pred_idx"].to_numpy()
    if REWEIGHT:
        freq = np.array([(gi == k).mean() or 1e-9 for k in range(4)])
        w = np.array([PROD_PRIOR[g] / freq[g] for g in gi]); w = w * (len(w) / w.sum())
    else:
        w = np.ones(len(f))
    Wall = w.sum()
    under_all = w[(gi - pi) >= 1].sum()
    rows = []
    for t in THRS:
        sel = cc >= t
        ws = w[sel].sum()
        if ws == 0:
            rows.append(dict(threshold=t, pct_file=0.0, exact=np.nan, over_safe=np.nan,
                             under_leak=np.nan, leak_recall=np.nan, n=0))
            continue
        g2, p2, w2 = gi[sel], pi[sel], w[sel]
        under_in = w[sel & ((gi - pi) >= 1)].sum()
        rows.append(dict(
            threshold=t,
            pct_file=ws / Wall,
            exact=w2[g2 == p2].sum() / ws,
            over_safe=w2[g2 < p2].sum() / ws,
            under_leak=w2[g2 > p2].sum() / ws,
            leak_recall=(1 - under_in / under_all) if under_all else np.nan,
            n=int(sel.sum()),
        ))
    return pd.DataFrame(rows)


allout = {}
for sp in SPLITS:
    sub = df[df["split"] == sp]
    tab = cut_table(sub)
    print(f"\n=== {sp}  (n={len(sub)}, branch={pd.Series(sub['branch']).value_counts().to_dict()}, "
          f"reweight={'BẬT' if REWEIGHT else 'TẮT'}) ===")
    disp = tab.copy()
    for col in ["pct_file", "exact", "over_safe", "under_leak"]:
        disp[col] = (disp[col] * 100).round(1)
    disp["leak_recall"] = disp["leak_recall"].round(3)
    disp.columns = ["ngưỡng", "% file", "đúng%", "over%", "under(rò lọt)%", "leak-recall", "n"]
    print(disp.to_string(index=False))
    allout[sp] = tab.round(6).to_dict("records")
    tab.to_csv(OUT_DIR / f"pha6_regex_cut_{sp}.csv", index=False)

(OUT_DIR / "pha6_regex_cut.json").write_text(
    json.dumps({"reweight": REWEIGHT, "rescan": RESCAN, "thresholds": THRS,
                "prod_prior": PROD_PRIOR, "by_split": allout}, indent=2, ensure_ascii=False),
    encoding="utf-8")
print(f"\n✅ pha2out/pha6_regex_cut.json + pha6_regex_cut_<split>.csv")
