# %% [markdown]
# # Pha 21 — Đánh giá Lớp 1 (regexing) đơn lập: ngưỡng, % file mỗi lớp, precision/recall, leak recall
#
# Model: Nhánh A = `pha4a_model.json` (not_under), Nhánh B = `pha4_model.json` (Pha 17, Lối B) + Platt
# fit trên validation — y hệt Pha 19 (phần tính `conf` copy nguyên, KHÔNG refactor Pha 19).
# Đo trên HOLDOUT, 3 cấu hình:
#   P19 : giữ Lớp 1 ⇔ conf ≥ T[predicted_level]   (T đọc từ pha19_level_threshold.json)
#   G95 : giữ Lớp 1 ⇔ conf ≥ 0.95                 (ngưỡng toàn cục pipeline Pha 12-20)
#   quét: giữ Lớp 1 ⇔ conf ≥ T, T ∈ [0.70, 0.98] bước 0.02
# File branch=error (chunk_error_ratio>0.30) nằm ngoài phễu → loại khỏi đánh giá (giống Pha 19).
# Không gọi LLM, không scan lại, không đụng engine/ruleset.

# %%
from __future__ import annotations
import json, pathlib
import numpy as np, pandas as pd

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
MIN_LENGTH, ERR_THRESHOLD = 200, 0.30

model_A = json.loads((OUT / "pha4a_model.json").read_text(encoding="utf-8"))
model_B = json.loads((OUT / "pha4_model.json").read_text(encoding="utf-8"))
T_LEVEL = json.loads((OUT / "pha19_level_threshold.json").read_text(encoding="utf-8"))["T_LEVEL"]
print(f"Nhánh A target = {model_A['target_mode']}  |  T_LEVEL (Pha 19) = {T_LEVEL}")

df = pd.read_json(OUT / "features_split.jsonl", lines=True)
df["gt_idx"] = df["ground_truth_level"].map(LVL_IDX).fillna(0).astype(int)
df["pred_idx"] = df["predicted_level"].map(LVL_IDX).fillna(0).astype(int)


def resolve_branch(frame):
    isA = frame["branch_a_applicable"].fillna(False).astype(bool) | frame["has_always_secret_rule"].fillna(False).astype(bool)
    err = frame["chunk_error_ratio"].fillna(0) > ERR_THRESHOLD
    short = frame["file_effective_length"] < MIN_LENGTH
    return np.select([isA, err, short], ["A", "error", "short"], default="B")


df["branch"] = resolve_branch(df)
df["dec_ids"] = df["decisive_rule_ids"].apply(lambda v: list(v) if isinstance(v, (list, tuple, np.ndarray)) else [])

train_A = df[(df["split"] == "train") & (df["branch"] == "A")]
train_A = train_A[train_A["dec_ids"].str.len() > 0]
target_A = model_A["target_mode"]
tot, ok = {}, {}
for ids, gi, pi in zip(train_A["dec_ids"], train_A["gt_idx"], train_A["pred_idx"]):
    okf = (gi <= pi) if target_A == "not_under" else (gi >= pi)
    for r in ids:
        tot[r] = tot.get(r, 0) + 1
        ok[r] = ok.get(r, 0) + int(okf)
PREC = {r: (ok[r] + (0.70 if r in FP_PRONE else 0.90) * 10) / (t + 10) for r, t in tot.items()}
prec_lookup = lambda r: PREC.get(r, 0.70 if r in FP_PRONE else 0.90)


def confidence_A(frame, model):
    coeffs, g0map = model["coefficients"], model["gamma0_by_domain"]
    z = frame["domain"].map(g0map).fillna(coeffs.get("const", 0.0)).to_numpy(dtype=float)
    phik = model["phi"]["k"]
    for spec in model["feature_spec"]:
        name = spec["name"]
        if name not in coeffs or coeffs[name] == 0.0:
            continue
        t, col = spec["transform"], spec["col"]
        if t == "raw":
            x = frame[col].astype(float).to_numpy()
        elif t == "binary":
            x = frame[col].fillna(False).astype(int).to_numpy()
        elif t == "phi":
            x = 1.0 - np.exp(-frame[col].fillna(0).astype(float).to_numpy() / phik[name])
        elif t == "risk":
            x = frame["dec_ids"].apply(lambda ids: 1.0 - min((prec_lookup(r) for r in ids), default=0.5)).to_numpy()
        else:
            raise ValueError(t)
        z = z + coeffs[name] * x
    return 1.0 / (1.0 + np.exp(-z))


B_TRANSFORM = {
    "b1_keyword_hit_no_match_primary": ["keyword_hit_no_match_primary_rules"],
    "b2_validator_fail": ["validator_fail_count"],
    "b4_proximity_reject": ["proximity_reject_count"],
    "b5_negation": ["negation_suppress_count", "negation_downgrade_count"],
    "b6_level_gate_downgrade": ["level_gate_downgrade_count"],
    "b7_doc_context_discount_applied": ["doc_context_discount_count"],
    "b8_unstructured_numeric_density": ["unstructured_numeric_density"],
    "b9_always_secret_lexicon_no_rule": ["always_secret_lexicon_hit_no_rule"],
    "b10_compound_near_threshold": ["compound_near_miss_score"],
    "b11_identifier_volume_near_gate": ["identifier_volume_near_gate"],
}


def confidence_B(frame, model):
    coeffs, g0map = model["coefficients"], model["beta0_by_domain"]
    z = frame["domain"].map(g0map).fillna(coeffs.get("const", 0.0)).to_numpy(dtype=float)
    phik = model["phi"]["k"]
    for name, cols in B_TRANSFORM.items():
        if name not in coeffs or coeffs[name] == 0.0:
            continue
        raw = sum(frame[c].fillna(0).astype(float) for c in cols).to_numpy()
        x = (raw > 0).astype(float) if name == "b7_doc_context_discount_applied" else \
            (raw if phik.get(name) is None else 1.0 - np.exp(-raw / phik[name]))
        z = z + coeffs[name] * x
    return 1.0 / (1.0 + np.exp(-z))


def fit_platt(logit_c, y):
    a, b = 1.0, 0.0
    for _ in range(200):
        p = 1.0 / (1.0 + np.exp(-(a * logit_c + b)))
        w = p * (1 - p) + 1e-9
        g_a, g_b = np.sum((p - y) * logit_c), np.sum(p - y)
        h_aa, h_bb, h_ab = np.sum(w * logit_c * logit_c) + 1e-6, np.sum(w) + 1e-6, np.sum(w * logit_c)
        det = h_aa * h_bb - h_ab * h_ab
        if abs(det) < 1e-12:
            break
        da, db = (g_a * h_bb - g_b * h_ab) / det, (g_b * h_aa - g_a * h_ab) / det
        a, b = a - da, b - db
        if abs(da) < 1e-8 and abs(db) < 1e-8:
            break
    return float(a), float(b)


def logit(c):
    c = np.clip(c, 1e-6, 1 - 1e-6)
    return np.log(c / (1 - c))


val_B = df[(df["split"] == "validation") & (df["branch"] == "B")].copy()
a_platt, b_platt = fit_platt(logit(confidence_B(val_B, model_B)),
                             (val_B["ground_truth_level"] == "PUBLIC").astype(int).to_numpy())
print(f"Platt (a,b) = ({a_platt:.3f}, {b_platt:.3f})")

HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])


def full_conf(frame):
    conf = np.full(len(frame), np.nan)
    isA, isShort, isB = (frame["branch"] == "A").to_numpy(), (frame["branch"] == "short").to_numpy(), (frame["branch"] == "B").to_numpy()
    if isA.any():
        conf[isA] = confidence_A(frame[isA], model_A)
    if isShort.any():
        conf[isShort] = HIGH_DEFAULT
    if isB.any():
        conf[isB] = 1.0 / (1.0 + np.exp(-(a_platt * logit(confidence_B(frame[isB], model_B)) + b_platt)))
    return conf


df["conf"] = full_conf(df)
ho_all = df[df["split"] == "holdout"]
n_err = int((ho_all["branch"] == "error").sum())
ho = ho_all[ho_all["branch"] != "error"].copy().reset_index(drop=True)
print(f"holdout: {len(ho_all)} file, loại {n_err} file branch=error → đánh giá {len(ho)} file")
print("branch holdout:", ho["branch"].value_counts().to_dict())

gi, pi, conf = ho["gt_idx"].to_numpy(), ho["pred_idx"].to_numpy(), ho["conf"].to_numpy()


# %% ── chỉ số ──
def prf(g, p):
    """precision/recall/F1 theo từng mức + ma trận nhầm lẫn (hàng = gt, cột = pred)."""
    cm = np.zeros((4, 4), dtype=int)
    for a, b in zip(g, p):
        cm[a, b] += 1
    per = {}
    for i, name in enumerate(LVL):
        tp, n_pred, n_gt = cm[i, i], cm[:, i].sum(), cm[i, :].sum()
        prec = tp / n_pred if n_pred else float("nan")
        rec = tp / n_gt if n_gt else float("nan")
        f1 = 2 * prec * rec / (prec + rec) if n_pred and n_gt and (prec + rec) > 0 else float("nan")
        per[name] = dict(precision=float(prec), recall=float(rec), f1=float(f1),
                         support_gt=int(n_gt), n_pred=int(n_pred))
    macro_f1 = float(np.nanmean([v["f1"] for v in per.values()]))
    return per, macro_f1, cm.tolist()


def eval_policy(kept, gi=gi, pi=pi):
    n = len(kept)
    routed = ~kept
    g1, p1 = gi[kept], pi[kept]
    eng_err, eng_under = pi != gi, pi < gi
    sensitive = gi > LVL_IDX["PUBLIC"]
    leak_L1 = kept & eng_under
    out = dict(
        n=n, n_L1=int(kept.sum()), n_L2=int(routed.sum()),
        pct_L1=float(kept.mean()), pct_L2=float(routed.mean()),
        L1_accuracy=float((g1 == p1).mean()) if kept.any() else float("nan"),
        L1_over=float((p1 > g1).mean()) if kept.any() else float("nan"),
        L1_under=float((p1 < g1).mean()) if kept.any() else float("nan"),
        # leak recall: trên file NHẠY CẢM THẬT (gt≠PUBLIC), tỉ lệ KHÔNG bị rò lọt ở Lớp 1
        leak_recall=float(1 - leak_L1[sensitive].mean()) if sensitive.any() else float("nan"),
        n_sensitive=int(sensitive.sum()),
        # leak catch rate (định nghĩa cũ): file engine UNDER (pred<gt) được đẩy xuống Lớp 2
        leak_catch_rate=float(routed[eng_under].mean()) if eng_under.any() else float("nan"),
        n_engine_under=int(eng_under.sum()), n_leak_L1=int(leak_L1.sum()),
        # định tuyến như bộ phát hiện lỗi engine
        route_precision=float(eng_err[routed].mean()) if routed.any() else float("nan"),
        route_recall=float(routed[eng_err].mean()) if eng_err.any() else float("nan"),
        route_precision_under=float(eng_under[routed].mean()) if routed.any() else float("nan"),
    )
    out["leak_recall_by_gt"], out["leak_catch_by_gt"] = {}, {}
    for name, i in LVL_IDX.items():
        if i == LVL_IDX["PUBLIC"]:
            continue
        m_gt = gi == i
        if m_gt.any():
            out["leak_recall_by_gt"][name] = dict(n_gt=int(m_gt.sum()), n_leak_L1=int(leak_L1[m_gt].sum()),
                                                  leak_recall=float(1 - leak_L1[m_gt].mean()))
        m = eng_under & m_gt
        if m.any():
            out["leak_catch_by_gt"][name] = dict(n_under=int(m.sum()), n_routed=int(routed[m].sum()),
                                                 leak_catch_rate=float(routed[m].mean()))
    out["by_pred_level"] = {}
    for name, i in LVL_IDX.items():
        sel = pi == i
        k = sel & kept
        out["by_pred_level"][name] = dict(
            n=int(sel.sum()), n_L1=int(k.sum()), pct_L1=float(k.sum() / max(sel.sum(), 1)),
            L1_accuracy=float((gi[k] == pi[k]).mean()) if k.any() else float("nan"),
            L1_over=float((pi[k] > gi[k]).mean()) if k.any() else float("nan"),
            L1_under=float((pi[k] < gi[k]).mean()) if k.any() else float("nan"))
    out["by_gt_level"] = {name: dict(n=int((gi == i).sum()),
                                     pct_L1=float(kept[gi == i].mean()) if (gi == i).any() else float("nan"))
                          for name, i in LVL_IDX.items()}
    out["L1_per_level"], out["L1_macro_f1"], out["L1_confusion"] = prf(g1, p1)
    return out


def show(tag, m):
    print("\n" + "=" * 100)
    print(f"[{tag}]  Lớp1={m['n_L1']} ({m['pct_L1']:.1%})  Lớp2={m['n_L2']} ({m['pct_L2']:.1%})  / {m['n']} file")
    print(f"  Lớp1: accuracy={m['L1_accuracy']:.1%}  over={m['L1_over']:.1%}  under={m['L1_under']:.1%}  "
          f"macro-F1={m['L1_macro_f1']:.3f}")
    print(f"  leak_recall={m['leak_recall']:.4f}  (file nhạy cảm thật {m['n_sensitive']}, lọt ở Lớp1 {m['n_leak_L1']})")
    print("  leak_recall theo gt:", ", ".join(f"{k}={v['leak_recall']:.4f} (lọt {v['n_leak_L1']}/{v['n_gt']})"
                                            for k, v in m["leak_recall_by_gt"].items()))
    print(f"  leak_catch_rate (cũ)={m['leak_catch_rate']:.3f}  (engine under {m['n_engine_under']} file)  theo gt: "
          + ", ".join(f"{k}={v['leak_catch_rate']:.3f} ({v['n_routed']}/{v['n_under']})"
                      for k, v in m["leak_catch_by_gt"].items()))
    print(f"  route_precision(engine sai)={m['route_precision']:.1%}  "
          f"route_precision(engine under)={m['route_precision_under']:.1%}  route_recall(engine sai)={m['route_recall']:.1%}")
    print("  Precision/Recall Lớp1 theo mức:")
    for k, v in m["L1_per_level"].items():
        print(f"    {k:12s} P={v['precision']:.3f}  R={v['recall']:.3f}  F1={v['f1']:.3f}  "
              f"(gt={v['support_gt']}, pred={v['n_pred']})")
    print("  Theo predicted_level:")
    for k, v in m["by_pred_level"].items():
        print(f"    {k:12s} n={v['n']:5d}  giữ L1={v['n_L1']:5d} ({v['pct_L1']:.1%})  "
              f"acc={v['L1_accuracy']:.1%} over={v['L1_over']:.1%} under={v['L1_under']:.1%}")
    print("  % giữ Lớp1 theo ground_truth:", ", ".join(f"{k}={v['pct_L1']:.1%}" for k, v in m["by_gt_level"].items()))
    print("  Ma trận nhầm lẫn Lớp1 (hàng=gt, cột=pred P/I/C/R):")
    for name, row in zip(LVL, m["L1_confusion"]):
        print(f"    {name:12s} {row}")


# %% ── tham chiếu: engine trên TOÀN BỘ holdout (không routing) ──
per_all, mf1_all, cm_all = prf(gi, pi)
baseline = dict(accuracy=float((gi == pi).mean()), over=float((pi > gi).mean()), under=float((pi < gi).mean()),
                per_level=per_all, macro_f1=mf1_all, confusion=cm_all)
print("\n[ENGINE toàn bộ holdout, không routing]  "
      f"accuracy={baseline['accuracy']:.1%} over={baseline['over']:.1%} under={baseline['under']:.1%} macro-F1={mf1_all:.3f}")
for k, v in per_all.items():
    print(f"    {k:12s} P={v['precision']:.3f}  R={v['recall']:.3f}  F1={v['f1']:.3f}")

# %% ── P19 và G95 ──
kept_p19 = conf >= np.array([T_LEVEL[LVL[i]] for i in pi])
m_p19 = eval_policy(kept_p19)
show("P19 — ngưỡng theo predicted_level " + json.dumps(T_LEVEL), m_p19)
m_g95 = eval_policy(conf >= 0.95)
show("G95 — ngưỡng toàn cục conf ≥ 0.95", m_g95)

# %% ── quét ngưỡng toàn cục, bước 0,01 trên toàn dải ──
GRID = np.round(np.arange(0.99, 0.005, -0.01), 2)
SHORT = {"PUBLIC": "P", "INTERNAL": "I", "CONFIDENTIAL": "C", "RESTRICTED": "R"}


def run_scan(g_arr, p_arr, c_arr, label, csv_name):
    print("\n" + "=" * 100)
    print(f"QUÉT NGƯỠNG TOÀN CỤC ({label}, {len(g_arr)} file) — giữ Lớp1 ⇔ conf ≥ T")
    print(f"{'T':>4s} {'%L1':>6s} {'acc':>6s} {'over':>6s} {'under':>6s} {'mF1':>5s} {'leakR':>6s} {'lR_I':>6s} {'lR_C':>6s} {'lR_R':>6s} "
          + " ".join(f"{'P_' + s:>5s} {'R_' + s:>5s}" for s in SHORT.values()))
    rows = []
    for t in GRID:
        rows.append(scan_row(t, eval_policy(c_arr >= t, g_arr, p_arr)))
    pd.DataFrame(rows).to_csv(OUT / csv_name, index=False, encoding="utf-8")
    print(f"✅ pha2out/{csv_name}")
    return rows


def scan_row(t, m):
    row = dict(T=float(t), n_L1=m["n_L1"], n_L2=m["n_L2"], pct_L1=m["pct_L1"], pct_L2=m["pct_L2"],
               L1_accuracy=m["L1_accuracy"], L1_over=m["L1_over"], L1_under=m["L1_under"],
               L1_macro_f1=m["L1_macro_f1"], leak_recall=m["leak_recall"], n_leak_L1=m["n_leak_L1"],
               leak_catch_rate=m["leak_catch_rate"], route_precision=m["route_precision"],
               route_precision_under=m["route_precision_under"], route_recall=m["route_recall"])
    for k, v in m["leak_recall_by_gt"].items():
        row[f"leak_recall_{k}"], row[f"n_leak_L1_{k}"] = v["leak_recall"], v["n_leak_L1"]
    for k, v in m["L1_per_level"].items():
        row[f"precision_{k}"], row[f"recall_{k}"], row[f"f1_{k}"] = v["precision"], v["recall"], v["f1"]
    for k, v in m["by_pred_level"].items():
        row[f"pct_L1_pred_{k}"] = v["pct_L1"]
    lr = m["leak_recall_by_gt"]
    print(f"{t:4.2f} {m['pct_L1']:6.1%} {m['L1_accuracy']:6.1%} {m['L1_over']:6.1%} {m['L1_under']:6.1%} "
          f"{m['L1_macro_f1']:5.3f} {m['leak_recall']:6.4f} {lr['INTERNAL']['leak_recall']:6.4f} "
          f"{lr['CONFIDENTIAL']['leak_recall']:6.4f} {lr['RESTRICTED']['leak_recall']:6.4f} "
          + " ".join(f"{m['L1_per_level'][k]['precision']:5.3f} {m['L1_per_level'][k]['recall']:5.3f}" for k in LVL))
    return row


scan = run_scan(gi, pi, conf, "holdout", "pha21_threshold_scan.csv")

# Toàn bộ dữ liệu (train+validation+holdout) — CHỈ THAM KHẢO: train đã dùng fit model → lạc quan.
# Loại status=ERROR (không trích xuất được nội dung, regex chưa thực sự quyết định).
full = df[(df["status"] == "OK") & (df["branch"] != "error")]
scan_all = run_scan(full["gt_idx"].to_numpy(), full["pred_idx"].to_numpy(), full["conf"].to_numpy(),
                    "TOÀN BỘ dữ liệu — tham khảo, in-sample", "pha21_threshold_scan_all.csv")

# %% ── bảng rút gọn bước 0,1: ngưỡng, %file, đúng, over, under, leak-recall ──
GRID_01 = np.round(np.arange(0.0, 0.95, 0.1), 1)  # 0,0 … 0,9 (T=0,0 = giữ toàn bộ = engine đơn lập)
step01 = []
for tap, (g_arr, p_arr, c_arr) in {"holdout": (gi, pi, conf),
                                   "toan_bo": (full["gt_idx"].to_numpy(), full["pred_idx"].to_numpy(),
                                               full["conf"].to_numpy())}.items():
    print("\n" + "=" * 100)
    print(f"BẢNG BƯỚC 0,1 — tập {tap} ({len(g_arr)} file)")
    print(f"{'ngưỡng':>6s} {'%file':>7s} {'n giữ':>6s} {'đúng':>7s} {'over':>7s} {'under':>7s} {'leak-recall':>11s} {'lọt':>5s}")
    for t in GRID_01:
        m = eval_policy(c_arr >= t, g_arr, p_arr)
        row = dict(tap=tap, T=float(t), pct_file=m["pct_L1"], n_L1=m["n_L1"], dung=m["L1_accuracy"],
                   over=m["L1_over"], under=m["L1_under"], leak_recall=m["leak_recall"],
                   n_leak_L1=m["n_leak_L1"], n_sensitive=m["n_sensitive"])
        # FP/TP/FN từng lớp từ ma trận nhầm lẫn Lớp 1 (hàng = gt, cột = pred).
        # FP_ℓ tách: over (gt < ℓ, ô trên đường chéo của cột ℓ) / under (gt > ℓ, ô dưới đường chéo).
        cm = np.array(m["L1_confusion"])
        for i, name in enumerate(LVL):
            row[f"TP_{name}"] = int(cm[i, i])
            row[f"FP_{name}"] = int(cm[:, i].sum() - cm[i, i])
            row[f"FP_over_{name}"] = int(cm[:i, i].sum())
            row[f"FP_under_{name}"] = int(cm[i + 1:, i].sum())
            row[f"FN_{name}"] = int(cm[i, :].sum() - cm[i, i])
        step01.append(row)
        print(f"{t:6.1f} {m['pct_L1']:7.1%} {m['n_L1']:6d} {m['L1_accuracy']:7.1%} {m['L1_over']:7.1%} "
              f"{m['L1_under']:7.1%} {m['leak_recall']:11.4f} {m['n_leak_L1']:5d}   FP P/I/C/R = "
              + " / ".join(f"{row['FP_' + n]}({row['FP_over_' + n]}+{row['FP_under_' + n]})" for n in LVL))
pd.DataFrame(step01).to_csv(OUT / "pha21_threshold_step01.csv", index=False, encoding="utf-8")
print("✅ pha2out/pha21_threshold_step01.csv")

out = dict(model=dict(A_target=target_A, platt=dict(a=a_platt, b=b_platt), high_default=HIGH_DEFAULT),
           holdout=dict(n_total=len(ho_all), n_error_excluded=n_err, n_eval=len(ho)),
           full=dict(n_eval=len(full), n_status_error_excluded=int((df["status"] != "OK").sum())),
           engine_baseline=baseline, P19=dict(T_LEVEL=T_LEVEL, **m_p19), G95=dict(T1=0.95, **m_g95),
           global_scan=scan, global_scan_all=scan_all)
(OUT / "pha21_layer1_eval.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha21_layer1_eval.json")
