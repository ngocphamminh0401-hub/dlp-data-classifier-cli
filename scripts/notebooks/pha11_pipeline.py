# %% [markdown]
# # Pha 11 — Full pipeline end-to-end trên ~100 file: regexing → FileConfidence → LLM offline
# Engine (Go) đã chạy → pha11_scan.jsonl. Ở đây: tính FileConfidence V-PHA10,
# route t1=0.94, file conf<t1 → phi4-mini, đánh giá.

# %%
from __future__ import annotations
import json, os, pathlib, subprocess, sys, time, urllib.request
import numpy as np, pandas as pd

for _s in (sys.stdout, sys.stderr):
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
FOLDER2GT = {"public": "PUBLIC", "internal": "INTERNAL", "confidential": "CONFIDENTIAL", "top_secret": "RESTRICTED"}
DOMAINS = ["finance_banking", "healthcare", "hr", "insurance"]
REF_DOM = "finance_banking"
T1 = float(os.environ.get("PHA11_T1", "0.94"))
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
ALWAYS_SECRET = {"credit_card_001", "cvv_001", "otp_auth_001", "credentials_001", "fraud_investigation_001"}
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = os.environ.get("PHA11_MODEL", "phi4-mini")
MAX_CHARS = 6000
NFOLD, SEED = 5, 20260908

M = json.loads((OUT / "pha10_refit.json").read_text(encoding="utf-8"))
GA, G0A, KA = M["branch_A"]["gamma"], M["branch_A"]["gamma0"], M["branch_A"]["k"]
GB, B0B, KB, PLATT = M["branch_B"]["beta"], M["branch_B"]["beta0"], M["branch_B"]["k"], M["branch_B"]["platt"]
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])

_pf = os.environ.get("PHA11_PROMPT_FILE", "")
if _pf:
    CLASSIFICATION_SYSTEM_PROMPT = pathlib.Path(_pf).read_text(encoding="utf-8")
else:
    CLASSIFICATION_SYSTEM_PROMPT = pathlib.Path("scripts/notebooks/pha6_llm_pipeline.py").read_text(encoding="utf-8").split('"""')[1]
print(f"prompt: {_pf or 'pha6 (gốc)'} — {len(CLASSIFICATION_SYSTEM_PROMPT)} ký tự")

def phi(x, k): return 1.0 - np.exp(-float(x) / k)

# ── rule precision + under-propensity từ train (features_split.jsonl) ──
tr = pd.read_json("pha2out/features_split.jsonl", lines=True)
tr = tr[tr.split == "train"].copy()
tr["gi"] = tr.ground_truth_level.map(LVL_IDX); tr["pi"] = tr.predicted_level.map(LVL_IDX)
trA = tr[tr.branch_a_applicable.fillna(False)].copy()
trA["dec"] = trA.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, np.ndarray)) else [])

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

PREC = _prec(trA); UP = _up(trA)
def prec(r): return PREC.get(r, 0.70 if r in FP_PRONE else 0.90)
def up(r): return UP.get(r, 0.10)

# ── FileConfidence V-PHA10 cho 1 file ──
def domain_of(fid): return fid.split("__")[0]
def gt_of(fid): return FOLDER2GT[fid.split("__")[1].split("/")[0]]

def file_confidence(row):
    fid = row["file_id"]; dom = domain_of(fid)
    lvl = int(row["level_code"]); t = row["telemetry"]
    matches = row.get("matches") or []
    rule_ids = [m["rule_id"] for m in matches]
    decisive = sorted({m["rule_id"] for m in matches if int(m["level"]) == lvl}) if lvl > 0 else []
    always_secret = any(r in ALWAYS_SECRET for r in rule_ids) or ("health_001" in rule_ids and lvl == 3)
    branch_a_app = lvl > 0 and len(decisive) > 0
    efflen = t.get("total_bytes", 0)
    cc = t.get("chunk_count", 1) or 1
    err_ratio = t.get("chunk_error_count", 0) / max(cc + t.get("chunk_error_count", 0), 1)
    # route
    isA = branch_a_app or always_secret or (len(matches) > 0 and lvl > 0 and not branch_a_app and err_ratio <= 0.30)
    if isA:
        br = "A"
    elif err_ratio > 0.30:
        br = "error"
    elif efflen < 200:
        br = "short"
    else:
        br = "B"

    if br == "short":
        return HIGH_DEFAULT, br
    if br == "error":
        return np.nan, br

    if br == "A":
        risk = 1.0 - min((prec(r) for r in decisive), default=0.5) if decisive else 0.30
        upv = max((up(r) for r in rule_ids), default=0.10)
        z = G0A.get(dom, GA["const"])
        z += GA["risk"] * risk
        z += GA["numeric"] * phi(t.get("unstructured_numeric_hits", 0), KA["numeric"])
        z += GA["under_propensity"] * upv
        z += GA["compound_near_miss"] * phi(t.get("compound_near_miss_score", 0), KA["cnm"])
        z += GA["escalation_near_miss"] * phi(t.get("escalation_near_miss_score", 0), KA["esc"])
        z += GA["validator_fail_ctx"] * phi(t.get("validator_fail_in_context_count", 0), KA["vfc"])
        z += GA["level_gate_A"] * phi(t.get("level_gate_downgrade_count", 0), KA["lgd"])
        z += GA["hr_probe_A"] * phi(t.get("hr_sensitive_lexicon_no_rule_count", 0), KA["hrp"])
        c = 1 / (1 + np.exp(-z))
        if lvl == 3 or always_secret:
            c = max(c, 0.97)
        return c, br

    # branch B
    numd = t.get("unstructured_numeric_hits", 0) / max(efflen / 1000.0, 1e-9)
    z = B0B.get(dom, GB["const"])
    z += GB["b_kw"] * phi(t.get("keyword_hit_no_match_primary_rules", 0), KB["kw"])
    z += GB["b_prox"] * phi(t.get("proximity_reject_count", 0), KB["prox"])
    z += GB["b_lgd"] * phi(t.get("level_gate_downgrade_count", 0), KB["lgd"])
    z += GB["b_numd"] * phi(numd, KB["numd"])
    z += GB["b_docctx"] * (1.0 if t.get("doc_context_discount_count", 0) > 0 else 0.0)
    z += GB["b_hr"] * phi(t.get("hr_sensitive_lexicon_no_rule_count", 0), KB["hr"])
    c = 1 / (1 + np.exp(-z))
    lz = np.log(np.clip(c, 1e-6, 1 - 1e-6) / (1 - np.clip(c, 1e-6, 1 - 1e-6)))
    return 1 / (1 + np.exp(-(PLATT["a"] * lz + PLATT["b"]))), br

# ── nạp kết quả scan ──
SCAN = os.environ.get("PHA11_SCAN", "pha11_scan.jsonl")
TAG = os.environ.get("PHA11_TAG", "pha11")
rows = [json.loads(l) for l in (OUT / SCAN).read_text(encoding="utf-8").splitlines() if l.strip()]
df = pd.DataFrame(rows)
df["domain"] = df.file_id.map(domain_of)
df["gt"] = df.file_id.map(gt_of); df["gi"] = df["gt"].map(LVL_IDX)
df["engine_pred"] = df["level"]; df["pi"] = df.level_code
cb = df.apply(file_confidence, axis=1)
df["conf"] = [x[0] for x in cb]; df["branch"] = [x[1] for x in cb]
df["route"] = np.where(df.conf >= T1, "TIER1_engine", "LLM_offline")
print(f"n={len(df)} | branch {df.branch.value_counts().to_dict()}")
print(f"route: Tier1 {int((df.route=='TIER1_engine').sum())} | LLM offline {int((df.route=='LLM_offline').sum())}")

# ── trích text + gọi phi4-mini cho file LLM ──
llm_df = df[df.route == "LLM_offline"]
lst = OUT / f"{TAG}_llm_list.txt"; lst.write_text("\n".join(llm_df.file_id), encoding="utf-8")
txt_path = OUT / f"{TAG}_llm_text.jsonl"
subprocess.run(["go", "run", "scripts/pha6_dump_text.go", str(lst)],
               stdout=open(txt_path, "w", encoding="utf-8"), check=True)
texts = {}
for l in txt_path.read_text(encoding="utf-8").splitlines():
    if l.strip():
        r = json.loads(l); texts[r["file_id"]] = r.get("text", "") if r.get("ok") else ""

def call_llm(text):
    payload = {"model": MODEL, "system": CLASSIFICATION_SYSTEM_PROMPT,
               "prompt": text[:MAX_CHARS] or "(rỗng)", "stream": False,
               "options": {"temperature": 0.0, "num_predict": 96}}
    if "qwen3" in MODEL:                       # qwen3 thinking: chậm nhưng chính xác
        payload["options"]["num_predict"] = 1000
        payload["options"]["temperature"] = 0.0
    body = json.dumps(payload).encode("utf-8")
    for _ in range(4):
        try:
            req = urllib.request.Request(OLLAMA_URL, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=600) as resp:
                raw = json.loads(resp.read())["response"]
            s = raw.strip()
            if "</think>" in s: s = s.split("</think>")[-1].strip()
            i, j = s.find("{"), s.rfind("}")
            if i >= 0 and j > i:
                try:
                    lab = str(json.loads(s[i:j + 1]).get("label", "")).upper().strip()
                    if lab in LVL_IDX: return lab
                except Exception: pass
            for lab in LVL:
                if lab in s.upper(): return lab
            return ""
        except Exception:
            time.sleep(5)
    return ""

llm_lab = {}
t0 = time.time()
for n, fid in enumerate(llm_df.file_id, 1):
    llm_lab[fid] = call_llm(texts.get(fid, ""))
    if n % 10 == 0 or n == len(llm_df):
        print(f"  phi4-mini {n}/{len(llm_df)}  ({time.time()-t0:.0f}s)")

df["llm_label"] = df.file_id.map(llm_lab)
df["final"] = np.where(df.route == "TIER1_engine", df.engine_pred,
                       np.where(df.llm_label.isin(LVL), df.llm_label, df.engine_pred))
df["fi"] = df["final"].map(LVL_IDX)

# ── đánh giá ──
def report(pred_idx, tag, sub=None):
    d = df if sub is None else df[sub]
    gi = d.gi.to_numpy(); p = d[pred_idx].to_numpy()
    ok = (p == gi).mean(); under = (p < gi).mean(); over = (p > gi).mean()
    print(f"  {tag:34s} acc={ok:.3f}  rò lọt(under)={under:.3f}  over={over:.3f}  (n={len(d)})")
    return ok, under

# escalate-only: LLM chỉ được đẩy lên, không hạ
df["fi_esc"] = np.where(df.route == "TIER1_engine", df.pi,
                        np.where(df.llm_label.isin(LVL),
                                 np.maximum(df.pi, df.llm_label.map(LVL_IDX).fillna(0)), df.pi)).astype(int)

print(f"\n=== ĐÁNH GIÁ (100 file, raw) · model={MODEL} ===")
report("pi", "engine-only (baseline)")
report("fi", f"pipeline: LLM thay thẳng nhãn (conf<{T1})")
report("fi_esc", f"pipeline: LLM chỉ escalate max(engine,llm)")
print("\n-- chỉ nhóm đẩy xuống LLM --")
m = df.route == "LLM_offline"
report("pi", "engine trên nhóm này", m)
report("fi", "LLM thay thẳng trên nhóm này", m)
report("fi_esc", "LLM escalate-only trên nhóm này", m)

print("\n" + "=" * 70)
print(f"BÁO CÁO THEO TỪNG LAYER  (ngưỡng đẩy xuống LLM: conf < {T1})")
print("=" * 70)
gi_all = df.gi.to_numpy()
n_all = len(df)
tot_under = int((df.pi.to_numpy() < gi_all).sum())          # tổng file engine under-classify


def layer_row(mask, pred_col, name):
    s = df[mask]
    if len(s) == 0:
        print(f"  {name:30s} (0 file)"); return
    p = s[pred_col].to_numpy(); g = s.gi.to_numpy()
    exact = (p == g).mean(); over = (p > g).mean(); under = (p < g).mean()
    # leak-recall của layer: trong các file engine-under thuộc layer, bao nhiêu được final >= gt
    eu_lay = s[s.pi < s.gi]
    caught = int((eu_lay[pred_col] >= eu_lay.gi).sum()) if len(eu_lay) else 0
    lr = caught / len(eu_lay) if len(eu_lay) else float("nan")
    print(f"  {name:30s} %file={len(s)/n_all:5.1%}  đúng={exact:5.1%}  over={over:5.1%}  "
          f"under={under:5.1%}  leak-recall(layer)={lr:.2f}  (engine-under {len(eu_lay)}→sửa {caught})")


for combo_name, final_col in [("LLM thay thẳng nhãn", "fi"), ("LLM escalate-only", "fi_esc")]:
    print(f"\n[{combo_name}]")
    layer_row(df.route == "TIER1_engine", "pi", "Layer 1 — Regexing (giữ engine)")
    layer_row(df.route == "LLM_offline", final_col, "Layer 2 — LLM offline")
    fc = df[final_col].to_numpy()
    print(f"  {'→ TỔNG pipeline':30s} %file=100.0%  đúng={(fc==gi_all).mean():5.1%}  "
          f"over={(fc>gi_all).mean():5.1%}  under={(fc<gi_all).mean():5.1%}")
    # leak-recall toàn cục: engine-under được pipeline đưa lên >= gt
    caught_g = int(((df.pi.to_numpy() < gi_all) & (fc >= gi_all)).sum())
    print(f"  {'→ leak-recall toàn cục':30s} {caught_g}/{tot_under} = {caught_g/max(tot_under,1):.2f}  "
          f"(engine bỏ sót {tot_under} file, pipeline đưa lên đúng/an toàn {caught_g})")

print("\nConfusion pipeline (hàng=gt, cột=final):")
print(pd.crosstab(df["gt"], df["final"]).reindex(index=LVL, columns=LVL, fill_value=0).to_string())

# leak: engine under-classify — phi4-mini có sửa được?
eu = df[(df.pi < df.gi)]
if len(eu):
    fixed = ((eu.fi >= eu.gi)).sum()
    print(f"\nEngine under-classify: {len(eu)} file | pipeline sửa đúng/an toàn (final≥gt): {fixed} ({fixed/len(eu):.0%})")

# per-domain
print("\nper-domain acc (engine → pipeline):")
for dm in DOMAINS:
    s = df[df.domain == dm]
    print(f"  {dm:16s} {(s.pi==s.gi).mean():.2f} → {(s.fi==s.gi).mean():.2f}  (n={len(s)}, LLM {int((s.route=='LLM_offline').sum())})")

df[["file_id", "domain", "gt", "engine_pred", "conf", "branch", "route", "llm_label", "final"]].to_csv(
    OUT / "pha11_result.csv", index=False)
print("\n✅ pha2out/pha11_result.csv")
