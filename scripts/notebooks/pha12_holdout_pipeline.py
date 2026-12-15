# %% [markdown]
# # Pha 12 — Full pipeline trên HOLDOUT, ngưỡng conf < 0.95 → LLM
# Layer 1 (Regexing): full 2294 file. Layer 2: mẫu stratified 400 file (phi4-mini).
# Báo cáo per-layer: %file, %đúng, %over, %under, leak-recall.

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
FP_PRONE = {"health_001", "bank_account_001", "credentials_001"}
ALWAYS_SECRET = {"credit_card_001", "cvv_001", "otp_auth_001", "credentials_001", "fraud_investigation_001"}
T1 = 0.95
MODEL = "phi4-mini"
PROMPT_FILE = "scripts/notebooks/classification_prompt_phi4.txt"
OLLAMA_URL = "http://localhost:11434/api/generate"
MAX_CHARS = 6000
L2_SAMPLE = int(os.environ.get("PHA12_L2N", "400"))
NFOLD, SEED = 5, 20260908

M = json.loads((OUT / "pha10_refit.json").read_text(encoding="utf-8"))
GA, G0A, KA = M["branch_A"]["gamma"], M["branch_A"]["gamma0"], M["branch_A"]["k"]
GB, B0B, KB, PLATT = M["branch_B"]["beta"], M["branch_B"]["beta0"], M["branch_B"]["k"], M["branch_B"]["platt"]
HIGH_DEFAULT = float(json.loads((OUT / "pha5_result.json").read_text(encoding="utf-8"))["high_default"])
SYS_PROMPT = pathlib.Path(PROMPT_FILE).read_text(encoding="utf-8")

def phi(x, k): return 1.0 - np.exp(-np.asarray(x, float) / k)

# ── per-rule stats (train, cross-fit) ──
tr = pd.read_json("pha2out/features_split.jsonl", lines=True)
tr["gi"] = tr.ground_truth_level.map(LVL_IDX); tr["pi"] = tr.predicted_level.map(LVL_IDX)
trA = tr[(tr.split == "train") & tr.branch_a_applicable.fillna(False)].copy()
trA["dec"] = trA.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, np.ndarray)) else [])
def _prec(s):
    tot, ok = {}, {}
    for ids, gi, pi in zip(s.dec, s.gi, s.pi):
        for r in ids: tot[r] = tot.get(r, 0)+1; ok[r] = ok.get(r, 0)+int(gi <= pi)
    return {r: (ok[r]+(0.70 if r in FP_PRONE else 0.90)*10)/(tot[r]+10) for r in tot}
def _up(s):
    tot, u = {}, {}
    for ids, y in zip(s.matched_rule_ids, (s.gi > s.pi).astype(int)):
        for r in (ids if isinstance(ids, (list, np.ndarray)) else []):
            tot[r] = tot.get(r, 0)+1; u[r] = u.get(r, 0)+y
    return {r: (u[r]+0.10*12)/(tot[r]+12) for r in tot}
PREC, UP = _prec(trA), _up(trA)
prec = lambda r: PREC.get(r, 0.70 if r in FP_PRONE else 0.90)
up = lambda r: UP.get(r, 0.10)

# ── FileConfidence V-PHA10 từ features_split.jsonl (holdout) ──
ho = tr[tr.split == "holdout"].copy().reset_index(drop=True)
ho["gi"] = ho.ground_truth_level.map(LVL_IDX); ho["pi"] = ho.predicted_level.map(LVL_IDX)
ho["dec"] = ho.decisive_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, np.ndarray)) else [])
ho["mids"] = ho.matched_rule_ids.apply(lambda v: list(v) if isinstance(v, (list, np.ndarray)) else [])

def conf_row(r):
    dom, lvl = r.domain, int(r.pi)
    always = any(x in ALWAYS_SECRET for x in r.mids) or ("health_001" in r.mids and lvl == 3)
    branch_a = bool(r.branch_a_applicable) and len(r.dec) > 0
    err = (r.chunk_error_ratio or 0) > 0.30
    short = (r.file_effective_length or 0) < 200
    isA = branch_a or always or (r.match_count > 0 and lvl > 0 and not branch_a and not err)
    if isA:
        risk = 1 - min((prec(x) for x in r.dec), default=0.5) if r.dec else 0.30
        upv = max((up(x) for x in r.mids), default=0.10)
        z = G0A.get(dom, GA["const"])
        z += GA["risk"]*risk + GA["under_propensity"]*upv
        z += GA["numeric"]*phi(r.unstructured_numeric_hits or 0, KA["numeric"])
        z += GA["compound_near_miss"]*phi(r.compound_near_miss_score or 0, KA["cnm"])
        z += GA["escalation_near_miss"]*phi(r.escalation_near_miss_score or 0, KA["esc"])
        z += GA["validator_fail_ctx"]*phi(r.validator_fail_in_context_count or 0, KA["vfc"])
        z += GA["level_gate_A"]*phi(r.level_gate_downgrade_count or 0, KA["lgd"])
        z += GA["hr_probe_A"]*phi(r.hr_sensitive_lexicon_no_rule_count or 0, KA["hrp"])
        c = 1/(1+np.exp(-z))
        if lvl == 3 or always: c = max(c, 0.97)
        return c, "A"
    if err: return np.nan, "error"
    if short: return HIGH_DEFAULT, "short"
    numd = (r.unstructured_numeric_hits or 0) / max((r.file_effective_length or 0)/1000, 1e-9)
    z = B0B.get(dom, GB["const"])
    z += GB["b_kw"]*phi(r.keyword_hit_no_match_primary_rules or 0, KB["kw"])
    z += GB["b_prox"]*phi(r.proximity_reject_count or 0, KB["prox"])
    z += GB["b_lgd"]*phi(r.level_gate_downgrade_count or 0, KB["lgd"])
    z += GB["b_numd"]*phi(numd, KB["numd"])
    z += GB["b_docctx"]*(1.0 if (r.doc_context_discount_count or 0) > 0 else 0.0)
    z += GB["b_hr"]*phi(r.hr_sensitive_lexicon_no_rule_count or 0, KB["hr"])
    c = 1/(1+np.exp(-z))
    lz = np.log(np.clip(c, 1e-6, 1-1e-6)/(1-np.clip(c, 1e-6, 1-1e-6)))
    return 1/(1+np.exp(-(PLATT["a"]*lz+PLATT["b"]))), "B"

cb = ho.apply(conf_row, axis=1)
ho["conf"] = [x[0] for x in cb]; ho["branch"] = [x[1] for x in cb]
ho = ho[ho.branch != "error"].copy()
ho["layer"] = np.where(ho.conf >= T1, "L1_regex", "L2_llm")
print(f"holdout (không error): {len(ho)} | Layer1 {int((ho.layer=='L1_regex').sum())} ({(ho.layer=='L1_regex').mean():.1%}) | "
      f"Layer2 {int((ho.layer=='L2_llm').sum())} ({(ho.layer=='L2_llm').mean():.1%})")

# ── Layer 2: mẫu stratified + phi4-mini ──
L2 = ho[ho.layer == "L2_llm"]
np.random.seed(SEED)
samp = L2.groupby("ground_truth_level", group_keys=False).apply(
    lambda x: x.sample(min(len(x), L2_SAMPLE // 4), random_state=SEED))
lst = OUT / "pha12_l2_list.txt"; lst.write_text("\n".join(samp.file_id), encoding="utf-8")
print(f"mẫu Layer 2: {len(samp)} file {samp.ground_truth_level.value_counts().to_dict()}")

txt_p = OUT / "pha12_l2_text.jsonl"
subprocess.run(["go", "run", "scripts/pha6_dump_text.go", str(lst)],
               stdout=open(txt_p, "w", encoding="utf-8"), check=True)
texts = {json.loads(l)["file_id"]: (json.loads(l).get("text", "") if json.loads(l).get("ok") else "")
         for l in txt_p.read_text(encoding="utf-8").splitlines() if l.strip()}

cache_p = OUT / "pha12_l2_preds.jsonl"
done = {}
if cache_p.exists():
    for l in cache_p.read_text(encoding="utf-8").splitlines():
        if l.strip():
            r = json.loads(l)
            if r.get("llm_label"): done[r["file_id"]] = r["llm_label"]
cf = open(cache_p, "a", encoding="utf-8")

def call_llm(text):
    body = json.dumps({"model": MODEL, "system": SYS_PROMPT, "prompt": text[:MAX_CHARS] or "(rỗng)",
                       "stream": False, "options": {"temperature": 0.0, "num_predict": 96}}).encode()
    for _ in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(OLLAMA_URL, data=body,
                    headers={"Content-Type": "application/json"}), timeout=300) as resp:
                s = json.loads(resp.read())["response"].strip()
            i, j = s.find("{"), s.rfind("}")
            if i >= 0 and j > i:
                try:
                    lab = str(json.loads(s[i:j+1]).get("label", "")).upper().strip()
                    if lab in LVL_IDX: return lab
                except Exception: pass
            for lab in LVL:
                if lab in s.upper(): return lab
            return ""
        except Exception:
            time.sleep(5)
    return ""

t0 = time.time()
llm = {}
for n, fid in enumerate(samp.file_id, 1):
    if fid in done:
        llm[fid] = done[fid]
    else:
        lab = call_llm(texts.get(fid, ""))
        llm[fid] = lab
        cf.write(json.dumps({"file_id": fid, "llm_label": lab}, ensure_ascii=False)+"\n"); cf.flush()
    if n % 20 == 0 or n == len(samp):
        print(f"  phi4-mini {n}/{len(samp)} ({time.time()-t0:.0f}s)")
cf.close()

# ── metrics ──
samp = samp.copy()
samp["li"] = samp.file_id.map(llm).map(LVL_IDX)
samp["esc"] = np.where(samp.li.notna(), np.maximum(samp.pi, samp.li.fillna(0)), samp.pi).astype(int)
samp["rep"] = np.where(samp.li.notna(), samp.li.fillna(samp.pi), samp.pi).astype(int)


def m(s, col):
    p, g = np.asarray(s[col]), s.gi.to_numpy()
    return (p == g).mean(), (p > g).mean(), (p < g).mean()


print("\n" + "=" * 70)
print(f"BÁO CÁO PER-LAYER — HOLDOUT (ngưỡng conf < {T1})")
print("=" * 70)
n_all = len(ho); gi_all = ho.gi.to_numpy(); pi_all = ho.pi.to_numpy()
tot_under = int((pi_all < gi_all).sum())

# Layer 1 — full
l1 = ho[ho.layer == "L1_regex"]
e1, o1, u1 = m(l1, "pi")
print(f"\nLAYER 1 — REGEXING (giữ engine, FULL {len(l1)} file)")
print(f"  %file = {len(l1)/n_all:.1%}   đúng = {e1:.1%}   over = {o1:.1%}   under = {u1:.1%}")
print(f"  engine bỏ sót lọt vào Layer 1: {int((l1.pi<l1.gi).sum())}  →  leak-recall(layer) = KHÔNG bắt được (giữ engine)")

# Layer 2 — sample
print(f"\nLAYER 2 — LLM OFFLINE (mẫu {len(samp)}/{len(L2)} file, phi4-mini + prompt bổ sung)")
eb, ob, ub = m(samp, "pi")
print(f"  engine baseline trên nhóm này :  đúng = {eb:.1%}   over = {ob:.1%}   under = {ub:.1%}")
for tag, col in [("LLM thay thẳng nhãn", "rep"), ("LLM escalate-only", "esc")]:
    ee, oo, uu = m(samp, col)
    eu2 = samp[samp.pi < samp.gi]
    caught = int((eu2[col] >= eu2.gi).sum()) if len(eu2) else 0
    lr = caught/len(eu2) if len(eu2) else float("nan")
    print(f"  [{tag:20s}]  đúng = {ee:.1%}   over = {oo:.1%}   under = {uu:.1%}   "
          f"leak-recall(layer) = {lr:.2f} ({caught}/{len(eu2)})")

# ── TỔNG pipeline: ghép Layer1 full + Layer2 (áp tỷ lệ mẫu lên toàn L2) ──
print(f"\n→ TỔNG PIPELINE (Layer1 thực tế + Layer2 suy từ mẫu, n_L2={len(L2)})")
for tag, col in [("LLM thay thẳng", "rep"), ("LLM escalate-only", "esc")]:
    ee, oo, uu = m(samp, col)
    w1, w2 = len(l1)/n_all, len(L2)/n_all
    ex = w1*e1 + w2*ee; ov = w1*o1 + w2*oo; un = w1*u1 + w2*uu
    # leak-recall toàn cục: engine-under được đưa lên
    l2under = samp[samp.pi < samp.gi]
    l2caught_rate = (l2under[col] >= l2under.gi).mean() if len(l2under) else 0
    caught_total = int((l1.pi >= l1.gi).sum() * 0) + int(round(int((L2.pi < L2.gi).sum()) * l2caught_rate))
    print(f"  [{tag:16s}]  đúng = {ex:.1%}   over = {ov:.1%}   under = {un:.1%}   "
          f"leak-recall toàn cục ≈ {caught_total}/{tot_under} = {caught_total/tot_under:.2f}")

out = {"threshold": T1, "n_holdout": n_all, "n_layer1": len(l1), "n_layer2": len(L2),
       "layer1": {"exact": e1, "over": o1, "under": u1},
       "layer2_sample_n": len(samp),
       "layer2": {k: {"exact": m(samp, v)[0], "over": m(samp, v)[1], "under": m(samp, v)[2]}
                  for k, v in [("engine", "pi"), ("llm_replace", "rep"), ("llm_escalate", "esc")]}}
(OUT / "pha12_result.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
print("\n✅ pha2out/pha12_result.json")
