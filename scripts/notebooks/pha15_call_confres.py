# %% [markdown]
# # Pha 15a — Gọi lại phi4-mini CHỈ cho nhóm engine=CONFIDENTIAL & llm(cache)=RESTRICTED
# Mục đích: lấy matched_rule + need_review (prompt đã yêu cầu nhưng pha12_holdout_pipeline.py
# chỉ lưu "label", vứt phần còn lại) để dựng guardrail RESTRICTED (Pha 13 §2.3 mục 1/3/4).
# KHÔNG đụng pha12_l2_preds.jsonl gốc — ghi cache riêng pha15_confres_preds.jsonl.

# %%
from __future__ import annotations
import json, pathlib, sys, time, urllib.request
import numpy as np, pandas as pd

for _s in (sys.stdout, sys.stderr):
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass

OUT = pathlib.Path("pha2out")
LVL = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
LVL_IDX = {l: i for i, l in enumerate(LVL)}
MODEL = "phi4-mini"
PROMPT_FILE = "scripts/notebooks/classification_prompt_phi4.txt"
OLLAMA_URL = "http://localhost:11434/api/generate"
MAX_CHARS = 6000
SYS_PROMPT = pathlib.Path(PROMPT_FILE).read_text(encoding="utf-8")

# ── xác định đúng 232 file: engine=CONFIDENTIAL & cache llm_label=RESTRICTED, split=holdout ──
tr = pd.read_json(OUT / "features_split.jsonl", lines=True)
ho = tr[tr.split == "holdout"].copy()
llm_old = {}
for l in (OUT / "pha12_l2_preds.jsonl").read_text(encoding="utf-8").splitlines():
    if l.strip():
        d = json.loads(l)
        if d.get("llm_label") in LVL_IDX:
            llm_old[d["file_id"]] = d["llm_label"]
ho["llm_label_old"] = ho.file_id.map(llm_old)
target = ho[(ho.predicted_level == "CONFIDENTIAL") & (ho.llm_label_old == "RESTRICTED")].copy()
print(f"Số file cần gọi lại (engine=CONFIDENTIAL & llm_cache=RESTRICTED, holdout): {len(target)}")

texts = {}
for l in (OUT / "pha12_l2_text.jsonl").read_text(encoding="utf-8").splitlines():
    if l.strip():
        d = json.loads(l)
        texts[d["file_id"]] = d.get("text", "") if d.get("ok") else ""
missing_text = [fid for fid in target.file_id if fid not in texts]
if missing_text:
    print(f"⚠️ thiếu text cho {len(missing_text)} file — DỪNG, không suy diễn.")
    sys.exit(1)

cache_p = OUT / "pha15_confres_preds.jsonl"
done = {}
if cache_p.exists():
    for l in cache_p.read_text(encoding="utf-8").splitlines():
        if l.strip():
            r = json.loads(l)
            if r.get("label"):
                done[r["file_id"]] = r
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
                    o = json.loads(s[i:j + 1])
                    lab = str(o.get("label", "")).upper().strip()
                    if lab in LVL_IDX:
                        return {"label": lab,
                                "matched_rule": str(o.get("matched_rule", "")).strip(),
                                "need_review": bool(o.get("need_review", False)),
                                "reason": str(o.get("reason", ""))[:200]}
                except Exception:
                    pass
            for lab in LVL:
                if lab in s.upper():
                    return {"label": lab, "matched_rule": "", "need_review": False, "reason": "(parse fallback)"}
            return None
        except Exception:
            time.sleep(5)
    return None


t0 = time.time()
n_agree = n_disagree = 0
for n, row in enumerate(target.itertuples(), 1):
    fid = row.file_id
    if fid in done:
        r = done[fid]
    else:
        r = call_llm(texts.get(fid, ""))
        if r is None:
            print(f"  ⚠️ {fid}: LLM không trả nhãn hợp lệ sau 4 lần thử — bỏ qua")
            continue
        cf.write(json.dumps({"file_id": fid, **r}, ensure_ascii=False) + "\n")
        cf.flush()
        done[fid] = r
    old = llm_old.get(fid)
    if r["label"] == old:
        n_agree += 1
    else:
        n_disagree += 1
    if n % 20 == 0 or n == len(target):
        print(f"  {n}/{len(target)} ({time.time()-t0:.0f}s) agree={n_agree} disagree={n_disagree}")
cf.close()

print(f"\n✅ Xong. Khớp lại nhãn cũ: {n_agree}/{n_agree+n_disagree} "
      f"({n_agree/(n_agree+n_disagree):.1%} nếu >0)")
if n_disagree > 0:
    print(f"⚠️ {n_disagree} file model trả nhãn KHÁC lần chạy Pha 12 (cùng temperature=0) — "
          f"do model không hoàn toàn tất định hoặc do khác biệt runtime Ollama. Xem chi tiết trong "
          f"pha2out/pha15_confres_preds.jsonl so với pha12_l2_preds.jsonl.")
print(f"✅ pha2out/pha15_confres_preds.jsonl ({len(done)} file có nhãn)")
