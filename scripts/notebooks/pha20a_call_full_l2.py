# %% [markdown]
# # Pha 20a — Gọi lại phi4-mini cho TOÀN BỘ 1.487 file Lớp 2 (lấy đủ matched_rule/need_review/reason)
#
# `pha12_holdout_pipeline.py` gốc đã gọi phi4-mini đủ 1.487 file nhưng `call_llm()` cũ chỉ giữ
# `label`, vứt phần còn lại dù prompt đã yêu cầu. Pha 15 vá cho 232/1.487 file (nhóm
# CONFIDENTIAL->RESTRICTED). Pha này vá cho TOÀN BỘ — cần cho Pha 20b (công thức tin cậy LLM
# dùng `matched_rule`).
#
# Dùng LẠI text cache có sẵn (`pha12_l2_text.jsonl`, đã có đủ 1.487 file) — KHÔNG trích xuất lại.
# Cùng model/prompt/temperature=0 như Pha 12/15. Resumable: đọc cache đã có, chỉ gọi phần thiếu.
# KHÔNG đụng `pha12_l2_preds.jsonl` gốc — ghi cache riêng `pha20a_l2_full_preds.jsonl`.

# %%
from __future__ import annotations
import json, pathlib, sys, time, urllib.request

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

# ── nạp toàn bộ 1.487 file_id + text từ cache Pha 12 ──
texts = {}
for l in (OUT / "pha12_l2_text.jsonl").read_text(encoding="utf-8").splitlines():
    if l.strip():
        d = json.loads(l)
        texts[d["file_id"]] = d.get("text", "") if d.get("ok") else ""

all_ids = []
for l in (OUT / "pha12_l2_preds.jsonl").read_text(encoding="utf-8").splitlines():
    if l.strip():
        d = json.loads(l)
        all_ids.append(d["file_id"])

print(f"Tổng file cần xử lý: {len(all_ids)}  |  có text: {sum(1 for f in all_ids if f in texts)}")

cache_p = OUT / "pha20a_l2_full_preds.jsonl"
done = {}
if cache_p.exists():
    for l in cache_p.read_text(encoding="utf-8").splitlines():
        if l.strip():
            r = json.loads(l)
            if r.get("label"):
                done[r["file_id"]] = r
print(f"Đã có sẵn trong cache (resume): {len(done)}")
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
n_skip_no_text = 0
todo = [fid for fid in all_ids if fid not in done]
print(f"Còn phải gọi: {len(todo)} file. Bắt đầu...")
for n, fid in enumerate(todo, 1):
    txt = texts.get(fid)
    if txt is None:
        n_skip_no_text += 1
        continue
    r = call_llm(txt)
    if r is None:
        print(f"  ⚠️ {fid}: LLM không trả nhãn hợp lệ sau 4 lần thử — bỏ qua")
        continue
    cf.write(json.dumps({"file_id": fid, **r}, ensure_ascii=False) + "\n")
    cf.flush()
    done[fid] = r
    if n % 20 == 0 or n == len(todo):
        elapsed = time.time() - t0
        rate = elapsed / n
        remain = (len(todo) - n) * rate
        print(f"  {n}/{len(todo)} ({elapsed:.0f}s, ~{rate:.1f}s/file, ETA {remain/60:.0f} phút) "
              f"tổng đã có={len(done)}/{len(all_ids)}")

cf.close()
print(f"\n✅ Xong. Tổng đã có nhãn: {len(done)}/{len(all_ids)}  |  thiếu text: {n_skip_no_text}")
print(f"✅ pha2out/pha20a_l2_full_preds.jsonl")
