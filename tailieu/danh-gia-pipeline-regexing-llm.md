# Đánh giá pipeline 2 lớp: Regexing → LLM offline

**Ngày:** 2026-09-09
**Tập đánh giá:** holdout 3.781 file (chưa dùng để fit); Layer 2 suy từ mẫu **522 file** (CONFIDENTIAL n=222, các mức khác n=100), reweight theo phân bố thực của Layer 2.
**Cấu hình:** engine V-PHA10 (regexing) → FileConfidence → **ngưỡng 0,95** → phi4-mini + prompt bổ sung (`classification_prompt_phi4.txt`).
**Nguồn:** `scripts/notebooks/pha12_holdout_pipeline.py`, `pha2out/pha12*.json`.

---

## 1. Tóm tắt

| cấu hình | file đúng / tổng | **accuracy** | over (an toàn) | **rò lọt (under)** |
|---|---|---|---|---|
| **engine-only** (không LLM) | 3.201 / 3.781 | **84,7%** | 8,9% | 6,3% |
| pipeline · **LLM quyết định** (thay thẳng nhãn) | ~2.917 / 3.781 | **~77,2%** | 16,6% | 6,3% |
| pipeline · **escalate-only** (LLM chỉ đẩy lên) | ~3.056 / 3.781 | **~80,8%** | 16,9% | **2,3%** |

**Kết luận nhanh:**
- Pipeline "LLM quyết định" **kém engine-only ~7,5 điểm accuracy**, KHÔNG giảm rò lọt → **không nên dùng**.
- Pipeline "escalate-only" kém engine-only ~4 điểm accuracy nhưng **giảm rò lọt 6,3% → 2,3%** (cắt ~2/3) → chỉ đáng dùng nếu mục tiêu là chống lộ dữ liệu.
- **LLM 4B (phi4-mini) chưa đủ mạnh để cải thiện accuracy** — nó chỉ hữu ích như bộ "gác cổng nâng mức".

---

## 2. Định tuyến — FileConfidence gate 0,95

| layer | số file | % | ai quyết định |
|---|---|---|---|
| **Layer 1 — Regexing** (conf ≥ 0,95) | 2.294 | 60,7% | engine (giữ verdict) |
| **Layer 2 — LLM offline** (conf < 0,95) | 1.487 | 39,3% | phi4-mini |

Phân bố nhãn thực của Layer 2: PUBLIC 43% · CONFIDENTIAL 42% · INTERNAL 8% · RESTRICTED 7%.
→ Layer 2 **giàu file engine under-classify**: A-floor giữ RESTRICTED đúng ở Layer 1; RESTRICTED rơi xuống Layer 2 hầu hết là engine bỏ sót. Trong 243 file engine bỏ sót toàn holdout, **215 nằm ở Layer 2** (gate chọn đúng nhóm cần soát).

---

## 3. Layer 1 — Regexing (đánh giá đầy đủ, 2.294 file)

| chỉ số | giá trị |
|---|---|
| % file | 60,7% |
| **đúng** | **85,9%** (1.971 file) |
| over (an toàn) | 12,9% |
| **rò lọt (under)** | **1,2%** (28 file) |

**Nhận xét:**
- Gate 0,95 tách rất tốt — nhóm giữ ở Regexing có rò lọt chỉ **1,2%** (so với 6,3% toàn holdout).
- 28 file engine bỏ sót vẫn lọt vào Layer 1 (FileConfidence chấm ≥ 0,95 cho verdict sai) — đây là **giới hạn của lớp prior**, không lớp nào bắt lại được.
- 12,9% over: engine chấm cao hơn thật — an toàn cho phễu, chỉ tốn công review.

---

## 4. Layer 2 — LLM offline (1.487 file; suy từ 522 mẫu)

### 4.1. Engine baseline trên nhóm này

| đúng | over | **rò lọt** |
|---|---|---|
| 82,7% | 2,8% | **14,5%** |

Engine vẫn đúng 83% trên nhóm "khó" — nhưng rò lọt cao (14,5%) đúng như FileConfidence dự báo.

### 4.2. Ba cách kết hợp nhãn LLM

| kết hợp | đúng | over | **rò lọt** | leak-recall (layer) |
|---|---|---|---|---|
| engine baseline | 82,7% | 2,8% | 14,5% | — |
| **LLM quyết định** (thay thẳng nhãn) | **63,6%** | 22,3% | 14,1% | 0,71 |
| **escalate-only** (`max(engine, LLM)`) | **73,0%** | 23,1% | **4,0%** | 0,71 |

### 4.3. phi4-mini đúng theo từng mức (Layer 2)

| mức thật | LLM thay thẳng | escalate-only |
|---|---|---|
| PUBLIC | 76% (over 24%) | 76% |
| INTERNAL | 50% (under 18%) | 52% |
| CONFIDENTIAL | 55% (under 23%) | 77% |
| RESTRICTED | 57% (under 43%) | 57% |

**Nhận xét:**
- phi4-mini **hạ mức CONFIDENTIAL rất nhiều** (thay thẳng: chỉ 55% đúng, 23% under). Escalate-only khôi phục về 77% vì bỏ qua các lần LLM hạ CONFIDENTIAL → thấp hơn.
- **RESTRICTED vẫn là điểm yếu nhất**: cả 2 cách chỉ 57% đúng, 43% under — phi4-mini + prompt bổ sung vẫn bỏ sót gần một nửa RESTRICTED. Đây là nhóm rò lọt còn lại.
- leak-recall(layer) 0,71: trong các file engine bỏ sót thuộc Layer 2, LLM kéo lên đúng/an toàn được 71%.

---

## 5. Tổng pipeline

| | Layer 1 (60,7%) | Layer 2 (39,3%) | **TỔNG** |
|---|---|---|---|
| engine-only | đúng 85,9% | đúng 82,7% (engine) | **84,7%** |
| LLM quyết định | đúng 85,9% | đúng 63,6% (phi4) | **~77,2%** |
| escalate-only | đúng 85,9% | đúng 73,0% | **~80,8%** |

**rò lọt tổng:** engine-only 6,3% → escalate-only **2,3%** → LLM quyết định 6,3% (không đổi).

### Vì sao "LLM quyết định" kéo tụt accuracy

Trên 1.487 file Layer 2: engine vốn đúng ~1.230 file (83%). Thay verdict engine bằng phi4-mini:
- **Mất ~285 file** engine đúng mà LLM chấm sai (chủ yếu CONFIDENTIAL → PUBLIC/INTERNAL).
- **Cứu được ~20 file** engine bỏ sót mà LLM nâng đúng.
- Ròng: **−265 file** → accuracy tổng 84,7% → 77,2%.

Escalate-only chỉ lấy phần "cứu" (LLM nâng), bỏ phần "phá" (LLM hạ) → giữ được nhiều hơn, nhưng vẫn mất ~140 file do LLM over-flag PUBLIC/CONFIDENTIAL không cần thiết (những file này engine đúng, LLM đẩy lên sai) — không phải rò lọt nhưng vẫn tính là "sai".

---

## 6. Hướng cải thiện (xếp theo ưu tiên)

### H1. Thay model Tier-3 mạnh hơn phi4-mini (tác động lớn nhất)
phi4-mini (3,8B) là nút thắt: 64% đúng trên Layer 2 vs engine 83%. Không có prompt nào bù được khoảng cách này.
- Thử `qwen3:4b` (có thinking mode) — có thể suy luận tốt hơn cho ca biên.
- Model ≥ 7–8B hoặc API (Claude Haiku / GPT-4o-mini) — kỳ vọng đúng > 80% trên Layer 2.
- Kiểm chứng: chạy lại pha12 với model mới, so accuracy Layer 2.

### H2. Chỉ dùng LLM ở chế độ escalate-only, KHÔNG thay thẳng nhãn
Đã đo: escalate-only 80,8% + rò lọt 2,3% vs thay thẳng 77,2% + rò lọt 6,3%. escalate-only luôn tốt hơn khi model yếu. Chốt combination rule = `max(engine, LLM)`.

### H3. Thu hẹp nhóm đẩy xuống LLM — chỉ gửi file NGHI UNDER-CLASSIFY
Hiện ngưỡng 0,95 đẩy 39% file xuống LLM, phần lớn engine vẫn đúng. Nếu chỉ đẩy file mà FileConfidence nghi rò lọt (VD: nhánh A có `compound_near_miss` hoặc `under_propensity` cao, hoặc pred < CONFIDENTIAL), số file xuống LLM giảm mạnh → giảm số file engine-đúng bị LLM phá, giữ accuracy tổng gần engine-only mà vẫn cứu được rò lọt.
- Cần: tách "FileConfidence thấp vì nghi UNDER" khỏi "thấp vì nghi OVER" (2 tín hiệu ngược nhau — xem `ke-hoach-tin-hieu-under-classification-nhanh-A.md`).

### H4. Siết prompt để giảm over-flag CONFIDENTIAL → RESTRICTED
Quy tắc Q3 ("hồ sơ y tế có chẩn đoán = RESTRICTED") đang áp quá rộng → healthcare CONFIDENTIAL bị đẩy lên RESTRICTED. Siết: chỉ RESTRICTED khi có **tên bệnh cụ thể + tên bệnh nhân**, không áp cho mọi giấy tờ BHYT/BHXH.

### H5. Cải thiện chính engine để bớt phụ thuộc LLM
28 file engine bỏ sót lọt qua Layer 1 (FileConfidence chấm ≥ 0,95 cho verdict sai) + RESTRICTED recall thấp ở Layer 2 → gốc là **ruleset thiếu coverage** (đặc biệt HR, RESTRICTED). Bổ sung rule / near-miss counter (kế hoạch S1–S3 đã làm một phần) sẽ giảm số file cần LLM soát.

### H6. Bổ sung Tier-2 (Presidio NER) giữa Regexing và LLM
Hiện nhảy thẳng từ regex sang LLM. Presidio NER (rẻ hơn LLM) có thể bắt PII mà regex bỏ sót, giảm tải cho Tier-3 và giảm số file phụ thuộc LLM yếu.

---

## 7. Hạn chế của đánh giá này

1. **Layer 2 suy từ mẫu 522/1.487** (CONFIDENTIAL n=222, còn lại n=100). Sai số accuracy tổng ±2–3%.
2. **Corpus 100% synthetic** — cùng nguồn sinh với train. Con số accuracy tuyệt đối gần như chắc chắn khác trên dữ liệu thật.
3. **Ground truth = nhãn thư mục** — vài % file biên (sổ tay bệnh nhân, điều khoản dịch vụ) nhãn có thể tranh cãi.
4. **phi4-mini chạy CPU** ~18s/file — không phản ánh độ trễ production nếu dùng GPU/API.
5. Chưa đo với `temperature > 0` / self-consistency — có thể giảm nhiễu LLM.

---

## Phụ lục — số liệu

| | Layer 1 | Layer 2 (engine) | Layer 2 (thay thẳng) | Layer 2 (escalate) |
|---|---|---|---|---|
| n | 2.294 | 1.487 | 1.487 | 1.487 |
| đúng | 85,9% | 82,7% | 63,6% | 73,0% |
| over | 12,9% | 2,8% | 22,3% | 23,1% |
| under | 1,2% | 14,5% | 14,1% | 4,0% |

**TỔNG:** engine-only 84,7% (3.201/3.781) · LLM quyết định ~77,2% (~2.917) · escalate-only ~80,8% (~3.056).
