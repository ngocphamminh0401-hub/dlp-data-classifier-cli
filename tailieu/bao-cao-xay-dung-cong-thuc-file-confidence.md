# Báo cáo tổng hợp — Xây dựng công thức FileConfidence (Nhánh A & Nhánh B)

**Trạng thái:** cả 2 nhánh đã có công thức **fit từ dữ liệu**, qua sanity-check.
**Ngày:** 2026-09-04 · **Ruleset khóa:** commit `4c697c7` (`ruleset-freeze-2026-09`)
**Corpus:** `rawdata/` — 25.543 file (12.743 doc_id), 4 domain × 4 level, 100% synthetic
**Artefact chính:** `pha2out/pha4_model.json` (B), `pha2out/pha4a_model.json` (A)

---

## 1. Bối cảnh & mục tiêu

FileConfidence là **lớp prior/hiệu chỉnh** đặt trước bộ phễu phân loại 4 tầng.
Mỗi file được gán một điểm `FileConfidence ∈ [0,1]` = "mức tự tin rằng verdict rẻ
tiền của engine là đủ tin cậy". Điểm này quyết định file đi vào tầng nào:

| Tầng | Công cụ | Chi phí | Ngân sách mục tiêu |
|---|---|---|---|
| 1 | Regexing (chỉ rule engine) | rẻ nhất | 70% |
| 2 | + Presidio NER | | 20% |
| 3 | + LLM offline | | 5% |
| 4 | + AI online | đắt nhất | 5% |

FileConfidence cao → tin engine → tầng rẻ. Thấp → cần soát lại → tầng đắt.

**Vấn đề gốc cần khắc phục:** engine hiện vứt bỏ (bằng `continue`) mọi sự kiện
"đã nghi ngờ nhưng tự bác bỏ" — validator fail, proximity reject, negation,
level-gate downgrade... Những near-miss này chính là tín hiệu để đánh giá độ tin
cậy. Cần **đếm lại** rồi mô hình hóa.

### Hai nhánh

Sau route §4.3 (mục 3), mỗi file đã-quét-đủ rơi vào một trong hai nhánh:

| Nhánh | Điều kiện | Câu hỏi | Công thức |
|---|---|---|---|
| **A** | Có **decisive match** (RuleMatch với `Level == FinalLevel(file) > PUBLIC`) | "Verdict của engine có đáng tin không?" | Match-based |
| **B** | Quét đủ, **KHÔNG** decisive match ("null-evidence") | "File này có thật sự PUBLIC không?" | Near-miss logistic |

---

## 2. Quy trình xây dựng (Pha 1 → 5)

```
Pha 1  Instrumentation      thêm FileScanTelemetry vào engine — đếm near-miss
Pha 2  Thu thập             quét corpus có nhãn → features.jsonl (25.543 dòng)
Pha 2.3 Tách tập            train 70% / validation 15% / holdout 15% theo doc_id
Pha 3  Base rate & β0       kiểm chứng "prior cao", khởi tạo intercept
Pha 4  Fit Nhánh B          MLE logistic trên train ∩ nhánh B
Pha 4A Fit Nhánh A          MLE logistic trên train ∩ nhánh A          ← song song
Pha 5  ECE & threshold      hiệu chuẩn + chọn (t1,t2,t3) + đánh giá hold-out
```

Nguyên tắc xuyên suốt (thiết kế §4.2): **công thức CHÍNH LÀ mô hình logistic**,
không phải "suy ra trọng số rồi gán vào công thức khác không gian toán học".
`z` là log-odds (tổ hợp tuyến tính hợp lệ), `sigmoid(z)` mới đưa về xác suất.

---

## 3. Pha 1 — Instrumentation (`internal/engine/telemetry.go`)

`FileScanTelemetry` đếm tại các nhánh `continue`/reject **có sẵn** trong pipeline
(chỉ thêm 1 dòng `counter++`, không refactor — test hồi quy xác nhận Level/
FinalLevel không đổi):

| Counter | Nguồn trong engine |
|---|---|
| `context_required_skip_count` | pattern `ContextRequired && !hits.HasRule` (trong `matchAllPatterns`) |
| `validator_fail_count` | `applyValidators`: `enforced && !passed` (Luhn/CCCD/bank prefix) |
| `proximity_reject_count` | `ExcludeIfNoKeywords` / `ProximityWindow` reject dù regex đã match |
| `negation_suppress_count` / `negation_downgrade_count` | `NegationFilter` action suppress / downgrade_to_gate |
| `level_gate_downgrade_count` | `applyLevelGate` hạ match về `fallback_level` |
| `keyword_hit_no_match_total` / `keyword_hit_no_match_primary_rules` | rule có keyword hit nhưng 0 match (tổng / số rule có PRIMARY hit) |
| `unstructured_numeric_hits` + `unstructured_numeric_density` | dãy 8–19 chữ số KHÔNG nằm trong match nào (density = hits / (effLen/1000)) |
| `doc_context_discount_count` | chunk có từ khóa "ví dụ/template/SOP" |
| `chunk_error_count` / `total_bytes` | route §4.3 (không tính risk) |

Đầu ra: `ScanOutput.Telemetry` (per-chunk) → scanner gộp qua `Merge()` → `ScanResult.Telemetry`.
CLI: cờ `--telemetry-log` ghi JSONL.

**Sửa engine kèm theo** (bản chất Pha 1 — không đổi classification):
- `models.PublicMatch` / `ScanMatch` thêm `Level int` + `Validated bool` — để Pha 2
  xác định *decisive match* (`Level == FinalLevel`).
- Bỏ đếm `context_required_skip` tại nhánh shortcut ở `classifier.go` (rule không
  có keyword nào = rule vô can, không phải near-miss).
- Thêm `KeywordHitNoMatchPrimaryRuleCount` (xem §6, phần b1).

---

## 4. Pha 2 — Thu thập (`scripts/pha2_collect.go`)

Quét toàn bộ `rawdata/<domain>__<level>/*.{docx,pdf}` (25.543 file, ~3m46s, 8 worker),
join telemetry + `_metadata.jsonl` + nhãn thư mục. Mỗi dòng gồm: toàn bộ feature
telemetry + `branch` + `predicted_level` + `matches[]` (per-match level/conf/validated)
+ `decisive_*` (base_score, distinct_rules, has_validator) + ground truth + metadata.

| Kết quả | |
|---|---|
| File OK / ERROR | 25.533 / 10 (zlib invalid checksum — PDF) |
| Nhãn (folder) | PUBLIC 6400 · INTERNAL 6344 · CONFIDENTIAL 6400 · RESTRICTED 6399 |
| folder-level ≠ metadata.label | 0 |
| **Route §4.3** | **A 19.676 · B 5.857 · short 10 · error 0** |
| Engine vs GT (toàn corpus) | GT=PRED 21.500 · over-classify 2.232 · under-classify 1.811 |

### Route §4.3 — không trộn "chưa quét được" với "quét rồi, ít bằng chứng"

```
if branch_a_applicable OR always-secret rule:  branch = "A"     # có bằng chứng dương → Match-based
elif chunk_error_ratio > 0.30:                 branch = "error"  # re-extract/manual, NGOÀI phễu
elif file_effective_length < 200:              branch = "short"  # → high_default (quá ngắn để chứa PII cấu trúc)
else:                                          branch = "B"      # công thức near-miss logistic
```
Mọi ingredient (`branch_a_applicable`, `chunk_error_ratio`, `file_effective_length`)
xuất riêng để tái tính khi `threshold_min_length` / `threshold_error` được chốt.

### Pha 2.3 — Tách tập (`scripts/pha2_split.go`)

Tách theo **`doc_id`** (docx + pdf cùng id → cùng tập). Deterministic:
`fnv1a(doc_id) % 100` → <70 train / <85 validation / else holdout.

| split | doc_id | % |
|---|---|---|
| train | 8.972 | 70,1% |
| validation | 1.934 | 15,1% |
| holdout | 1.894 | 14,8% |

**63 doc_id exception** (grep các file được tham chiếu trực tiếp trong
`internal/engine`/`rules` — rule đã tinh chỉnh dựa trên chính nó) **bị ép vào
train** → validation/holdout không bị "feature leakage theo corpus test"
(thiết kế mục 8). Mọi nhóm `domain__level` lệch < 2 điểm % so với 70/15/15.

---

## 5. Pha 3 — Base rate & khởi tạo β0 (`scripts/pha3_base_rate.go`)

**Mục tiêu:** kiểm chứng giả thuyết "prior cao" TRƯỚC khi fit (tránh fit mù). Trên
train ∩ nhánh B, nhóm file KHÔNG có near-miss "mạnh" nào lẽ ra phải gần như toàn
bộ PUBLIC.

| | |
|---|---|
| Nhóm sạch (train B, 4 feature ↓mạnh = 0) | 2.116 file |
| Phân rã: PUBLIC / INTERNAL / CONFIDENTIAL / RESTRICTED | 1.917 / 84 / 15 / **100** |
| **Base rate PUBLIC** | **0,906** — DƯỚI ngưỡng 0,99 ⚠️ |
| β0 khởi tạo (chung) | `logit(0,906)` = 2,26 |

**Phát hiện quan trọng — lệch domain mạnh** (β0 riêng nhóm sạch):

| domain | base rate | β0 |
|---|---|---|
| finance_banking | 0,962 | +3,21 |
| insurance | 0,963 | +3,25 |
| healthcare | 0,922 | +2,46 |
| **hr** | **0,793** | **+1,34** |

Hai hệ quả:
1. **Không dùng 1 β0 chung** → phải fit intercept riêng theo domain (§4.5).
2. HR có ~100 file RESTRICTED nằm trong nhóm "sạch" — engine **mù hoàn toàn** với
   chúng (không match, không near-miss). Rule HR thiếu coverage → cần báo chủ sở
   hữu ruleset. Domain-intercept chỉ chỉnh β0, không sửa được blind spot này;
   recall thật đo ở Pha 5.

Vì base rate < 0,99, Pha 4 chạy với `PHA4_FORCE_FIT=1` — domain-intercept là cách
xử lý lệch đã biết, có kiểm soát.

### Biến đổi bão hòa φ(x) (§4.1)

Mọi feature ĐẾM được biến đổi trước khi vào model:
```
φ(x) = 1 − exp(−x / k)      k = phân vị 75 của feature đó trên train-B
```
Đây là **feature engineering** (biến đổi phi tuyến của INPUT), không phải phần
tuyến tính của model → không xung đột logistic regression phía sau. `φ(0) = 0`
nên file "sạch hoàn toàn" có `z = β0[domain]` = prior đúng như kỳ vọng.
Feature nhị phân (`doc_context_discount_applied`) KHÔNG áp φ.

---

## 6. Nhánh B — Near-miss logistic (`scripts/notebooks/pha4_fit.py`)

### Công thức = mô hình

```
z = β0[domain]
  + β1·φ(keyword_hit_no_match_primary_rules)
  + β2·φ(validator_fail_count)
  + β4·φ(proximity_reject_count)
  + β5·φ(negation_suppress + negation_downgrade)
  + β6·φ(level_gate_downgrade_count)
  + β7·doc_context_discount_applied           # 0/1
  + β8·φ(unstructured_numeric_density)

FileConfidence_B = sigmoid(z)      y = 1 ⇔ ground_truth_level == PUBLIC
```
Ước lượng β bằng **MLE** trên `train ∩ nhánh B` = 4.128 file (base rate 0,829),
`start_params` intercept từ Pha 3. Kỳ vọng mọi βᵢ (i ≥ 1) ≤ 0 (near-miss → giảm
log-odds PUBLIC).

### Quá trình soát feature (§4.4 + §4.3)

Vòng lặp: mỗi vòng **loại 1 feature sai dấu** (β > 0) trước, rồi **feature p > α**,
refit, lặp. Feature bị loại ⇒ β = 0 (không "giữ cho chắc").

| feature | vấn đề phát hiện | xử lý |
|---|---|---|
| `context_required_skip` (β3 gốc) | Sàn ~40 trên **mọi** file (đếm rule vô can). Fit ra β = **+24** (dương, khổng lồ) — đo verbosity, không phải near-miss. `require_keyword_within` chỉ 2 rule dùng → không có định nghĩa lại. | **BỎ HẲN** (`removed_by_design`). Cần chủ sở hữu thiết kế xác nhận sửa §4.1. |
| `keyword_hit_no_match_total` (β1 gốc) | Sàn ~26 (đếm cả secondary keyword, tổng occurrence). Fit ra β = **+5** (dương). | **Tinh chỉnh ở engine** → `keyword_hit_no_match_primary_rules` = số RULE có ≥1 **primary** keyword hit nhưng 0 match. Median 4 (thay vì 26), non-PUBLIC (4,5) > PUBLIC (3,8) → **fit ÂM đúng** (−0,98). |
| `validator_fail` (β2) | Chỉ **8/4.128** file nonzero. SE khổng lồ, p = 0,91. | **β = 0** — hạn chế CẤU TRÚC: khi engine chạy validator thì thường đã có match → file rơi branch A. KHÔNG phải fit sai. |
| `negation` (β5) | Chỉ **62/4.128** file. Fit ra **+1,49** (sai dấu). | **β = 0** — cùng lý do cấu trúc như β2. |

### Kết quả (SANITY_OK = True)

```
z = β0[domain]
  − 5,292 · φ(proximity_reject_count             ; k = 1,44)    p < 1e-4
  − 1,962 · φ(unstructured_numeric_density       ; k = 0,60)    p < 1e-4
  − 1,479 · doc_context_discount_applied                        p < 1e-4
  − 1,200 · φ(level_gate_downgrade_count         ; k = 1,00)    p < 1e-4
  − 0,981 · φ(keyword_hit_no_match_primary_rules ; k = 5,00)    p = 1e-4

FileConfidence_B = sigmoid(z)
```

| β0[domain] | giá trị | sigmoid(β0) |
|---|---|---|
| finance_banking | +3,843 | 0,979 |
| insurance | +3,206 | 0,961 |
| healthcare | +3,028 | 0,954 |
| hr | +2,214 | 0,902 |

| β = 0 | lý do |
|---|---|
| `b2_validator_fail`, `b5_negation` | hạn chế cấu trúc branch B (8 / 62 file) |
| `b3_context_required_skip` | bỏ theo thiết kế (đo verbosity) |

**Sanity §4.4:** mọi feature giữ lại **đúng dấu (β < 0) và significant (p < α)**.
Kỳ vọng thứ tự |βᵢ|: `β4 > β6 > β1 > β8 > β7`; thực tế `β4 > β8 > β7 > β6 > β1`.
Vài đảo thứ tự nhỏ (β6 yếu hơn β8/β7) → **advisory, chấp nhận** (đều đúng dấu +
significant). Không phải hard-stop (hard-stop chỉ khi: còn feature sai dấu, HOẶC
feature yếu β7 vượt feature mạnh nhất β4). Pseudo-R² = 0,21.

---

## 7. Nhánh A — Match-based logistic (`scripts/notebooks/pha4a_fit.py`)

### Từ công thức cộng-trừ (spec) → fit logistic, **target = "không rò lọt"**

Spec Nhánh A cho dạng cộng-trừ nhưng không cho hằng số → **fit logistic**.

**Target `y_A`** — đây là quyết định then chốt. Ban đầu dùng `y_A = (gt == pred)`
("verdict chính xác") nhưng cách này **phạt cả over-classification**: file engine
chấm CAO hơn thật (an toàn tuyệt đối — không rò lọt) bị điểm thấp oan (conf_A
trung bình 0,42 cho file PUBLIC nhánh A) → không vào Tier 1.

Đổi sang **`y_A = (gt_idx ≤ pred_idx)`** — "KHÔNG rò lọt". Over-classification =
1 (an toàn cho phễu); chỉ under-classification = 0. Đây là định nghĩa ĐÚNG cho
mục tiêu phễu (chống lộ dữ liệu, chi phí là thứ yếu), không phải "gaming".

```
z_A = γ0[domain]
    + γ1·base_score
    + γ2·φ(decisive_distinct_rules)
    + γ3·has_validator
    + γ4·risk                              # 1 − min P(gt ≤ pred | rule) §7.2
    + γ5·φ(level_gate_downgrade_count)      # near-miss: engine hạ 1 match → nghi under
    + γ6·φ(unstructured_numeric_hits)       # near-miss: dãy số trần không match → nghi bỏ sót PII

FileConfidence_A = sigmoid(z_A)
```
Fit trên `train ∩ branch_a_applicable` = **13.243 file** (y_A rate **0,939**;
under-classify 802). Kỳ vọng γ1,γ2,γ3 > 0 · γ4,γ5,γ6 < 0.

### §7.2 — precision từng rule (`rule_precision_train.json`, target-aware)

`risk` KHÔNG gán tay — `precision(rule) = P(gt_idx ≤ pred_idx | rule ∈ decisive)`
(Bayesian smoothed), đo trên **TRAIN**. FP-prone rules (health_001,
bank_account_001, credentials_001) dùng prior thấp hơn (0,70 vs 0,90).

### Quá trình soát feature (sign-check auto-drop)

| feature | γ fit đầy đủ | xử lý |
|---|---|---|
| `gA1_base_score` | +0,61 (p=0,11) → sau refit −0,45 | **LOẠI — sai dấu / không ý nghĩa.** Range hẹp. |
| `gA2_distinct_rules` | +0,89 (p=0,02) → sau refit −1,0 | **LOẠI — sai dấu** (collinear với `risk`). |
| `gA3_has_validator` | **−0,95** (p<1e-4) | **LOẠI — sai dấu.** |
| `gA5_level_gate_downgrade` | −0,68 (p=0,08) | **LOẠI — không ý nghĩa** (tín hiệu under-class quá yếu). |
| `gA4_risk` | **−9,73** (p<1e-4) | GIỮ — tín hiệu dominant. |
| `gA6_unstructured_numeric` | **−1,67** (p<1e-4) | GIỮ — feature near-miss under-class mới, có tín hiệu. |

### Kết quả (SANITY_OK = True, **ECE validation = 0,0051**)

```
z_A = γ0[domain]  −  9,733 · risk  −  1,665 · φ(unstructured_numeric_hits ; k)

FileConfidence_A = sigmoid(z_A)
```

| γ0[domain] | giá trị | sigmoid(γ0) |
|---|---|---|
| finance_banking | +5,04 | 0,994 |
| insurance | +3,96 | 0,981 |
| healthcare | +3,93 | 0,980 |
| hr | +3,83 | 0,979 |

`γ1, γ2, γ3, γ5 = 0` (loại). Mean `FileConfidence_A` tăng từ 0,79 → **0,91**.

> **Hạn chế**: tín hiệu under-classification trong telemetry rất yếu (chỉ
> `unstructured_numeric` sống sót; `level_gate_downgrade` p=0,08). ~6% file
> branch-A bị under-classify vẫn khó tách hoàn toàn → xem §8, §9.

---

## 8. Pha 5 — Hiệu chuẩn & threshold (`scripts/notebooks/pha5_calibrate.py`)

Chạy: `PHA5_PLATT=1 PHA5_RECALL_TARGET=0.90 python pha5_calibrate.py`
(reweight về phân bố production 70/20/5/5 BẬT — mỗi file `w = prior[gt] / freq_corpus[gt]`).

### §5.1 — ECE Nhánh B (validation, 10 bucket)

| | ECE | MCE |
|---|---|---|
| Model thô | 0,0508 | 0,288 |
| **+ Platt scaling** (a=0,959 b=0,121) | **0,0410** ✅ | 0,291 |

Model gần như đã calibrate sẵn (a ≈ 1, b ≈ 0,12). Các bucket 0,7–1,0 (683/885
file) khớp tốt (gap 0,02–0,04); các bucket thấp lệch nhiều nhưng ít mẫu.
Reliability diagram: `pha2out/pha5_reliability_B.png`. Hold-out ECE = 0,054.

### §5.2 — FileConfidence toàn bộ (validation)

B → công thức 4.2 (+ Platt) · A → `pha4a_model.json` (target `not_under`) · short →
`high_default` ≈ 0,96 · error → NGOÀI phễu. Mean confidence: nhánh A **0,91** (từ
0,79 sau retarget) · nhánh B 0,83.

### §5.3 — Nhóm FileConfidence ≥ ngưỡng (hold-out, reweight production)

| ngưỡng | % file | đúng | over (an toàn) | **under (rò lọt)** | leak-recall |
|---|---|---|---|---|---|
| ≥ 0,70 | 95,1% | 78,1% | 19,9% | **2,1%** | 0,27 |
| **≥ 0,80** | **90,5%** | 77,6% | 20,9% | **1,6%** | 0,47 |
| ≥ 0,85 | 81,8% | 75,7% | 23,0% | **1,2%** | 0,63 |
| ≥ 0,90 | 72,3% | 73,6% | 25,4% | **1,0%** | 0,73 |

**Tại conf > 0.8: 90,5% file** — **ĐẠT mục tiêu ~70%**. Nhóm đó: 77,6% engine
chấm đúng + 20,9% over-classify (an toàn) = **98,4% không rò lọt**, 1,6% rò lọt.

### §5.4 — Đường đánh đổi Tier1% ↔ recall (vẫn ⛔ MÂU THUẪN nhưng nhẹ hơn nhiều)

| t1 | Tier1% tối đa | miss recall | | (trước retarget A) |
|---|---|---|---|---|
| 0,80 | 90% | 0,41 | | (72% / 0,41) |
| 0,89 | 72% | 0,63 | | (45% / 0,67) |
| 0,92 | 59% | 0,81 | | (33% / 0,78) |
| **0,95** | **41%** | **0,94** ← recall target | | (14% / 0,95) |

Vẫn không có bộ nào vừa recall ≥ 0,90 vừa Tier1 ~70%. Nhưng `|Δngân sách|` nhỏ
nhất của bộ đạt recall giảm từ **1,005 → 0,589**. Tại **cùng 70% Tier1**,
miss-recall tăng từ **~0,41 → ~0,68**.

→ Vẫn là **tín hiệu §5.4** (engine under-classify không để lại dấu vết mạnh —
telemetry chỉ `unstructured_numeric` tách được). **KHÔNG ép threshold — báo chủ sở
hữu rule set** (bổ sung feature/tăng coverage cho under-classification).

### §5.5 — Hold-out (chạy 1 lần, bộ "ít tệ nhất" t1=0,95 t2=0,83 t3=0,68)

| chỉ số | hold-out | mục tiêu Pha 0 | |
|---|---|---|---|
| Tier1 (Regexing) | 39,2% | 70% | ✗ (từ 19%) |
| Tier2 (Presidio) | 48,6% | 20% | ✗ |
| Tier3 (LLM offline) | 7,7% | 5% | ≈ |
| Tier4 (AI online) | 4,4% | 5% | ✓ |
| miss thật recall | **0,945** | ≥ 0,90 | ✓ |
| ECE nhánh B (Platt) | 0,054 | ≤ 0,05 | ≈ |

ECE validation vs hold-out lệch 0,013 → nhất quán, không overfit.

### Kết luận Pha 5

- **Calibration ĐẠT** — ECE nhánh B 0,04 (sau Platt), nhánh A **0,005** — `sigmoid(z)` đáng tin.
- **Số lượng file @ conf > 0.8 ĐẠT** — 90,5% (mục tiêu ~70%). Nhóm đó **98,4% không rò lọt**.
- **Recall trên nhóm rò lọt** tại conf > 0.8 = 0,41–0,47 (dưới target 0,90). Đây
  là giới hạn engine (under-classify không để lại tín hiệu) — **§5.4, báo chủ sở
  hữu ruleset**, KHÔNG ép threshold.
- Retarget Nhánh A (`not_under`) cải thiện đáng kể tradeoff (recall @ 70% Tier1:
  0,41 → 0,68) nhưng không xóa được mâu thuẫn gốc.

---

## 9. Hạn chế & việc cần làm tiếp

| # | Hạn chế | Ảnh hưởng | Đề xuất |
|---|---|---|---|
| 1 | **b2/b5 (Nhánh B) = 0** — hiếm trong branch B | Mất 2 feature §4.4 kỳ vọng mạnh nhất | Mở rộng corpus có nhiều ca "validator_fail / negation là tín hiệu DUY NHẤT" |
| 2 | **b3 (Nhánh B) bỏ theo thiết kế** | 1 feature §4.1 không dùng | Chủ sở hữu thiết kế xác nhận sửa bảng §4.1 |
| 3 | **`risk` (Nhánh A) đo trên chính train** → in-sample leak nhẹ vào γ4 (−9,7) | γ4 có thể hơi mạnh | Validation ECE 0,005 xác nhận vẫn calibrate. Chặt hơn: k-fold cross-fitting cho feature precision |
| 4 | **Under-classification (Nhánh A, ~6% branch A) khó bắt** — telemetry chỉ `unstructured_numeric` tách được; `level_gate_downgrade` không đủ ý nghĩa (p=0,08) | Tại conf > 0.8, leak-recall chỉ 0,41–0,47 | **§5.4 — báo chủ sở hữu ruleset**: bổ sung feature engine cho under-class (VD "escalation keyword gần match nhưng không escalate", "compound rule gần thỏa") + tăng coverage |
| 5 | **HR domain: ~20% file "sạch" thực ra nhạy cảm** | Engine mù hoàn toàn (rule HR thiếu coverage) | Báo chủ sở hữu ruleset. Domain-intercept KHÔNG sửa được blind spot |
| 6 | **Ngân sách phễu 70/20/5/5 chưa khớp** — retarget A cải thiện (Tier1 19%→39% @ recall 0,94) nhưng vẫn ✗ | Threshold chưa chốt được | (a) giảm FP near-miss ruleset; (b) chấp nhận Tier1 thấp hơn; (c) chốt `RECALL_TARGET` với bên phê duyệt |
| 6b | **Hệ quả `not_under` Nhánh A**: file over-classify vào Tier 1 giữ nhãn over-classify | Phân bố đầu ra lệch 70/20/5/5 | Quyết định sản phẩm — ngoài phạm vi FileConfidence |
| 7 | **Pha 3 gate không đạt** (base rate 0,906 < 0,99) | Chạy `FORCE_FIT` | Domain-intercept là xử lý đã biết; nếu muốn 0,99 thì cần bổ sung feature near-miss (Pha 1) |
| 8 | **`threshold_min_length` / `threshold_error` chưa chốt** | Route §4.3 dùng giá trị sơ bộ (200 / 0,30) | Mọi ingredient xuất riêng → tái tính không cần scan lại |

---

## 10. Truy vết / versioning

| Model | File | Nội dung |
|---|---|---|
| Nhánh B | `pha2out/pha4_model.json` + `models/pha4_model_<git>_<ts>.json` | β0[domain], β, p-value, φ k, feature bị loại + lý do, `sanity_ok`, git HEAD + sha256 `rules/*.yaml` |
| Nhánh A | `pha2out/pha4a_model.json` + `models/pha4a_model_<git>_<ts>.json` | γ0[domain], γ, p-value, `dropped_wrong_sign`, ECE validation, git HEAD |
| §7.2 | `pha2out/rule_precision_train.json` | precision 44 rule, đo trên TRAIN |
| Pha 5 | `pha2out/pha5_result.json` + `pha5_report.md` + `pha5_reliability_B.png` | threshold, ECE, phễu hold-out |

Mọi model nhúng git HEAD + hash `rules/*.yaml`. **Bất kỳ commit nào sau `4c697c7`
chạm `rules/` hoặc `internal/engine|extractor` theo cách ĐỔI classification → phải
scan lại Pha 2 và fit lại** (freeze doc mục 1).

---

## Phụ lục — Bản đồ file/script

| Bước | Script / file | Đầu ra |
|---|---|---|
| Pha 1 | `internal/engine/telemetry.go`, `classifier.go`, `regex.go` | `FileScanTelemetry` |
| — | `internal/output/telemetry.go`, `cmd/dlp/root.go` `--telemetry-log` | JSONL |
| Pha 2 | `scripts/pha2_collect.go` | `pha2out/features.{jsonl,csv}` + `collect_report.md` |
| Pha 2.3 | `scripts/pha2_split.go` | `features_split.jsonl` + `split_report.md` |
| Pha 3 | `scripts/pha3_base_rate.go` | `pha3_base_rate.{md,json}` |
| Pha 4 (B) | `scripts/notebooks/pha4_fit.py` (`.ipynb`) | `pha4_model.json` + `pha4_fit_report.md` |
| Pha 4A (A) | `scripts/notebooks/pha4a_fit.py` (`.ipynb`) | `pha4a_model.json` + `pha4a_fit_report.md` + `rule_precision_train.json` |
| Pha 5 | `scripts/notebooks/pha5_calibrate.py` (`.ipynb`) | `pha5_result.json` + `pha5_report.md` + `pha5_reliability_B.png` |
| Môi trường | `scripts/notebooks/requirements.txt` + `README.md` | statsmodels / pandas |

Lệnh chạy lại toàn bộ: xem `scripts/notebooks/README.md`.
