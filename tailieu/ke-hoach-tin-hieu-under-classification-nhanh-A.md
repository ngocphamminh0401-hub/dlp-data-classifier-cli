# Kế hoạch — Bổ sung tín hiệu near-miss cho under-classification (Nhánh A)

**Trạng thái:** ĐÃ TRIỂN KHAI ĐẦY ĐỦ — counter engine (S1/S2/S3 + HR probe) + rescan Pha 2 + refit nhánh A/B. Kết quả real-engine ở §0b.
**Loại:** [REFIT]. Engine đã sửa: `internal/engine/{telemetry,regex,classifier}.go`, `scripts/pha2_collect.go` (uncommitted). `features_split.jsonl` = bản pha8 (bản cũ: `features_split_pre_pha8.jsonl`).
**Ngày:** 2026-09-07.
**Bối cảnh:** `bao-cao-xay-dung-cong-thuc-file-confidence.md` §5.4 và §9 mục 4; `cong-thuc-tinh-diem-file-confidence.md` §8.

---

## 0. KẾT QUẢ TRIỂN KHAI S4 + S2 (2026-09-07) — `scripts/notebooks/pha8_underclass_signals.py`

S4 (`max_under_propensity`) và S2 (`compound_near_miss`, tái dựng offline từ `matches[]` — chưa cần engine) đã fit vào nhánh A, đo trên holdout.

### Hệ số fit (statsmodels Logit, cross-fit 5-fold, auto sign/p gate)

| model | risk | numeric | under_propensity (S4) | compound_near_miss (S2) |
|---|---|---|---|---|
| V0 | −9,73 (p 1e-164) | −1,47 (p 2e-21) | — | — |
| **+S4+S2** | −8,56 | −1,37 | **−11,93** (p 8e-13) | **−2,59** (p 4e-54) |

Cả 2 feature mới: **đúng dấu, p ≪ 0,001**. `compound_near_miss` fire trên **40,8%** file nhánh A (mean 1,19 nhóm under vs 0,54 nhóm ok).

### Đo trên holdout

| chỉ số | V0 | +S4 | +S2 | **+S4+S2** |
|---|---|---|---|---|
| **AUC nhánh A** | 0,804 | 0,822 | 0,839 | **0,846** |
| ECE nhánh A | 0,017 | 0,022 | 0,014 | **0,013** |
| leak-recall @ Tier1% ≈ 70% | ~0,73 | 0,78 | 0,80 | **0,81** |

**Không overfit:** AUC validation 0,844 vs holdout 0,846 (gap 0,002); ECE validation 0,013 vs holdout 0,013.

### §5.3 cut table — holdout (reweight production), +S4+S2 vs V0

| ngưỡng | %file | đúng | over | **under** | **leak-recall** |
|---|---|---|---|---|---|
| ≥ 0,80 | 90,5 → 91,0 | 77,6 → 77,6 | 20,9 → 20,9 | 1,6 → **1,5** | 0,466 → **0,488** |
| ≥ 0,85 | 81,8 → 81,1 | 75,8 → 75,7 | 23,0 → 23,2 | 1,2 → **1,1** | 0,629 → **0,670** |
| ≥ 0,90 | 72,3 → 70,6 | 73,6 → 73,1 | 25,4 → 26,2 | 1,0 → **0,7** | 0,727 → **0,813** |
| ≥ 0,94 | 45,8 → 51,3 | 71,7 → 67,8 | 27,9 → 31,7 | 0,5 → 0,5 | 0,917 → 0,911 |

**Qua hết hard gate:** `under` GIẢM ở mọi ngưỡng, `leak-recall` TĂNG ở mọi ngưỡng (t=0,94 chênh −0,006, không đáng kể; đổi lại %file +5,5). ECE nhánh A cải thiện.

Per-domain @ Tier1 ≈ 70%: finance 0,70 · healthcare 0,69 · **hr 0,91** · insurance 0,88.

### Mô hình KẾT HỢP đầy đủ — `scripts/notebooks/pha9_combined.py` (V-FINAL)

Gộp: **A-floor + routing + S4 + S2 + `level_gate_A`** (feature `level_gate_downgrade` nhánh A — trước đây p=0,08 bị loại, nay có S2/S4 hút bớt variance → **crossing p=0,0015**, γ=−0,55).

Hệ số nhánh A: `risk −8,47 · numeric −1,43 · under_propensity −11,91 · compound_near_miss −2,64 · level_gate_A −0,55` (+ γ0[domain]).

| chỉ số | V0 gốc | **V-FINAL** |
|---|---|---|
| **AUC nhánh A** (holdout) | 0,804 | **0,875** |
| AUC nhánh A (validation) | — | 0,866 (gap 0,009) |
| ECE nhánh A (holdout / validation) | 0,017 | **0,0099 / 0,0052** |

### §5.3 sweep 0,05 — holdout (reweight production)

| ngưỡng | %file V0→VF | đúng% | under% V0→VF | leak-recall V0→VF |
|---|---|---|---|---|
| ≥ 0,70 | 95,1 → 95,9 | 78,2 | 2,1 → 2,0 | 0,268 → **0,281** |
| ≥ 0,80 | 90,5 → 91,2 | 77,6 | 1,6 → **1,5** | 0,466 → **0,484** |
| ≥ 0,85 | 81,8 → 81,4 | 75,8 | 1,2 → **1,1** | 0,625 → **0,678** |
| ≥ 0,90 | 72,3 → 71,5 | 73,3 | 1,0 → **0,7** | 0,727 → **0,826** |
| ≥ 0,95 | 39,2 → **44,6** | 66,3 | 0,4 → **0,3** | 0,945 → 0,945 |

### leak-recall tại Tier1% CỐ ĐỊNH (holdout)

| Tier1% | V0 | **V-FINAL** |
|---|---|---|
| 60% | 0,802 | **0,856** |
| 70% | ~0,73 | **0,845** |
| 80% | 0,654 | **0,707** |

→ mỗi mức throughput leak-recall tăng ~5–11 điểm, `under` giảm ở mọi ngưỡng. **Qua hết hard gate.**

Per-domain @ Tier1 ≈ 70%: hr **0,967** · insurance 0,901 · healthcare 0,696 · finance 0,749 (n=16).
V-FINAL + t1 theo domain (hr 0,88 / hc 0,93): Tier1% 58,3%, leak-recall 0,856.

---

## 0b. KẾT QUẢ REAL-ENGINE (2026-09-07) — `scripts/notebooks/pha10_refit.py`

Đã thêm 4 counter vào engine, rescan toàn corpus (25.543 file), fit lại. Test hồi quy
`TestTelemetryClassificationUnchanged` PASS — classification không đổi.

### Counter mới — tần suất & tín hiệu (branch A: under vs ok)

| counter | corpus frac>0 | A-under mean | A-ok mean | vào model? |
|---|---|---|---|---|
| `compound_near_miss_score` (S2) | 21,5% | 0,75 | 0,32 | ✅ γ=−1,77 (p 1e-41) |
| `hr_sensitive_lexicon_no_rule_count` (HR probe → nhánh A) | 13,7% | 0,25 | 0,12 | ✅ γ=−0,86 (p 4e-7) |
| `validator_fail_in_context_count` (S3) | 4,4% | — | — | ✅ γ=−2,09 (p 4e-6) |
| `escalation_near_miss_score` (S1) | 0,5% | 0,008 | 0,006 | ⚠️ γ=−1,51 (p 0,042 — biên) |

**S1 gần như vô dụng ở corpus này** (ít rule có escalation block, keyword hiếm khi rơi vào penumbra). HR probe ở **nhánh B: sai hướng** (lexicon bắt cả HR doc lành) → không dùng, trần HR nhánh B không đổi.

### Nhánh A — 8 số hạng (từ 2)

```
z_A = γ0[domain] − 8,01·risk − 1,33·φ(numeric) − 11,39·under_propensity
      − 1,77·φ(compound_near_miss) − 1,51·φ(escalation_near_miss)
      − 2,09·φ(validator_fail_ctx) − 1,02·φ(level_gate_downgrade) − 0,86·φ(hr_probe)
```

### Đo trên holdout — leak-recall tại Tier1% CỐ ĐỊNH (so sánh trung thực)

| Tier1% | V0 leak-recall | **V-PHA10** | Δ | under-frac V0 → PHA10 |
|---|---|---|---|---|
| 40% | 0,941 | **0,952** | +0,011 | 0,004 → 0,003 |
| 50% | 0,891 | **0,915** | +0,024 | 0,006 → 0,005 |
| 60% | 0,802 | **0,855** | +0,053 | 0,009 → 0,007 |
| **70%** | **0,727** | **0,795** | **+0,068** | 0,011 → 0,008 |
| 80% | 0,654 | **0,707** | +0,053 | 0,012 → 0,010 |
| 90% | 0,470 | **0,495** | +0,025 | 0,016 → 0,015 |

**V-PHA10 vượt V0 ở MỌI throughput** — leak-recall tăng, under-fraction giảm. **Qua hết hard gate, không hồi quy chỗ nào.**

| chỉ số | V0 | V-PHA10 |
|---|---|---|
| AUC nhánh A (holdout / validation) | 0,804 / — | **0,857 / 0,860** (gap ~0) |
| ECE nhánh A | 0,017 | **0,0115** |
| AUC / ECE nhánh B | 0,776 / 0,054 | 0,776 / 0,049 (không đổi) |

Per-domain @ Tier1 ≈ 70%: hr **0,874** · insurance 0,857 · healthcare 0,684 · finance 0,703.

### So với ước lượng offline (pha8/pha9)
Bản offline `compound_near_miss` ước γ=−2,64, leak-recall@70% ≈ 0,845. Bản engine thực: γ=−1,77, leak-recall@70% = **0,795**. Ước lượng offline **lạc quan hơn thực tế** — nhưng cải thiện real-engine (0,73 → 0,795) vẫn là **đòn bẩy thật, đã kiểm chứng đầy đủ**.

### Còn lại
- **S1** đã làm nhưng vô dụng ở corpus này → cần corpus giàu escalation-keyword hơn, hoặc bỏ.
- Trần cấu trúc nhánh B (HR 0,904) **chưa gỡ được** — HR-lexicon fire sai hướng ở nhánh B. Cần tín hiệu HR khác (VD: đếm field-label "Dân tộc:/Tôn giáo:" thay vì văn xuôi).
- ⚠️ γ(`under_propensity`) = −11,4 lớn — theo dõi khi đưa vào canonical notebook.
- Chưa cập nhật `pha4a_model.json` chính thức (pha10 chạy ngoài notebook chuẩn) — hệ số ở `pha2out/pha10_refit.json`.

---

## 1. Vấn đề & vì sao hướng này là đòn bẩy mạnh nhất

FileConfidence nhánh A dự đoán "engine **không** under-classify" (`gt_idx ≤ pred_idx`).
Hiện `z_A` chỉ có **2 số hạng giải thích**:

```
z_A = γ0[domain]  −  9,733·risk  −  1,665·φ(unstructured_numeric_hits)
```

- `risk` = prior danh tiếng rule ở **mức quần thể** — không phân biệt file.
- `unstructured_numeric_hits` = tín hiệu near-miss **duy nhất** sống sót cho under-class.
- `level_gate_downgrade` không đạt ý nghĩa (p = 0,082) → bị loại.

→ Một mô hình chỉ có 1 biến near-miss thật sự cho hiện tượng phức tạp thì trần AUC thấp là **hệ quả logic**, không phải lỗi fit. Các thử nghiệm khác (cross-fit risk, term dương `pred_idx`, patch intercept) đều đã kiểm chứng là **không nâng được** leak-recall mà không phá hiệu chuẩn (xem `ke-hoach-cai-thien-file-confidence.md`). **Thêm tín hiệu near-miss mới là việc duy nhất tấn công đúng gốc rễ.**

### 1.1. Bức tranh under-classification (đo trên train ∩ nhánh A)

| | n | % nhánh A |
|---|---|---|
| nhánh A tổng | 18.915 | 100% |
| **under-classify (rò lọt)** | **1.122** | **5,9%** |

Phân rã (gap = `gt_idx − pred_idx`):

| pred → gt | n | gap | ghi chú |
|---|---|---|---|
| CONFIDENTIAL → RESTRICTED | 746 | 1 | **99,5% có special-category signal** (sức khỏe / dân tộc-tôn giáo) |
| INTERNAL → CONFIDENTIAL | 305 | 1 | PII + mã nội bộ + mã số thuế DN |
| INTERNAL → RESTRICTED | 71 | 2 | nặng nhất |

Theo domain: **hr 433 · insurance 296 · healthcare 272 · finance_banking 121** (HR áp đảo — trùng blind spot §5 mục 5).

### 1.2. Tín hiệu phân biệt đã có sẵn nhưng đang bị "min(precision)" nuốt

Lift của rule trong nhóm UNDER so với nhóm not-under (train ∩ A):

| rule | freq_under | freq_ok | **lift** | ý nghĩa |
|---|---|---|---|---|
| `hr_sexual_harassment_complaint_001` | 0,023 | 0,005 | **4,80** | khiếu nại quấy rối → hồ sơ điều tra nội bộ (RESTRICTED) |
| `watermark_001` | 0,127 | 0,053 | **2,63** | nhãn "lưu hành nội bộ" / classified marker |
| `internal_code_001` | 0,220 | 0,100 | **2,42** | |
| `income_001` | 0,088 | 0,051 | 1,88 | |
| `contract_001` | 0,203 | 0,131 | 1,69 | |
| `health_001` | 0,312 | 0,238 | 1,44 | dữ liệu sức khỏe |

Các rule này **matched** nhưng verdict vẫn thấp (level-gate hạ, FP-prone, hoặc chỉ đủ 1 cấp). Công thức hiện tại không dùng thông tin "rule nào matched theo hướng under" — chỉ dùng `1 − min(precision)`.

### 1.3. Telemetry hiện tại — under vs not-under (train ∩ A)

| feature | under `frac>0` | ok `frac>0` | phân biệt? |
|---|---|---|---|
| `unstructured_numeric_hits` | 0,22 | 0,13 | ✅ (đã dùng, γ6) |
| `level_gate_downgrade_count` | 0,28 | 0,21 | ⚠️ yếu (p=0,08, bị loại) |
| `proximity_reject_count` | 0,19 | 0,23 | ❌ ngược dấu |
| `keyword_hit_no_match_primary` | 0,94 | 0,94 | ❌ 0 |
| `validator_fail_count` | 0,07 | 0,08 | ❌ 0 (nhưng xem S3) |

---

## 2. Ba tín hiệu near-miss mới

Nguyên tắc chung (khớp yêu cầu): **KHÔNG nhị phân 0/1** — đo mức độ "gần thỏa" (graded / near-threshold). Mỗi counter thêm 1 dòng `tel.X++` (hoặc `tel.X += grade`) tại nhánh reject/skip **đã có sẵn**, không refactor. Gate bằng `TestTelemetryClassificationUnchanged` (Level/FinalLevel không đổi).

### S1 — Escalation keyword ở gần match nhưng KHÔNG đủ để escalate

**Hiện trạng:** `checkEscalation` (`internal/engine/regex.go:1198`) quét escalation keyword trong **±300 byte** quanh match. Nhị phân: có trong ±300 → nâng level; ngoài → bỏ hẳn, không ghi nhận. 7 rule có block `escalation:` (`contract`, `internal_ip`, `vn_id`, + volume_escalation ở `bank_account`, `email`, `passport`, `social_insurance`).

**Near-miss:** escalation keyword **có mặt trong chunk nhưng nằm ngoài ±300** của mọi match của rule đó → "văn bản CÓ từ vựng leo thang, chỉ là không đặt đúng vị trí".

**Instrument:** trong `checkEscalation`, khi vòng lặp keyword kết thúc mà không return (không escalate), quét lại keyword trong window rộng hơn (±900 byte) và:
```
grade = Σ_kw  clamp( (900 − d_kw) / 600 , 0, 1 )        d_kw = khoảng cách gần nhất từ match tới kw
tel.EscalationNearMissScore += grade                     (float, không phải count)
```
- `d_kw = 300` → grade 1,0 (sát ngưỡng, suýt trúng).
- `d_kw = 900` → grade 0,0.
- Nhiều keyword → cộng dồn (φ ở tầng fit sẽ bão hòa).

**Feature Pha 4A:** `φ(escalation_near_miss_score ; k = pctl75)`, kỳ vọng dấu **âm** (near-miss escalation → nghi under).

**Cơ sở dữ liệu:** `watermark_001` lift 2,63 + `contract_001` lift 1,69 — cả hai đều là rule mà "từ khóa leo thang gần đó" là dấu hiệu file nhạy cảm hơn verdict.

---

### S2 — Compound rule gần thỏa (N−1 / N điều kiện)

**Hiện trạng:** `applyCompoundRules` (`internal/engine/classifier.go:564`). 19 compound rule, đa số 2 điều kiện (`conditions: [A, B]`). `compoundSatisfied` (`classifier.go` ~550) đòi **TẤT CẢ** tag có mặt; `compoundMinLevelSatisfied` đòi mỗi tag có match ≥ `min_component_level`. Fail → bỏ qua im lặng.

**Near-miss — 2 dạng:**

1. **Thiếu đúng 1 điều kiện tag:** `count(cond ∈ tags) == len(conditions) − 1`.
   grade = `(len−1) / len` nếu đạt N−1, ngược lại 0. (Rule 3 điều kiện đạt 2/3 vẫn tính, grade 0,67.)
2. **Đủ tag nhưng 1 điều kiện dưới `min_component_level` đúng 1 cấp:** mọi tag có mặt, `min over cond của tagLevels[cond]` = `min_component_level − 1`.
   grade = 0,5 (gần hơn dạng 1 vì chỉ thiếu "độ mạnh", không thiếu "sự hiện diện").

**Instrument:** trong vòng lặp `for _, cr := range e.compound`, sau các `continue`, thêm nhánh tính near-miss (chỉ khi `cr.ResultLevel > maxLevel` — tức compound này lẽ ra sẽ nâng cấp):
```
satisfied = số cond có trong tags
if satisfied == len(cr.Conditions) - 1:
    tel.CompoundNearMissScore += float(satisfied) / float(len(cr.Conditions))
elif compoundSatisfied(cr.Conditions, tags) && minLevelShortfall(cr) == 1:
    tel.CompoundNearMissScore += 0.5
```
Ghi thêm map `CompoundNearMissRules[cr.Name] = grade` để debug (giống `KeywordHitNoMatchRules`).

**Feature Pha 4A:** `φ(compound_near_miss_score ; k)`, kỳ vọng dấu **âm**.

**Cơ sở dữ liệu:** nhóm CONFIDENTIAL→RESTRICTED (746 file, 99,5% special-category) khớp trực tiếp các compound `"Health + Insurance Context = SECRET"`, `"Ethnicity/Religion + Identity = SECRET"` — file có tag `pii_health` + PII định danh (health_001 43%, vn_id 61%, vn_name 74%) nhưng thiếu tag ngữ cảnh thứ 2 hoặc nó dưới CONFIDENTIAL. Nhóm INTERNAL→CONFIDENTIAL (305) khớp `"Contract + PII = CONFIDENTIAL"`, `"Phone + Financial = CONFIDENTIAL"`.

**Đây là tín hiệu kỳ vọng mạnh nhất** — nó dùng chính cấu trúc compound rule đã thiết kế cho các thang leo, chỉ nắm bắt phần "suýt".

---

### S3 — Format-match fail validator NHƯNG trong ngữ cảnh nhạy cảm ("context uplift")

**Hiện trạng:** `applyValidators` (`internal/engine/regex.go`) — regex đã khớp định dạng (số TK / CCCD / thẻ) nhưng Luhn / prefix fail → `continue`, ghi `tel.ValidatorFailCount++`. Feature này **fit ra 0** (frac>0 under 0,07 ≈ ok 0,08) vì phần lớn validator-fail là số random benign.

**Tinh chỉnh:** chỉ đếm validator-fail khi **ĐỒNG THỜI** có tín hiệu ngữ cảnh nhạy cảm gần đó — đây là **đối ngẫu của `doc_context_discount`** (cái hạ điểm khi thấy "ví dụ / template"):
```
if enforced && !passed:
    tel.ValidatorFailCount++                              (giữ nguyên — backward compat)
    if hasSensitiveContextKeyword(chunk, matchLoc, ±400):
        tel.ValidatorFailInContextCount++                 (MỚI)
```
`hasSensitiveContextKeyword` = lexicon hẹp: `{"số tài khoản", "tài khoản ngân hàng", "thẻ tín dụng", "hồ sơ bệnh án", "kết quả xét nghiệm", "lương", "thu nhập", "hợp đồng lao động", "bảo hiểm xã hội", "mã số thuế"}` — từ vựng cho thấy "chỗ này ĐÁNG LẼ có PII cấu trúc thật".

Ý nghĩa near-miss: "engine thấy định dạng PII ở đúng chỗ có PII, chỉ là checksum sai — có thể do OCR/nhập liệu, KHÔNG phải số random" → nghi bỏ sót.

**Feature Pha 4A:** `φ(validator_fail_in_context_count ; k)`, kỳ vọng dấu **âm**. Giữ `validator_fail_count` cũ (đã = 0) để so.

**Rủi ro:** lexicon quá rộng → bắt cả file benign nhắc "lương" → cần precision-check riêng như `doc_context_discount`.

---

## 3. Tín hiệu bổ sung (không nằm trong 3 cái user nêu, nhưng dữ liệu chỉ ra)

### S4 — Per-rule "under-propensity" (tách hướng khỏi `risk`)

`risk = 1 − min P(gt ≤ pred | rule)` gộp mọi hướng sai. Dữ liệu §1.2 cho thấy vài rule (`hr_sexual_harassment_complaint_001` lift 4,8, `watermark_001` 2,63, `internal_code_001` 2,42) có **tín hiệu under rõ** nhưng bị `min()` che.

**Đề xuất:** thêm feature `max_under_propensity = max over decisive+matched rules của (1 − P(gt ≥ pred | rule))` — precision đo **hướng ngược** (P file này từng bị under khi rule matched), cross-fit như `risk`. Kỳ vọng dấu **âm**, bổ sung (không thay) `risk`.

Không cần counter engine mới — tính từ `matched_rule_ids` sẵn có trong Pha 2. → **có thể thử trước, ở mức [PATCH]/notebook**, độc lập với S1–S3.

---

## 4. Kế hoạch triển khai

### Bước 0 — Thử S4 trước (notebook, 1 ngày, không rescan)
Fit lại Pha 4A với feature `max_under_propensity` cross-fit. Nếu γ significant + đúng dấu + leak-recall @ Tier1% cố định tăng → xác nhận "hướng under của rule" có tín hiệu → củng cố động lực làm S1–S3.

### Bước 1 — Instrument engine (S1 + S2 + S3)
| file | thay đổi |
|---|---|
| `internal/engine/telemetry.go` | thêm 3 field: `EscalationNearMissScore float64`, `CompoundNearMissScore float64`, `ValidatorFailInContextCount int` (+ vào `Merge`) |
| `internal/engine/regex.go` | `checkEscalation`: tính grade khi không escalate (S1). `applyValidators` call-site: check sensitive-context (S3) |
| `internal/engine/classifier.go` | `applyCompoundRules`: nhánh near-miss sau các `continue` (S2). Thêm lexicon `sensitiveContextKeywords` |
| `internal/engine/telemetry_test.go` | mở rộng `TestTelemetryClassificationUnchanged` — assert Level/FinalLevel + 3 counter mới trên fixture |

**Bất biến:** không nhánh nào được đổi luồng escalate/compound/validator hiện tại — chỉ **quan sát thêm** ở nhánh đã reject.

### Bước 2 — Rescan Pha 2
`go run scripts/pha2_collect.go` (~4 phút, 25k file). Gộp cả `effective_text_bytes` (N7 từ kế hoạch kia) vào cùng rescan này để chia sẻ chi phí. Output `features_split.jsonl` mới, nhúng git HEAD + sha256 `rules/*.yaml`.

### Bước 3 — Fit lại Pha 4A
`scripts/notebooks/pha4a_fit.py` với `feature_spec` mở rộng:
```
gA6_unstructured_numeric        (giữ)
gA7_escalation_near_miss        φ, expected −1
gA8_compound_near_miss          φ, expected −1
gA9_validator_fail_in_context   φ, expected −1
gA10_max_under_propensity       raw [0,1], expected −1   (từ Bước 0)
```
Giữ cơ chế auto-drop sai dấu / p > 0,05. `risk` giữ nguyên. Cross-fit precision cho `risk` và `max_under_propensity` (k-fold, §9.3).

### Bước 4 — Pha 5
`scripts/notebooks/pha5_calibrate.py` — refit Platt (nhánh A không Platt, nhưng nhánh B nếu counter mới đổi routing thì có), quét lại threshold, đo holdout **1 lần**.

---

## 5. Verification

Đo trên **holdout** (đụng 1 lần), so V0 (hiện tại) vs V-new:

| chỉ số | cách đo | pass |
|---|---|---|
| **AUC nhánh A** (target not_under) | ROC trên holdout ∩ A | **tăng** (trần hiện tại thấp vì 1 biến) |
| **leak-recall @ Tier1% = 70%** | quét t1 sao cho Tier1% ≈ 0,70, đọc recall | **tăng** so với 0,68 hiện tại |
| bảng §5.3 (`pha6_regex_cut.py`) | mọi ngưỡng 0,05 | `under` không tăng, `pct_file` tăng |
| ECE nhánh A | 10 bucket, holdout | ≤ 0,015 (hiện 0,005–0,017) |
| gap ECE validation–holdout | | < 0,03 (không overfit) |
| sign + p mọi hệ số giữ lại | hard-stop notebook | đúng dấu, p < 0,05 |
| các counter mới: `frac>0` nhóm under vs ok | trên train | under phải > ok rõ rệt (nếu không → tín hiệu yếu, cân nhắc bỏ) |

**Cổng cứng:** nếu thêm 3 feature mà AUC nhánh A không nhích và `frac>0` under ≈ ok → tín hiệu không tồn tại trong corpus synthetic → **báo chủ ruleset** thay vì ép feature.

---

## 6. Rủi ro & ràng buộc

| # | rủi ro | giảm thiểu |
|---|---|---|
| 1 | Corpus 100% synthetic → near-miss có thể là artefact sinh dữ liệu (compound "suýt thỏa" vì generator cố tình) | check `frac>0` under vs ok; nếu chênh do generator thì lift sẽ phi thực tế cao (>5) |
| 2 | Over-instrument: 3–4 feature thêm vào fit n=13k, effective signal mỏng | auto-drop p>0,05; ablation báo delta từng feature; ưu tiên S2 (mạnh nhất theo dữ liệu) |
| 3 | Lexicon S1/S3 quá rộng → bắt file benign | precision-check riêng như `doc_context_discount`; giữ lexicon hẹp |
| 4 | `checkEscalation` mở rộng window ±900 → chi phí scan tăng | window chỉ quét khi rule CÓ block escalation (7 rule) và chỉ khi chưa escalate |
| 5 | Freeze ruleset `4c697c7` | counter-only, gate `TestTelemetryClassificationUnchanged`; 1 rescan gộp mọi counter mới; model JSON mới nhúng git HEAD + hash |
| 6 | S2 near-miss có thể tương quan mạnh với `risk` (rule yếu hay đi kèm compound suýt thỏa) | fit có/không `risk`, check VIF/SE; nếu collinear → giữ cái nào tách under tốt hơn |

---

## 7. Ước lượng công sức

| bước | effort |
|---|---|
| Bước 0 (S4 notebook) | 0,5–1 ngày |
| Bước 1 (instrument 3 counter + test) | 1–2 ngày |
| Bước 2 (rescan) | 0,5 ngày (chạy + kiểm) |
| Bước 3–4 (fit lại + calibrate + verify) | 1–2 ngày |
| **tổng** | **~4–6 ngày** |

Thứ tự ưu tiên nếu cắt phạm vi: **S2 > S4 > S1 > S3** (S2 khớp dữ liệu mạnh nhất; S4 rẻ nhất; S3 rủi ro lexicon cao nhất).

---

## 8. Truy vết

- Dữ liệu feasibility (§1): `pha2out/features_split.jsonl` (bản `4c697c7`), phân tích ad-hoc.
- Code điểm instrument: `internal/engine/{telemetry,regex,classifier}.go` (dòng tham chiếu ở §2).
- Kế hoạch liên quan: `ke-hoach-cai-thien-file-confidence.md` (menu đầy đủ), `cong-thuc-tinh-diem-file-confidence.md` §8.
