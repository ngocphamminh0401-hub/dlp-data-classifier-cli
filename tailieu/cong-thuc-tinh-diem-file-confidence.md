# Công thức tính điểm FileConfidence

**Phiên bản:** V-PHA10 — đã áp dụng near-miss under-classification (S1/S2/S3 + HR probe) + A-floor + routing + refit.
**Ngày:** 2026-09-07.
**Hệ số:** `pha2out/pha10_refit.json` (V-PHA10) · `pha2out/pha4_model.json` / `pha4a_model.json` (bản gốc V0).
**Engine:** commit `4c697c7` + 4 counter Pha 8 (`internal/engine/{telemetry,regex,classifier}.go` — uncommitted). `TestTelemetryClassificationUnchanged` PASS.
**Dữ liệu fit:** `pha2out/features_split.jsonl` (bản pha8; bản cũ `features_split_pre_pha8.jsonl`).

---

## 1. Vai trò

`FileConfidence ∈ [0,1]` là **lớp prior** đặt TRƯỚC phễu phân loại 4 tầng. Điểm = "mức tự tin verdict rẻ tiền của engine (chỉ regex) là đủ tin cậy".

| Tầng | Công cụ | Điều kiện |
|---|---|---|
| 1 Regexing | rule engine | `FileConfidence ≥ t1` |
| 2 Presidio | + NER | `t2 ≤ FileConfidence < t1` |
| 3 LLM offline | + LLM | `t3 ≤ FileConfidence < t2` |
| 4 AI online | + AI online | `FileConfidence < t3` |

Ngưỡng: **t1 = 0,94 · t2 = 0,82 · t3 = 0,74** (có thể dùng t1 riêng theo domain — xem §8).

---

## 2. Khung toán chung — logistic regression

```
z = (tổ hợp tuyến tính các tín hiệu)        z = log-odds ∈ (−∞,+∞)
FileConfidence = sigmoid(z) = 1 / (1 + e^−z)
```

| z | sigmoid(z) |
|---|---|
| 0 | 0,500 |
| +2 | 0,881 |
| +3 | 0,953 |
| +5 | 0,993 |

Hệ số fit bằng **MLE** (statsmodels Logit) trên `train`, intercept riêng theo domain (tham chiếu = finance_banking).

### Biến đổi bão hòa φ(x)

```
φ(x) = 1 − exp(−x / k)
```

Áp cho **mọi feature dạng ĐẾM** (và feature graded như escalation/compound near-miss).

| x/k | φ |
|---|---|
| 0 | 0,00 |
| 1 | 0,63 |
| 2 | 0,86 |
| 3 | 0,95 |
| ∞ | 1,00 |

`φ(0) = 0` → file "sạch hoàn toàn" có `z = intercept` = prior. `k` = phân vị 75 của feature trên train (của nhánh). Feature nhị phân KHÔNG áp φ.

---

## 3. Định tuyến (Route §4.3)

```
isA =  branch_a_applicable
   OR  has_always_secret_rule
   OR  (match_count > 0  AND  pred_idx > 0  AND  NOT branch_a_applicable)   ← routing (V2/N5)

if isA:                              branch = A
elif chunk_error_ratio > 0.30:       branch = "error"  → NGOÀI phễu (re-extract/manual)
elif file_effective_length < 200:    branch = "short"  → FileConfidence = 0.9576  (high_default)
else:                                branch = B
```

- `branch_a_applicable` = có ≥1 RuleMatch với `match.Level == FinalLevel(file)` và `FinalLevel > PUBLIC`.
- Điều kiện thứ 3 (routing): file được escalate bởi compound/volume rule (nâng `FinalLevel` nhưng không nâng `match.Level` từng match) — trước đây rơi nhầm nhánh B.

---

## 4. NHÁNH A — file có decisive match

**Câu hỏi:** verdict engine có bị THẤP hơn thực tế không (under-classify = rò lọt)?
**Nhãn khi fit:** `y_A = 1 ⇔ gt_idx ≤ predicted_idx` ("không rò lọt"; over-classify = an toàn = 1).

### Công thức (V-PHA10)

```
z_A = γ0[domain]
    − 8,015  · risk
    − 1,334  · φ(unstructured_numeric_hits          ; k = 2,000)
    − 11,391 · under_propensity
    − 1,770  · φ(compound_near_miss_score           ; k = 1,000)
    − 1,512  · φ(escalation_near_miss_score          ; k = 1,173)
    − 2,088  · φ(validator_fail_in_context_count     ; k = 2,000)
    − 1,018  · φ(level_gate_downgrade_count          ; k = 2,000)
    − 0,863  · φ(hr_sensitive_lexicon_no_rule_count  ; k = 1,000)

FileConfidence_A = sigmoid(z_A)

── A-floor ──
if predicted_level == RESTRICTED  OR  has_always_secret_rule:
    FileConfidence_A = max(FileConfidence_A , 0,97)
```

Không áp Platt (nhánh A calibrate tốt sẵn, ECE ≈ 0,011).

### γ0[domain]

| domain | γ0 | sigmoid(γ0) |
|---|---|---|
| finance_banking | +6,599 | 0,9986 |
| insurance | +5,755 | 0,9968 |
| hr | +5,575 | 0,9962 |
| healthcare | +5,545 | 0,9961 |

γ0 cao (~6,6) vì có 6 số hạng phạt near-miss → intercept tái hấp thụ để giữ hiệu chuẩn. Fit với biến giả domain: `const` = γ0[finance]; `dom_<d>` = γ0[d] − γ0[finance].

### Các đại lượng

| tên | định nghĩa | γ | p |
|---|---|---|---|
| `risk` | `1 − min( precision(rule) : rule ∈ decisive_rule_ids )` — precision **cross-fit 5-fold**; rule lạ → 0,90; FP-prone (`health_001`, `bank_account_001`, `credentials_001`) → 0,70 | −8,015 | 5e-118 |
| `under_propensity` | `max( P(under-classify \| rule matched) : rule ∈ matched_rule_ids )` — cross-fit 5-fold, Bayesian prior 0,10 strength 12. **Feature mới** | −11,391 | 2e-12 |
| `unstructured_numeric_hits` | dãy 8–19 chữ số KHÔNG nằm trong match nào | −1,334 | 2e-16 |
| `compound_near_miss_score` | S2 — compound rule (lẽ ra nâng cấp) đủ N−1/N điều kiện | −1,770 | 1e-41 |
| `escalation_near_miss_score` | S1 — escalation keyword trong penumbra 300–900B quanh match | −1,512 | 0,042 |
| `validator_fail_in_context_count` | S3 — format-match fail validator + từ vựng PII gần đó | −2,088 | 4e-6 |
| `level_gate_downgrade_count` | match của rule có gate bị hạ về fallback do thiếu corroboration | −1,018 | 4e-8 |
| `hr_sensitive_lexicon_no_rule_count` | HR probe — từ vựng HR nhạy cảm có mặt, 0 rule `category=hr` engaged | −0,863 | 4e-7 |

### A-floor

`pred == RESTRICTED` (không mức nào cao hơn → không thể under) và `always_secret` (rule xác định) có `not_under = 1,000 tuyệt đối` trên toàn train (9.219 file). Logistic không fit được (perfect separation) → override cứng sàn 0,97.

### Feature = 0 (loại — sai dấu với `not_under`)

`base_score`, `decisive_distinct_rules`, `has_validator`, `pred_idx` (thử — fit −0,39).

---

## 5. NHÁNH B — file null-evidence

**Điều kiện:** quét đủ (`effLen ≥ 200`, `chunk_error_ratio ≤ 0,30`), KHÔNG có decisive match.
**Câu hỏi:** file này có THẬT SỰ là PUBLIC không?
**Nhãn khi fit:** `y = 1 ⇔ ground_truth_level == PUBLIC`.

### Công thức (V-PHA10)

```
z = β0[domain]
  − 0,799 · φ(keyword_hit_no_match_primary_rules ; k = 5,000)
  − 4,226 · φ(proximity_reject_count             ; k = 1,000)
  − 1,240 · φ(level_gate_downgrade_count         ; k = 1,000)
  − 2,022 · φ(unstructured_numeric_density       ; k = 0,631)
  − 1,519 · doc_context_discount_applied          (nhị phân)
  − 0,497 · φ(hr_sensitive_lexicon_no_rule_count ; k = 1,000)

FileConfidence_B = sigmoid( 0,9593 · logit(sigmoid(z)) + 0,1265 )    ← Platt scaling (refit)
```

Mọi hệ số ≤ 0 → công thức **thuần trừ**. `z ≤ β0[domain]`. Điểm tối đa = `sigmoid(β0)` sau Platt.

### β0[domain]

| domain | β0 | conf tối đa (file sạch) |
|---|---|---|
| finance_banking | +3,789 | 0,978 |
| insurance | +3,160 | 0,960 |
| healthcare | +3,028 | 0,954 |
| **hr** | **+2,202** | **0,904** — TRẦN CẤU TRÚC chưa gỡ được |

### Ghi chú V-PHA10

- Nhánh B **gần như không đổi** so với V0. `hr_sensitive_lexicon_no_rule` thêm vào nhưng yếu (β=−0,50) và một phần sai logic (lexicon bắt cả HR doc lành) — trần HR không đổi (β0[hr] 2,214 → 2,202).
- Thay đổi thực: `proximity_reject` k 1,44 → 1,0 (β −5,29 → −4,23); `keyword_hit_no_match` β −0,98 → −0,80.
- Feature = 0: `validator_fail` (b2), `negation` (b5), `context_required_skip` (b3).

---

## 6. Counter engine mới (Pha 8) — cách tính

Tất cả **graded, KHÔNG nhị phân**; chỉ quan sát tại nhánh đã reject/không-escalate; không đổi Level/FinalLevel.

| counter | file | logic |
|---|---|---|
| `escalation_near_miss_score` (S1) | `regex.go` `checkEscalation` | Nếu KHÔNG escalate được: với mỗi escalation keyword trong penumbra ±900B quanh match, cộng `grade = (900 − d) / 600` (d = khoảng cách gần nhất, clamp d ≥ 300). |
| `compound_near_miss_score` (S2) | `classifier.go` (block telemetry) | Với mỗi compound rule mà `ResultLevel > finalLevel`: đếm điều kiện thỏa (tag có mặt & ≥ INTERNAL). Nếu = N−1 → cộng `(N−1)/N` (×0,5 nếu không điều kiện thỏa nào ≥ min_component_level). Nếu = N nhưng 1 điều kiện dưới `min_component_level` đúng 1 cấp → cộng 0,5. |
| `validator_fail_in_context_count` (S3) | `regex.go` (nhánh validator fail) | Khi `enforced && !passed`: nếu có từ vựng trong `sensitiveContextKeywords` trong ±400B quanh match → +1. |
| `hr_sensitive_lexicon_no_rule_count` (HR probe) | `classifier.go` | Nếu chunk chứa từ vựng `hrSensitiveLexicon` VÀ không match nào có `Category == "hr"` → +1. |

`under_propensity` KHÔNG phải counter engine — tính ở notebook từ `matched_rule_ids` + ground truth train (cross-fit).

---

## 7. Kết quả — V0 → V-PHA10 (holdout, reweight production 70/20/5/5)

### Leak-recall tại Tier1% CỐ ĐỊNH (so sánh trung thực)

| Tier1% | V0 leak-recall | **V-PHA10** | Δ | under-frac V0 → PHA10 |
|---|---|---|---|---|
| 40% | 0,941 | **0,952** | +0,011 | 0,004 → 0,003 |
| 50% | 0,891 | **0,915** | +0,024 | 0,006 → 0,005 |
| 60% | 0,802 | **0,855** | +0,053 | 0,009 → 0,007 |
| **70%** | **0,727** | **0,795** | **+0,068** | 0,011 → 0,008 |
| 80% | 0,654 | **0,707** | +0,053 | 0,012 → 0,010 |
| 90% | 0,470 | **0,495** | +0,025 | 0,016 → 0,015 |

**V-PHA10 vượt V0 ở MỌI throughput** — leak-recall tăng, under giảm. Qua hết hard gate.

### §5.3 sweep 0,05 — holdout, V-PHA10

| ngưỡng | % file | đúng% | over% | under% | leak-recall |
|---|---|---|---|---|---|
| ≥ 0,70 | 95,4 | 78,1 | 19,9 | 2,0 | 0,279 |
| ≥ 0,75 | 93,2 | 77,8 | 20,4 | 1,9 | 0,356 |
| ≥ 0,80 | 90,2 | 77,6 | 20,9 | 1,5 | 0,495 |
| ≥ 0,85 | 84,6 | 76,6 | 22,3 | 1,1 | 0,650 |
| ≥ 0,90 | 70,1 | 72,4 | 26,9 | 0,8 | 0,795 |
| ≥ 0,95 | 46,5 | 63,7 | 35,9 | 0,4 | 0,933 |

### Chỉ số khác

| | V0 | V-PHA10 |
|---|---|---|
| AUC nhánh A (holdout / validation) | 0,804 / — | **0,857 / 0,860** (gap ~0) |
| ECE nhánh A | 0,017 | **0,0115** |
| AUC / ECE nhánh B | 0,776 / 0,054 | 0,776 / 0,049 |

Per-domain @ Tier1 ≈ 70%: hr **0,87** · insurance 0,86 · healthcare 0,68 · finance 0,70.

---

## 8. Lịch sử cải thiện

| bước | thay đổi | tác động (leak-recall @ Tier1% 70%) |
|---|---|---|
| **V0** | công thức gốc (2 số hạng nhánh A) | 0,73 |
| **A-floor** | `pred==RESTRICTED` / `always_secret` → conf ≥ 0,97 | ~0,73 (nhỏ, reweighted) |
| **Routing (N5)** | compound/volume-escalation → chấm nhánh A | ~0,73 |
| **S4 `under_propensity`** | per-rule under-propensity (cross-fit) | 0,79–0,81 |
| **S2 `compound_near_miss`** (offline → engine) | compound rule đủ N−1/N điều kiện | (engine: γ −1,77, p 1e-41) |
| **`level_gate_A`** | `level_gate_downgrade` vào nhánh A (nay p đạt do S2/S4 hút variance) | |
| **S3 `validator_fail_in_context`** | validator fail + ngữ cảnh PII | (γ −2,09, p 4e-6) |
| **HR probe → nhánh A** | từ vựng HR nhạy cảm + 0 rule HR | (γ −0,86, p 4e-7) |
| **S1 `escalation_near_miss`** | escalation keyword trong penumbra | biên (p 0,042) — gần như vô dụng ở corpus này |
| **V-PHA10** | tất cả gộp + rescan + refit | **0,795** |

### Đã thử và LOẠI
`cross-fit risk` đơn lẻ (γ4 không đổi) · rate-normalize nhánh B (99,96% file = 1 chunk) · term dương `pred_idx` (sai dấu) · patch `β1=0 + re-center` (ECE nhánh B 0,041→0,084) · nâng thẳng β0[hr] (đẩy file HR mù vào Tier1) · HR-lexicon ở nhánh B (sai hướng).

### Còn lại
| việc | ghi chú |
|---|---|
| **Trần cấu trúc nhánh B (HR 0,904)** | HR-lexicon fire sai hướng ở nhánh B — cần tín hiệu HR khác (đếm field-label "Dân tộc:/Tôn giáo:" thay vì văn xuôi) |
| S1 escalation | vô dụng ở corpus này — bỏ hoặc cần corpus giàu escalation-keyword |
| Port sang notebook canonical | V-PHA10 chạy ở `pha10_refit.py`, chưa cập nhật `pha4a_model.json` chính thức |
| Commit engine changes | uncommitted |

---

## 9. Truy vết

| artefact | file |
|---|---|
| Hệ số V-PHA10 | `pha2out/pha10_refit.json` |
| Model gốc V0 | `pha2out/pha4_model.json`, `pha4a_model.json` |
| Platt / threshold / high_default | `pha2out/pha5_result.json` |
| Precision từng rule | `pha2out/rule_precision_train.json` |
| Script refit | `scripts/notebooks/pha10_refit.py` (+ pha7/8/9 các bước trung gian) |
| §5.3 cut table | `scripts/notebooks/pha6_regex_cut.py` |
| Engine counter | `internal/engine/{telemetry,regex,classifier}.go`, `scripts/pha2_collect.go` |
| Kế hoạch + kết quả near-miss | `tailieu/ke-hoach-tin-hieu-under-classification-nhanh-A.md` |
| Báo cáo xây dựng gốc | `tailieu/bao-cao-xay-dung-cong-thuc-file-confidence.md` |

Bất kỳ commit nào sau `4c697c7` chạm `rules/` hoặc `internal/engine|extractor` theo cách đổi classification → phải scan lại Pha 2 và fit lại.
