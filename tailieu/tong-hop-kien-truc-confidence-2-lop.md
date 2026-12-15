# Tổng hợp kiến trúc Confidence 2 lớp (Regexing + LLM) — tài liệu tham chiếu để tự xây engine tương tự

**Mục đích file này:** gộp lại toàn bộ công thức, feature, cơ chế kết hợp và các lưu ý kỹ thuật đã
rút ra trong quá trình xây dựng pipeline DLP 2 lớp (Lớp 1 Regexing + Lớp 2 LLM offline), để dùng
làm tài liệu tham chiếu khi xây một engine tin cậy tương tự cho hệ thống khác.

**Nguồn:** `tailieu/cong-thuc-tinh-diem-file-confidence.md`, `tailieu/pha20-cong-thuc-tin-cay-lop-llm.md`,
`tailieu/pha15-guardrail-lop2.md`, `tailieu/pha13-ke-hoach-thu-hep-cai-thien-routing.md`.

---

## Phần 0 — Ý tưởng tổng quát

Hệ thống có 2 "người quyết định" nhãn: một engine rẻ-nhanh-kém-linh-hoạt (regex) và một model
đắt-chậm-linh-hoạt-hơn (LLM). Vấn đề không phải "cái nào tốt hơn" mà là: **mỗi file nên tin ai**?

Giải pháp 2 tầng:
1. **Mỗi bên có điểm tin cậy riêng** (`conf_regex`, `conf_llm`) — ước lượng xác suất "nhãn của tôi đúng" cho CHÍNH file đó, không phải điểm tin cậy chung cho cả hệ thống.
2. **Một cơ chế kết hợp (combination policy)** quyết định dùng nhãn của ai, dựa trên các điểm tin cậy đó CỘNG THÊM các luật an toàn cứng (guardrail) không tin tưởng mù quáng vào điểm số.

---

## Phần 1 — `conf_regex` (FileConfidence, Lớp 1)

### 1.1. Vai trò & vị trí

`FileConfidence ∈ [0,1]` = "verdict rẻ tiền (regex) có đủ tin để dùng ngay, hay cần đẩy xuống lớp
đắt hơn soát lại?"

```
Tầng 1 Regexing   →  FileConfidence ≥ t1   (giữ nguyên, rẻ nhất)
Tầng 2 +NER       →  t2 ≤ FileConfidence < t1
Tầng 3 +LLM       →  t3 ≤ FileConfidence < t2
Tầng 4 +AI online →  FileConfidence < t3   (đắt nhất)
```

Production hiện tại chỉ dùng 2 tầng (Regexing / LLM), ngưỡng `T1 = 0,95`.

### 1.2. Khung toán chung

```
z = tổ hợp tuyến tính các tín hiệu (log-odds)
FileConfidence = sigmoid(z) = 1 / (1 + e^-z)
```

Fit bằng **MLE (logistic regression)** trên tập `train`, intercept riêng theo domain/category.

**Biến đổi bão hòa cho feature dạng đếm:**
```
φ(x) = 1 − e^(−x/k)
```
- Áp cho feature đếm/tích lũy (không áp cho nhị phân).
- `φ(0)=0` → file "sạch" thì `z = intercept` (giá trị prior thuần).
- `k` = phân vị 75 của feature trên train — co giãn theo phân phối thực tế, không đoán tay.

### 1.3. Routing — chia nhánh TRƯỚC khi chấm điểm

```
isA =  branch_a_applicable                                   (có match quyết định ở đúng mức cuối)
   OR  has_always_secret_rule                                 (rule luôn-bí-mật)
   OR  (match_count>0 AND pred_idx>0 AND KHÔNG branch_a_applicable)  (bị nâng mức bởi compound rule)

if isA:                           branch = A
elif chunk_error_ratio > 0.30:    branch = "error"  → ra khỏi phễu, xử lý riêng
elif file_effective_length < 200: branch = "short"  → gán cứng FileConfidence = HIGH_DEFAULT
else:                             branch = B
```

### 1.4. Nhánh A — file CÓ match quyết định (sợ chấm THẤP hơn thực tế)

**Target khi fit:** `y_A = 1 ⇔ ground_truth_idx ≤ predicted_idx` (over-class coi là an toàn — chỉ phạt under).

```
z_A = γ0[domain]
    − γ_risk              · risk
    − γ_numeric            · φ(unstructured_numeric_hits)
    − γ_under_propensity   · under_propensity
    − γ_compound_nm        · φ(compound_near_miss_score)
    − γ_escalation_nm      · φ(escalation_near_miss_score)
    − γ_validator_ctx      · φ(validator_fail_in_context_count)
    − γ_level_gate         · φ(level_gate_downgrade_count)
    − γ_hr_probe           · φ(hr_sensitive_lexicon_no_rule_count)

FileConfidence_A = sigmoid(z_A)

── A-floor (luật cứng, NGOÀI logistic) ──
if predicted_level == mức_cao_nhất  OR  luôn_bí_mật:
    FileConfidence_A = max(FileConfidence_A, 0.97)
```

| Feature | Cách tính | Ý nghĩa |
|---|---|---|
| `risk` | `1 − min(precision(rule))` trên rule đã quyết định, precision đo **cross-fit 5-fold** trên train | Rule vừa dùng có "lịch sử hay sai" không |
| `under_propensity` | `max(P(under-classify \| rule matched))`, cross-fit, Bayesian prior | Rule này có hay bị chấm thấp hơn thực tế không |
| `unstructured_numeric_hits` | dãy số dài (8-19 chữ số) KHÔNG nằm trong match nào | Nghi là PII bị bỏ sót |
| `compound_near_miss_score` | compound rule chưa kích hoạt, đếm số điều kiện đã thỏa / tổng cần, cộng điểm nếu "suýt đủ" | Suýt kích hoạt rule nâng mức tổ hợp |
| `escalation_near_miss_score` | từ khóa "nguy hiểm hơn" trong vùng đệm quanh match, điểm giảm dần theo khoảng cách | Có bằng chứng nâng mức gần đó nhưng chưa đủ |
| `validator_fail_in_context_count` | format khớp pattern nhưng validator fail, có từ vựng PII gần đó | Nghi validator quá khắt khe |
| `level_gate_downgrade_count` | match bị engine tự hạ mức vì thiếu corroboration | Match đã bị giảm nhẹ tay |
| `hr_sensitive_lexicon_no_rule_count` | từ vựng domain-nhạy-cảm nhưng không rule domain đó khớp | Vùng mù theo domain |

**A-floor:** nhóm `predicted == mức cao nhất` có tỷ lệ "không under" = 100% tuyệt đối trên train →
perfect separation, logistic không fit được hệ số có ý nghĩa → ép cứng sàn điểm thay vì cố fit.

### 1.5. Nhánh B — file KHÔNG có match nào (sợ chấm nhầm "an toàn nhất")

**Target khi fit:** `y_B = 1 ⇔ ground_truth == mức an toàn nhất` (vd PUBLIC).

```
z = β0[domain]
  − β_kw      · φ(keyword_hit_no_match_primary_rules)
  − β_prox    · φ(proximity_reject_count)
  − β_lgd     · φ(level_gate_downgrade_count)
  − β_numd    · φ(unstructured_numeric_density)
  − β_docctx  · doc_context_discount_applied        (nhị phân, không qua φ)
  − β_hr      · φ(hr_sensitive_lexicon_no_rule_count)

FileConfidence_B = sigmoid( a · logit(sigmoid(z)) + b )     ← Platt scaling (a,b fit trên validation)
```

| Feature | Cách tính | Ý nghĩa |
|---|---|---|
| `keyword_hit_no_match_primary_rules` | từ khóa gợi ý nhạy cảm xuất hiện nhưng rule không đủ điều kiện | Có mùi nhạy cảm nhưng rule không bắt được |
| `proximity_reject_count` | keyword+pattern gần nhau nhưng vượt ngưỡng khoảng cách rule | Suýt khớp vì vị trí |
| `level_gate_downgrade_count` | giống Nhánh A | |
| `unstructured_numeric_density` | mật độ số không cấu trúc / 1000 ký tự | Nhiều số lạ dồn dập |
| `doc_context_discount_applied` | cờ: ngữ cảnh làm giảm nghi ngờ (vd template/biểu mẫu) | Giảm nhẹ tay vì ngữ cảnh |
| `hr_sensitive_lexicon_no_rule_count` | giống Nhánh A | |

Toàn bộ hệ số ≤ 0 → thuần trừ điểm từ mức trần `β0[domain]`. Cần Platt scaling vì ECE thô của
Nhánh B kém hơn Nhánh A (Nhánh A đã tự hiệu chuẩn tốt nhờ cấu trúc feature risk/under_propensity).

### 1.6. Đặc điểm chung của near-miss counter (cả 2 nhánh)

1. Đo "suýt" — không phải có/không, mà gần ngưỡng nhưng chưa đạt.
2. KHÔNG ảnh hưởng tới quyết định phân loại gốc — chỉ quan sát song song (không đổi Level/FinalLevel).
3. Dạng đếm/tích lũy (graded), không nhị phân (trừ 1-2 ngoại lệ) — qua φ(x) bão hòa.
4. Hệ số luôn ÂM — chỉ kéo điểm tin cậy xuống; điểm cao chỉ từ intercept domain mặc định.
5. 2 feature dùng chung cả 2 nhánh (`level_gate_downgrade_count`, `hr_sensitive_lexicon_no_rule_count`).

**Riêng Nhánh A:** mọi feature trả lời "match đã có liệu đủ, hay có dấu hiệu sát bên cho thấy mức
thật cao hơn" — 2 feature đặc biệt (`risk`, `under_propensity`) không đọc văn bản mà đọc "lý lịch"
của chính rule đã dùng (thống kê lịch sử). Hệ số của nhánh này lớn hơn hẳn Nhánh B (rủi ro cụ thể
hơn, phản ứng dứt khoát hơn).

**Riêng Nhánh B:** mọi feature trả lời "file có thật trống trơn, hay có gì nhạy cảm mà không rule
nào bắt được" — rủi ro mơ hồ hơn (chưa biết là nhạy cảm loại gì).

---

## Phần 2 — `conf_llm` (Lớp 2, LLM)

### 2.1. Ý tưởng

Engine Lớp 1 có `conf_regex`. LLM Lớp 2 ban đầu KHÔNG có gì tương tự — mọi nhãn LLM được đối xử
như nhau. `conf_llm` là một thang điểm tin cậy riêng cho LLM, **cùng thang với `conf_regex`**, để
so sánh "nên tin ai hơn" theo từng file.

### 2.2. Cách xây (3 bước)

1. **Thu thập tín hiệu LLM tự lộ ra** khi trả lời — không chỉ `label`, mà giữ cả `matched_rule`
   (LLM nghĩ dựa vào bằng chứng nào), `need_review` (LLM tự nhận phân vân hay không), `reason`
   (giải thích tự nhiên).
2. **Biến thành feature số**: số bậc nhảy so với engine, matched_rule có "mạnh" không, engine có
   tự thấy bằng chứng tương ứng không, đặc điểm văn bản `reason` (độ dài, có hedging, có trích số
   cụ thể), domain.
3. **Fit logistic regression**: target = "nhãn LLM đúng ground-truth hay không" (exact), output
   `conf_llm ∈[0,1]`.

### 2.3. Công thức thực tế đã fit

```
z = 2,808
  + 0,584 × need_review
  + 0,495 × jump                 (li − pi, có dấu)
  − 3,073 × abs_jump              (|jump| — driver mạnh nhất)
  − 0,867 × mr_strong             (matched_rule thuộc nhóm "mạnh" theo whitelist)
  − 0,237 × mr_empty
  − 1,159 × engine_evidence       (engine tự có tín hiệu tương ứng)
  + 0,00374 × reason_len
  + 0 × reason_hedge               (≈0 — không có thông tin)
  − 1,460 × reason_digit
  + hệ số domain (dom_healthcare/hr/insurance, tham chiếu finance_banking)

conf_llm = sigmoid(z)
```

**Hiệu năng:** AUC(exact) = 0,93 out-of-sample (phân biệt rất tốt đúng/sai của LLM).
**Đối chiếu:** `conf_regex` đo cùng việc này chỉ AUC≈0,52 — đúng như kỳ vọng, vì nó không được
thiết kế để đoán độ đúng của LLM.

### 2.4. Lưu ý quan trọng khi đọc hệ số

- **Driver mạnh nhất (`abs_jump`) áp đảo mọi feature khác** — công thức chủ yếu học lại "nhảy nhiều
  bậc = nguy hiểm". Khi dùng làm cổng quyết định, hệ quả là nó tự động nghi ngờ đúng các escalation
  quan trọng nhất (rò rỉ nặng cần nhảy nhiều bậc mới cứu được) — xem Phần 3.3.
- **Hệ số có thể "ngược trực giác thiết kế guardrail"**: `mr_strong` (matched_rule "mạnh") lại
  tương quan ÂM với việc LLM đúng trên toàn bộ dữ liệu — vì nhóm matched_rule này (`special_category`)
  chính là nhóm LLM hay tự tin nhầm nhất (health→RESTRICTED). "Mạnh" theo thiết kế nội dung ≠ "đáng
  tin" theo thống kê thực tế — hai khái niệm khác nhau, mô hình học đúng cái sau.
- **Đọc mẫu `reason` định tính TRƯỚC khi feature-engineer** — phát hiện quan trọng: các case LLM
  SAI không có văn phong "phân vân" nào khác case ĐÚNG — LLM tự tin nhầm, không tự nhận biết được.
  → feature `reason_hedge` fit ra hệ số ≈0 (xác nhận quan sát định tính bằng số).

---

## Phần 3 — Cơ chế gộp lại thành nhãn cuối (combination policy)

### 3.1. Nguyên tắc nền: escalate-only

```
final_sơ_bộ = max(engine_label, llm_label)
```

LLM **chỉ được nâng mức, không bao giờ được hạ** — đây là luật an toàn cứng đầu tiên, áp dụng
TRƯỚC mọi guardrail khác. Lý do: Lớp 2 được sinh ra để bắt lại rò rỉ (engine chấm thấp), không
phải để "sửa" engine theo cả 2 hướng.

### 3.2. Guardrail production hiện hành (Policy C — Pha 15)

Áp tiếp lên trên escalate-only, theo thứ tự:

```
(4) need_review=true?  → giữ nhãn engine, gắn cờ human_review, DỪNG (không xét tiếp)
(2) cap +1 bậc:         final = min(max(engine, llm), engine + 1)
(1)+(3) matched_rule gate (chỉ cho nhóm CONF→mức cao nhất):
    final = mức_cao_nhất  CHỈ KHI  matched_rule ∈ nhóm_bằng_chứng_mạnh
                           VÀ       engine cũng tự thấy tín hiệu tương ứng
    ngược lại → kẹp lại ở mức trước đó (không rơi tiếp xuống thấp hơn)
```

**Kết quả đo được** (so với escalate-only thô, không guardrail):
```
accuracy: 77,8% → 80,4%   (+2,6 điểm)
over:     19,8% → 15,7%   (−4,1 điểm)
under:    2,4%  → 3,9%    (+1,5 điểm — nhưng phần lớn là chuyển sang human review, không mất hẳn)
```
Chi phí vận hành: ~10,6% file Lớp 2 cần người review thủ công.

**Đây là cơ chế gộp đang chạy production.**

### 3.3. Đã thử nhưng KHÔNG dùng: gộp theo so sánh `conf_llm` vs `conf_regex` (Policy D — Pha 20)

Luật thử nghiệm:
```
accept_llm = (llm_label > engine_label) AND (conf_llm ≥ conf_regex)
final_sơ_bộ = llm_label nếu accept_llm, ngược lại engine_label
→ vẫn áp cap+1 + guardrail (1)+(3)+(4) như trên
```

**Kết quả:** accuracy tăng tiếp (80,4%→85,3%), over giảm tiếp (15,7%→9,3%) — NHƯNG **leak-recall
của nhóm rủi ro cao nhất rơi về 0,000** (từ 0,078 của Policy C) — vì `conf_llm` chủ yếu dựa vào
"số bậc nhảy" nên tự động loại bỏ đúng các escalation quan trọng nhất.

**Bài học cốt lõi:** một model dự đoán tốt "khi nào A đúng hơn B" (AUC cao) **không tự động là
luật quyết định tốt** khi mục tiêu ưu tiên không phải accuracy trung bình mà là **không bỏ sót
trường hợp nghiêm trọng nhất**. So sánh 2 điểm tin cậy (`conf_llm` vs `conf_regex`) nghe hợp lý về
mặt lý thuyết quyết định, nhưng 2 thang điểm được fit để đo 2 loại rủi ro khác nhau (một đo "engine
có sai không", một đo "LLM có sai không") — **không nói cùng một ngôn ngữ rủi ro**, so trực tiếp
giá trị tuyệt đối giữa chúng có thể đánh lừa.

### 3.4. Sơ đồ tổng thể cơ chế gộp (trạng thái production)

```
File vào
   │
   ▼ Lớp 1: engine quét, ra engine_label + tính conf_regex
   │
   ├─ conf_regex ≥ T1 (0,95) ──────────────────► final = engine_label (DỪNG — không qua Lớp 2)
   │
   └─ conf_regex < T1
          │
          ▼ Lớp 2: LLM quét lại, ra llm_label + matched_rule + need_review + reason
          │
          ▼ escalate-only: tmp = max(engine_label, llm_label)
          │
          ▼ need_review=true? ──yes──► final = engine_label, gắn cờ human_review (DỪNG)
          │no
          ▼ cap +1 bậc: tmp = min(tmp, engine_label + 1)
          │
          ▼ tmp đang nâng lên mức cao nhất từ CONF?
          │                     │yes
          │no                   ▼ matched_rule ∈ nhóm mạnh VÀ engine có bằng chứng tương ứng?
          │                           │yes ──► final = tmp
          │                           │no  ──► final = mức_trước_đó (kẹp lại)
          ▼
        final = tmp
```

---

## Phần 4 — Checklist tổng hợp để tự xây 1 engine tương tự

### 4.1. Thiết kế điểm tin cậy (cho MỖI "người quyết định" trong hệ thống)

- [ ] Xác định rõ **loại rủi ro** điểm tin cậy này đo (không làm 1 con số chung cho mọi loại lỗi) — vd tách riêng "sợ chấm thấp" vs "sợ chấm nhầm an toàn nhất".
- [ ] Nếu có ≥2 tình huống với rủi ro khác nhau rõ rệt (có match vs không match) → **tách nhánh, fit riêng**, đừng ép 1 công thức chung.
- [ ] Mỗi feature phải là tín hiệu **"suýt" / "near-miss"** — không chỉ nhị phân có/không — và phải có hệ số kỳ vọng rõ ràng (kiểm tra dấu sau khi fit, loại feature sai dấu không ý nghĩa).
- [ ] Feature dạng đếm → nén qua hàm bão hòa (`φ(x)=1-e^(-x/k)`), chọn `k` theo phân phối thực tế dữ liệu (percentile), không đoán tay.
- [ ] Domain/category khác nhau → intercept riêng, đừng ép hằng số chung.
- [ ] Nhóm có target tuyệt đối 0/1 (perfect separation) → xử lý bằng luật cứng (floor/ceiling), không ép logistic fit.
- [ ] Đo ECE sau khi fit, không chỉ AUC — nếu ECE kém, thêm bước Platt/isotonic calibrate trên tập RIÊNG (không phải tập đã fit hệ số chính).
- [ ] Feature thống kê theo nhóm (precision/propensity của 1 rule/category) → PHẢI cross-fit (k-fold), tránh file "nhìn thấy" chính thống kê tính từ nó.

### 4.2. Khi có LLM/model thứ 2 tham gia quyết định

- [ ] Giữ lại TOÀN BỘ field phụ mà model trả về (không chỉ `label`) — matched_rule/reason/self-reported uncertainty — đây là nguyên liệu để xây điểm tin cậy riêng cho nó sau này.
- [ ] Đọc mẫu định tính (text giải thích của model) TRƯỚC khi feature-engineer — tránh giả định sai về việc "ngôn ngữ phân vân = kém tin cậy" (có thể model tự tin nhầm, không hedging khi sai).
- [ ] Target khi fit điểm tin cậy cho model thứ 2: "model này có đúng không" — tách biệt với target của điểm tin cậy thứ nhất.

### 4.3. Khi gộp 2 điểm tin cậy thành quyết định cuối

- [ ] Luôn có 1 luật an toàn cứng trước tiên (vd escalate-only: chỉ cho phép sửa theo 1 hướng) — không để model yếu hơn có quyền sửa tự do theo mọi hướng.
- [ ] Cap mức thay đổi tối đa mỗi lần (vd +1 bậc) — nhảy nhiều bậc 1 lúc luôn là rủi ro cao, hạn chế bất kể model nói gì.
- [ ] Với quyết định hệ trọng nhất (mức rủi ro cao nhất) — yêu cầu **2 điều kiện độc lập cùng đúng** (model B tự tin + model A cũng thấy bằng chứng tương ứng), không tin một phía.
- [ ] Có đường thoát "chuyển cho người" (human review) khi model tự nhận phân vân — đừng ép hệ thống phải tự quyết định 100% trường hợp.
- [ ] **Trước khi dùng so sánh trực tiếp 2 điểm tin cậy** (`conf_A ≥ conf_B` → chọn A) để quyết định, kiểm tra xem 2 điểm đó có đang đo CÙNG loại rủi ro không — nếu không, so sánh giá trị tuyệt đối giữa chúng có thể gây hiểu nhầm (một điểm "tin cậy cao" có thể đang tự loại trừ đúng trường hợp quan trọng nhất cần nó).
- [ ] Đánh giá luật gộp mới bằng **breakdown theo mức độ nghiêm trọng** (không chỉ accuracy tổng) — một luật có thể thắng accuracy trung bình nhưng thua hẳn ở đúng nhóm rủi ro cao nhất (bài học Policy D).

### 4.4. Kỷ luật dữ liệu & quy trình (áp dụng toàn bộ)

- [ ] Giữ 1 tập holdout sạch tuyệt đối, không dùng để fit/chọn ngưỡng bất kỳ tham số nào, chỉ đánh giá cuối cùng 1 lần.
- [ ] Khi so sánh 2 công thức/policy, đo ở CÙNG một điểm vận hành (cùng coverage % hoặc cùng ngưỡng) — so ở điểm khác nhau cho kết luận sai lệch.
- [ ] Ghi lại MỌI phương án đã thử và bị loại, kèm lý do cụ thể (số liệu, không chỉ cảm giác) — tránh thử lại hướng đã biết thất bại.
- [ ] Đối chiếu kết quả bằng ít nhất 2 cách tính độc lập khi số liệu quan trọng — lỗi độ ưu tiên toán tử (vd `&` vs `==` trong Python) có thể âm thầm làm sai toàn bộ mà không báo lỗi.
