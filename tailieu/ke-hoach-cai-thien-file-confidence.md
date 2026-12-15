# Kế hoạch cải thiện FileConfidence — nhóm "đúng nhưng điểm thấp" & "rò lọt"

**Trạng thái:** Lối A triển khai + đánh giá xong (§5) — A3 khuyến nghị áp dụng, A1 bác bỏ, A2 chờ ký · Lối B chờ chủ sở hữu ruleset
**Ngày:** 2026-09-07 · **Ruleset freeze:** `4c697c7` (`ruleset-freeze-2026-09`)
**Cơ sở:** công thức V2 (`cong-thuc-tinh-diem-file-confidence.md`), báo cáo Pha 4/5, `pha7_refit.json`
**Script:** `scripts/notebooks/pha8_improve.py` — refit + đánh giá lại, không rescan engine

---

## 1. Chẩn đoán (đo trên toàn corpus 25.533 file, t1 = 0,94)

### 1.1. Nhóm 1 — engine ĐÚNG nhưng FileConfidence < t1: **7.655 / 21.500 (35,6%)**

| Phân rã | n | Nguyên nhân gốc |
|---|---|---|
| Nhánh A, `risk` phạt > 1,5 log-odds | 1.816 | `risk = 1 − min precision(rule)` đo ở mức **quần thể** — mọi file dùng `social_insurance_001` (0,84), `health_001` (0,92), `vn_id_001` (0,90), `vn_name_001` (0,83)… chịu chung một mức trừ −1,5…−3,0, kể cả khi verdict đúng. |
| Nhánh B, file gần sạch, chạm **trần β0** | 544 | healthcare 325 + hr 219. `z ≤ β0[domain]`; β0[hr]=2,21 / β0[healthcare]=3,03 → sau Platt tối đa 0,90–0,95 < t1. Công thức thuần trừ, không leo được. |
| Nhánh B, `level_gate_downgrade` / `keyword_hit_no_match_primary` | ~2.665 | 2 tín hiệu fire ở 46% / 97% file PUBLIC đúng → phạt **vì engine hoạt động bình thường**, không phải near-miss thật. |
| Còn lại (doc_context_discount, unstruct_numeric…) | ~630 | phần lớn hợp lý (file template/ví dụ) — không cần sửa. |

Phân bố domain: insurance 2.410 · healthcare 2.363 · hr 2.237 · **finance chỉ 645**.
Phân bố mức đúng: PUBLIC 3.573 · CONFIDENTIAL 3.378 · INTERNAL 704.

### 1.2. Nhóm 2 — under-classify (rò lọt): **1.801 file**, bắt được 1.587 (88,1%), **LỌT 214**

Đặc điểm 214 file LỌT (FC ≥ 0,94, FC trung vị **0,961** — rất tự tin sai):

| | LỌT (n=214) | Bắt được (n=1.587) |
|---|---|---|
| nhánh | A 180 · B 34 | — |
| gt→pred | RESTRICTED→CONFIDENTIAL 121 · CONFIDENTIAL→INTERNAL 55 · INTERNAL→PUBLIC 34 | — |
| có `special_category_signals` | **77,1%** | 50,2% |
| có bất kỳ near-miss telemetry | **40,7%** (87/214) | cao hơn hẳn |
| `level_gate_downgrade` > 0 | 28,0% | 49,1% |
| `proximity_reject` > 0 | 8,9% | 18,6% |
| `has_auth_secret` | 11,7% | 6,4% |

**Bản chất:** engine match đúng 1 rule ở mức thấp (rule precision cao → `risk` ≈ 0 → FC cao),
rồi **bỏ sót yếu tố nâng cấp**:
- `health_001` RESTRICTED→CONFIDENTIAL (73): dữ liệu sức khỏe đặc biệt (HIV/tâm thần/gen) — level-gate không escalate lên RESTRICTED.
- `vn_id_001` RESTRICTED→CONFIDENTIAL (72): nhiều định danh → volume/compound phải RESTRICTED, engine dừng ở CONFIDENTIAL.
- `bank_account_001` + finance top_secret (≥50): `sub_type = thong_tin_the_tin_dung_day_du`, `has_auth_secret=True` — thẻ tín dụng đầy đủ + CVV/OTP mà `credit_card_001`/`cvv_001`/`otp_auth_001` (nhóm always-secret) không bắt → **A-floor không kích hoạt**.

→ Đây **không phải lỗi công thức** mà là **lỗ hổng coverage ruleset + level-gate**; telemetry hiện không có counter nào ghi "đã gần escalate mà không escalate".

---

## 2. Lối A — chỉ đụng lớp FileConfidence (làm ngay, không rescan engine)

Nguyên tắc: mọi thay đổi refit trên `train`, hiệu chuẩn trên `validation`, đánh giá 1 lần trên `holdout`.
Hard-gate giữ nguyên: **ECE nhánh B ≤ 0,05 · ECE nhánh A ≤ 0,01 · under% trong Tier 1 KHÔNG tăng**.

| # | Nội dung | Kỳ vọng | Cần refit? |
|---|---|---|---|
| **A1** | **`risk` cross-fit + shrink theo corroboration.** Thay `risk` bằng `risk_eff = risk · (1 − ρ·corrob)` với `corrob` = chuẩn hóa của `decisive_distinct_rules`/`has_validator`/`base_score`; ρ fit cùng model. Đo precision rule bằng 5-fold cross-fit (bỏ in-sample leak §9.3). | Giảm phạt oan cho ~1.816 file nhánh A đúng | Có (nhánh A, 5 tham số) |
| **A2** | **t1 riêng theo domain** (lever minh bạch cho trần cấu trúc): `t1[hr]=0,88 · t1[healthcare]=0,92 · finance/insurance=0,94`. | Thu hồi ~544 file trần β0 + phần B đúng-điểm-thấp | Không |
| **A3** | **Số hạng bằng chứng dương cho nhánh B**: `+ β·clean_evidence` với `clean_evidence = φ(file_effective_length) · 1[Σ near-miss = 0]` — file dài & tuyệt đối sạch được leo TRÊN β0[domain]. | Nới trần cấu trúc #1 mà không đụng engine | Có (nhánh B + Platt) |
| **A4** | **Hạ / relative hóa `level_gate_downgrade` + `keyword_hit_no_match_primary` nhánh B** (fire 46%/97% → gần như bias). Chuyển sang lệch so với trung vị domain. | Giảm phạt phổ quát ~2.665 file | Có (nhánh B + Platt) |

**Thứ tự:** A2 (config, 0 rủi ro) → A1 → A3 → A4. Mỗi bước qua hard-gate mới giữ.
**Tiêu chí nghiệm thu Lối A:** tại **Tier 1 = 70%**, `leak_recall` ≥ 0,75 (từ ~0,70) **và** nhóm "đúng nhưng < t1" < 25% (từ 35,6%), under% trong Tier 1 ≤ mức V2.

---

## 3. Lối B — cần sửa engine + Pha 2 rescan + refit (giải quyết 214 file LỌT)

| # | Nội dung | Owner |
|---|---|---|
| **B1** | **Counter telemetry mới cho under-classification** (mở rộng `internal/engine/telemetry.go`): `escalation_keyword_near_match_no_escalate` · `always_secret_lexicon_hit_no_rule` (pattern thẻ đầy đủ / CVV / OTP / HIV-tâm thần khớp raw nhưng rule tương ứng 0 match) · `compound_rule_near_threshold` (n−1/n điều kiện compound thỏa) · `identifier_volume_near_gate` (số định danh sát dưới ngưỡng volume). | engine team |
| **B2** | **Vá coverage ruleset**: level-gate `health_001` escalate RESTRICTED khi có special-category lexicon · `credit_card_001`/`cvv_001` bắt block thẻ đầy đủ · volume/compound gate cho `vn_id_001`. | chủ nhiệm ruleset |
| **B3** | Sau B1+B2: cắt ruleset version mới → rescan Pha 2 toàn corpus → refit A+B+Platt → chọn lại threshold. Đưa counter B1 vào `z_A` làm số hạng near-miss under. | cả 3 |
| **B4** | Mở rộng corpus cho `validator_fail` / `negation` là tín hiệu **duy nhất** (hiện 8/62 file → β=0 do cấu trúc tập). | đầu mối dữ liệu |

**Tiêu chí nghiệm thu Lối B:** 214 file LỌT → < 80 · RESTRICTED→CONFIDENTIAL LỌT (121) → < 30 · ECE giữ trong gate.

---

## 4. Rủi ro & giới hạn đã lường trước

| Rủi ro | Xử lý |
|---|---|
| A1: corroboration đã fit SAI DẤU ở Pha 4A (`gA2` collinear với risk; `gA3` nói về match đã có, không nói mức bỏ sót) → shrink có thể vô hiệu hoặc phản tác dụng | Test empiric trong `pha8_improve.py`, chỉ giữ nếu qua hard-gate; nếu không → ghi nhận "hết headroom trong telemetry hiện tại" |
| A2: đánh đổi leak-recall theo domain | Phải được **Chủ sở hữu sản phẩm DLP** ký (thay đổi ngân sách phễu = quyết định sản phẩm — `chot-pham-vi-ky-thuat-prior-pha2.md` §3) |
| A3/A4: phá calibration nhánh B (ECE hiện 0,04) | Hard-gate ECE ≤ 0,05; refit Platt lại trên validation |
| Lối B in-sample leak khi thêm counter đo trên train | k-fold cross-fit như A1 |

---

## 5. Kết quả triển khai Lối A — xem `tailieu/pha8-ket-qua-cai-tien.md`

Tóm tắt (holdout, reweight production):

| biến thể | gate | Tier1% | lr@Tier1=70% | đúng<t1 | LỌT | ECE_B |
|---|---|---:|---:|---:|---:|---:|
| V2 baseline | OK | 47,2% | 0,727 | 36,4% | 28 | 0,047 |
| A1 risk×corrob | **BÁC BỎ** (sai dấu) | — | — | — | — | — |
| A2 domain-t1 | OK (cần ký) | 56,8% | 0,727 | 29,2% | 56 | 0,047 |
| **A3 clean_evidence** | **OK** | 62,1% | **0,769** | 30,2% | 39 | **0,030** |
| V8 = A2+A3 | OK (cần ký A2) | 67,4% | 0,769 | 24,8% | 67 | 0,030 |

- **A3 = cải tiến kỹ thuật thật duy nhất**: cùng t1=0,94, nới trần nhánh B bằng bằng chứng dương, cải thiện cả ECE lẫn tradeoff. → regenerate `pha4_model.json` chính thức.
- **A1 bác bỏ**: corroboration fit sai dấu → là tín hiệu *under-classification*, không phải an toàn. Chuyển thành đầu vào Lối B.
- **A2**: không đổi đường cong, chỉ dịch điểm vận hành — quyết định sản phẩm.
- Ngay cả V8, `lr@Tier1=70%` = 0,77 < target 0,90 → **Lối B bắt buộc** để đạt cả 2 KPI.
