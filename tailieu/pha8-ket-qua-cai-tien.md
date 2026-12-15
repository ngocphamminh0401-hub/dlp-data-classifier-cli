# Pha 8 — Kết quả triển khai Lối A & đánh giá lại

**Ngày:** 2026-09-07 · **Script:** `scripts/notebooks/pha8_improve.py` · **Kết quả máy:** `pha2out/pha8_result.json`
**Phương pháp:** refit lớp FileConfidence trên `train`, Platt lại trên `validation`, đánh giá **1 lần** trên `holdout` (reweight production 70/20/5/5). **Không rescan engine.**
**Hard-gate:** ECE_B ≤ 0,05 · ECE_A ≤ 0,01 · dấu hệ số đúng kỳ vọng · `leak_recall @ Tier1=70%` không tệ hơn baseline.

---

## 1. Bảng tổng hợp (holdout)

| biến thể | gate | Tier1% | lr @ t1 | **lr @ Tier1=70%** | under@T1 | exact@T1 | **đúng < t1** | LỌT | ECE_B | ECE_A |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **V2 baseline** (hiện tại) | OK | 47,2% | 0,921 | **0,727** | 0,45% | 72,2% | **36,4%** | 28 | 0,047 | 0,010 |
| A1 — risk×corroboration | **FAIL** | — | — | 0,784 | 0,55% | 70,4% | 37,5% | 38 | 0,047 | 0,007 |
| A2 — t1 theo domain | OK¹ | 56,8% | 0,828 | 0,727 | 0,81% | 72,0% | 29,2% | 56 | 0,047 | 0,010 |
| **A3 — clean_evidence (nhánh B refit)** | **OK** | 62,1% | 0,849 | **0,769** | 0,65% | 78,6% | **30,2%** | 39 | **0,030** | 0,010 |
| **V8 = A2 + A3** | OK¹ | 67,4% | 0,744 | **0,769** | 1,02% | 76,1% | **24,8%** | 67 | 0,030 | 0,010 |

¹ A2 qua gate ECE/dấu nhưng **đánh đổi leak-recall theo domain** (LỌT hr 6→23) → cần **Chủ sở hữu sản phẩm DLP ký** (thay đổi ngân sách phễu, `chot-pham-vi-ky-thuat-prior-pha2.md` §3).

- `lr @ Tier1=70%` = leak-recall khi quét ngưỡng để giữ đúng 70% file ở Tier 1 (so sánh apples-to-apples, không phụ thuộc t1).
- `đúng < t1` = % file engine chấm ĐÚNG nhưng bị đẩy khỏi Tier 1 (mục tiêu Nhóm 1).
- `LỌT` = số file under-classify lọt vào Tier 1 (holdout raw, tổng under = 243).

---

## 2. Từng biến thể

### A1 — `risk` cross-fit + tương tác `risk × corroboration` → **BÁC BỎ**

- Cross-fit 5-fold precision rule: γ4 gần như không đổi (corr(risk_cf, risk_full) = 0,997) → xác nhận in-sample leak §9.3 **không đáng kể** (khớp `pha7`).
- Số hạng tương tác `risk × corrob` (corrob = trung bình `distinct_rules/3`, `has_validator`, `base_score`) kỳ vọng **dương** (corroboration làm dịu phạt risk). Fit ra **−8,47** (p < 1e-15) — **SAI DẤU**, sanity FAIL.
- **Ý nghĩa:** corroboration KHÔNG phải tín hiệu an toàn. File có nhiều rule quyết định + risk cao lại **hay under-classify hơn** (khớp phát hiện Pha 4A: `gA2_distinct_rules`, `gA3_has_validator` đều sai dấu với target `not_under`).
- **Chuyển thành đầu vào Lối B:** thêm feature `risk_when_corroborated` với dấu ĐÚNG (nhiều rule đồng thuận ở mức thấp + rule precision thấp → nghi bỏ sót mức cao hơn) — nhưng cần telemetry/label mới để fit sạch.

### A2 — t1 theo domain (`hr` 0,88 · `healthcare` 0,92 · `finance`/`insurance` 0,94)

- **Không đổi đường cong** (`lr @ Tier1=70%` = 0,727 y hệt baseline) — chỉ **dịch điểm vận hành**: đổi leak-recall lấy Tier1%.
- Thu hồi mạnh Nhóm 1: `đúng < t1` 36,4% → 29,2%; riêng hr (holdout raw) 335 → 171 file.
- Giá: LỌT 28 → 56 (hr 6→23, healthcare 16→27). `under@T1` 0,45% → 0,81%.
- **Đây là lever chính sách, không phải cải tiến kỹ thuật** — giữ trong kho, kích hoạt khi bên phê duyệt chấp nhận đánh đổi.

### A3 — số hạng bằng chứng dương `clean_evidence` (nhánh B) → **KHUYẾN NGHỊ ÁP DỤNG**

```
clean_evidence = φ(file_effective_length ; k = p75 train-B ≈ {efflen_k})
               · 1[ tất cả near-miss "mạnh" = 0 ]      (KHÔNG tính keyword_hit_no_match)
# k ≈ 3006,8 ký tự · β_clean_ev = +1,1708
```
- Loại `keyword_hit_no_match_primary` khỏi định nghĩa "sạch" vì nó fire 97% (bias phổ quát) → "all-zero kèm kw" chỉ 51/3910 file, sai dấu do nhiễu. Chỉ tính prox/gate/numeric/validator/negation/doc-context.
- Nhóm "strong-clean" (1.933/3.910 file train-B): P(PUBLIC) = **0,948** vs 0,803 phần còn lại → tín hiệu dương thật.
- Fit: `clean_ev` = **+1,17** (p = 0,0076) — **ĐÚNG DẤU**, sanity OK. Platt lại: a = 1,02 · b = 0,14.
- Kết quả: cùng t1 = 0,94, Tier1 47,2% → **62,1%**, `exact@T1` 72,2% → **78,6%**, `đúng < t1` → 30,2%, **ECE_B cải thiện 0,047 → 0,030**, LỌT chỉ 28 → 39, `lr @ Tier1=70%` 0,727 → **0,769** (+0,042).
- **Đây là cải tiến kỹ thuật thực sự** (nới trần cấu trúc nhánh B bằng bằng chứng dương, không đụng engine).

### V8 = A2 + A3

- Tier1 **67,4%** (gần mục tiêu 70%), `đúng < t1` **24,8%** (đạt mục tiêu < 25%), `lr @ Tier1=70%` **0,769** (đạt ≥ 0,75).
- Nhưng `under@T1` 1,02% và LỌT 67 — phần tăng so với A3 đơn thuần là do A2. **Chỉ triển khai khi A2 được ký.**

---

## 3. Kết luận

| # | Kết luận | Hành động |
|---|---|---|
| 1 | **A3 là cải tiến Lối A duy nhất có giá trị kỹ thuật thật** — qua mọi hard-gate, cải thiện cả calibration lẫn tradeoff. | Regenerate `pha4_model.json` qua chạy lại Pha 4 → Pha 5 đầy đủ với feature `clean_evidence`; versioned + git head + rules hash. |
| 2 | **A2 (domain t1) không cải thiện đường cong** — chỉ dịch điểm vận hành, đổi leak-recall lấy Tier1%. | Trình Chủ sở hữu sản phẩm DLP: chấp nhận LỌT hr +17 file để lấy Tier1 hr +19 điểm %? |
| 3 | **A1 bác bỏ** — corroboration sai dấu. Lối A **hết headroom cho Nhóm 1 nhánh A** trong telemetry hiện tại (khớp dự đoán §8 #2, §9 #4 của báo cáo gốc). | Chuyển sang Lối B. |
| 4 | Ngay cả V8, `lr @ Tier1=70%` chỉ 0,77 — **vẫn dưới target 0,90**. Mâu thuẫn ngân sách phễu (§5.4) **không giải được bằng Lối A**. | **Lối B là bắt buộc** để đạt cả 2 KPI: engine phải để lại dấu vết under-classification (B1) + vá coverage ruleset (B2). |

**Tóm tắt cho lãnh đạo:** Lối A thu hẹp Nhóm 1 (file đúng bị điểm thấp) từ 36% xuống ~25–30% và nhích leak-recall @ 70% Tier1 từ 0,73 lên 0,77 — hữu ích nhưng không đủ. Nhóm 214 file rò lọt tự tin sai (Nhóm 2) **hầu như không đụng được** nếu không sửa engine (Lối B).

---

## 4. Truy vết

| Đầu ra | Nội dung |
|---|---|
| `pha2out/pha8_result.json` | hệ số A1/A3 refit, p-value, dấu, Platt mới, bảng đánh giá holdout đầy đủ |
| `scripts/notebooks/pha8_improve.py` | script tái lập (statsmodels, cross-fit, đánh giá) |
| `tailieu/ke-hoach-cai-thien-file-confidence.md` | kế hoạch gốc (Lối A + Lối B) |

Ruleset freeze `4c697c7`. A3 cần regenerate model chính thức trước khi vào production.
