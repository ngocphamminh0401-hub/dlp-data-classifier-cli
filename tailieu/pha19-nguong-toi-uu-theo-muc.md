# Pha 19 — Ngưỡng tối ưu theo predicted_level: under<2%, accuracy>90%, coverage>50%

**Ngày:** 2026-09-15
**Mục tiêu:** chọn cơ chế giữ file ở Lớp 1 (regexing, không qua LLM) sao cho đồng thời:
under-classification ≤ ~2%, accuracy ≥ 90%, coverage ≥ 50%.
**Model dùng:** Nhánh A = `pha4a_model.json` (target `not_under`, đã revert) + Nhánh B =
`pha4_model.json` (Pha 17, có Lối B, giữ nguyên — đã xác nhận cải thiện thật ở bước trước).
**Script:** `scripts/notebooks/pha19_level_threshold_optimize.py`. Không đụng engine/rules/
`pha10_refit.json`. Không gọi LLM.

## 1. Bước 1 — ngưỡng toàn cục (1 số T1 cho mọi file): KHÔNG đạt

Quét T1 trên holdout, không tìm được điểm nào thoả cả 3 ràng buộc — luôn phải đánh đổi 1 trong 3:

| T1 | coverage | accuracy | under |
|---|---|---|---|
| 0,94 | 57,6% | 87,5% | 1,7% |
| 0,92 | 67,7% | 87,5% | 2,9% |
| 0,90 | 81,9% | 86,0% | 3,7% |

Ở vùng coverage>50%, accuracy luôn dưới 90% (85-87,5%) — 1 ngưỡng duy nhất không đủ phân biệt.

## 2. Bước 2 — ngưỡng riêng theo `predicted_level`: ĐẠT

**Lý do kỹ thuật:** rủi ro "under" không đồng đều theo mức engine dự đoán. File dự đoán
**RESTRICTED** (mức cao nhất) **không thể "under"** (không có mức cao hơn để lọt) — giữ toàn bộ nhóm
này ở Lớp 1 luôn an toàn tuyệt đối về under. Rủi ro dồn vào nhóm dự đoán PUBLIC/INTERNAL/CONFIDENTIAL.
→ Thay 1 ngưỡng toàn cục bằng **4 ngưỡng `T[predicted_level]`**, tối ưu ĐỒNG THỜI (không ép riêng từng
nhóm) để tối đa hoá coverage với ràng buộc TOÀN CỤC under≤2% và accuracy≥90%.

**Cách chọn** (tránh lộ dữ liệu holdout): quét lưới thô (bước 0,02) trên **train+validation**, sau đó
tinh chỉnh cục bộ (coordinate ascent, bước 0,002) từng ngưỡng — rồi **kiểm định lại trên holdout**
(chưa từng dùng để chọn ngưỡng).

### Công thức cuối

```
giữ Lớp 1  ⇔  FileConfidence(file) ≥ T[predicted_level(file)]

T[PUBLIC]        = 0,889
T[INTERNAL]      = 0,975
T[CONFIDENTIAL]  = 0,961
T[RESTRICTED]    = 0,001   (~giữ toàn bộ — không thể under ở mức cao nhất)
```

### Kết quả trên train+validation (chọn ngưỡng)

| coverage | accuracy | under |
|---|---|---|
| 65,6% | 90,1% | 1,9% |

### Kiểm định trên HOLDOUT (out-of-sample, KHÔNG dùng để chọn ngưỡng)

| coverage | accuracy | over | under |
|---|---|---|---|
| **63,8%** | **92,1%** | 6,5% | **1,4%** |

**✅ ĐẠT cả 3 mục tiêu**: coverage 63,8%>50%, accuracy 92,1%>90%, under 1,4%<2% — và số liệu holdout
thực ra **tốt hơn** số liệu train+validation dùng để chọn ngưỡng (không có dấu hiệu overfit ngưỡng).

### Breakdown theo mức (holdout)

| predicted_level | n | giữ Lớp 1 | % giữ | T áp dụng |
|---|---|---|---|---|
| PUBLIC | 792 | 500 | 63,1% | 0,889 |
| INTERNAL | 1.063 | 747 | 70,3% | 0,975 |
| CONFIDENTIAL | 1.027 | 266 | 25,9% | 0,961 |
| RESTRICTED | 899 | 898 | 99,9% | 0,001 |

**Đọc kết quả:** RESTRICTED giữ gần như 100% (đúng thiết kế — an toàn tuyệt đối). INTERNAL giữ được
70,3% dù ngưỡng T=0,975 nghe có vẻ cao — vì `not_under` tự nhiên cho conf cao khi engine "không rò lọt",
và INTERNAL ít rủi ro hơn PUBLIC (khoảng cách tới mức cao nhất ngắn hơn). CONFIDENTIAL bị giữ chặt nhất
(chỉ 25,9%) — đây là nhóm rủi ro under cao (chỉ cách RESTRICTED 1 bậc, dễ "suýt" bỏ sót RESTRICTED).

## 3. So với Layer 1 hiện tại (T1=0,95 toàn cục, dùng pipeline Pha 12-16)

Chính sách theo mức này là một CƠ CHẾ MỚI (chưa từng dùng trong pipeline), khác cả 2 công thức so ở
Pha 18. Coverage 63,8% CAO HƠN hẳn mọi điểm trong Bước 1 mà vẫn giữ under thấp — đây là lợi ích thực từ
việc tận dụng đặc điểm "RESTRICTED không thể under" mà ngưỡng toàn cục bỏ lỡ.

## 4. Giới hạn & việc chưa làm

- Đây vẫn là đánh giá **Layer 1 đơn lập** (không có Lớp 2/LLM bù) — giống Pha 18.
- Chưa áp A-floor/routing V2 (Pha 7-9-10).
- **CHƯA lan toả xuống `pha10_refit.json`/pipeline Pha 12-16** — nếu muốn áp dụng thật, cần thay đổi
  logic routing production để đọc `predicted_level` và tra bảng `T[level]` (hiện routing chỉ dùng 1
  `conf >= T1` toàn cục).
- Ngưỡng chọn trên train+validation (21.762 file), kiểm định 1 lần trên holdout (3.781 file) — nếu muốn
  chắc chắn hơn, có thể lặp lại trên cross-validation nhiều fold (chưa làm, out of scope).
- Không đảm bảo tổng quát hoá cho domain cụ thể (chưa tách `T[level, domain]`) — có thể cải thiện thêm
  nếu cần, nhưng đã đạt mục tiêu nên chưa cần thiết.

## Kết quả thô

`pha2out/pha19_level_threshold.json` — T_LEVEL + metrics đầy đủ.
