# Pha 17 — Cải thiện công thức Nhánh A + B (đổi biến mục tiêu y → nhãn chính xác)

**Ngày:** 2026-09-15
**Yêu cầu:** đổi biến mục tiêu `y` của cả 2 nhánh FileConfidence sang "nhãn chính xác" (`exact`,
phạt cả over và under) thay vì cho phép over-classification "miễn phí" như Pha 8 đã đổi cho Nhánh A.
**Script:** `go run scripts/pha3_base_rate.go` (refresh β0 init) → `python scripts/notebooks/pha4_fit.py`
(Nhánh B) → `PHA4A_TARGET=exact python scripts/notebooks/pha4a_fit.py` (Nhánh A).
**Không đụng** `internal/engine/`, `rules/`. Dữ liệu đầu vào = `pha2out/features_split.jsonl` bản đã
rescan ở Pha 16 (có đủ 11 cột near-miss, gồm 3 cột Lối B mới).

## 0. Tình trạng target trước Pha 17 — 2 nhánh KHÔNG giống nhau

- **Nhánh A**: `PHA4A_TARGET` mặc định là **`not_under`** (`y=1 ⇔ gt_idx ≤ pred_idx`) từ lần retarget
  Pha "CẢI THIỆN Nhánh A" (2026-09-04) — coi over-classification là AN TOÀN cho phễu, chỉ phạt
  under-classify. → **Đây là "cả over" mà yêu cầu muốn bỏ.**
- **Nhánh B**: `y = (ground_truth_level == "PUBLIC")` — mục tiêu này **chưa từng cho phép "cả over"**,
  nó đã luôn là dạng khớp chính xác giả thuyết "file này thật là PUBLIC" (thiết kế gốc Pha 3/4). Không có
  gì phải đổi triết lý. Tuy nhiên: `pha4_fit.py` có sẵn 3 hệ số Lối B (`b9/b10/b11`, viết 2026-09-14)
  **chưa bao giờ được fit với dữ liệu thật** — bản `pha4_model.json` cũ chạy TRƯỚC rescan Pha 16, nên 3
  cột này khi đó rỗng/hằng số. → Nhánh B "cải thiện" ở Pha này = refit lần đầu có dữ liệu Lối B thật.

## 1. Nhánh B — refit trên data rescan (target không đổi, lần đầu có Lối B thật)

| hệ số | model cũ (04/09, không có Lối B) | model mới (15/09, có Lối B) |
|---|---|---|
| const (finance, ref) | 3,843 | 4,049 |
| b1 keyword_hit_no_match_primary | −0,981 | −0,791 |
| b4 proximity_reject | −5,292 | **−5,124** |
| b6 level_gate_downgrade | −1,200 | −0,973 |
| b7 doc_context_discount | −1,479 | −1,430 |
| b8 unstructured_numeric_density | −1,962 | −1,715 |
| **b9 always_secret_lexicon_no_rule** | *(không có cột)* | loại — p=0,350 (không ý nghĩa) |
| **b10 compound_near_threshold** | *(không có cột)* | loại — hằng số/0 trên toàn train-B (cấu trúc) |
| **b11 identifier_volume_near_gate** | *(không có cột)* | **−2,358** (p<0,0001) — **mạnh thứ 2** sau b4 |
| dom_healthcare / hr / insurance | −0,815 / −1,629 / −0,638 | −1,127 / −1,456 / −0,814 |
| n (train ∩ Nhánh B) | 4.128 | 4.128 (giống — không đổi corpus/split) |
| SANITY_OK | True | **True** |

**Phát hiện chính:** `identifier_volume_near_gate` — tín hiệu mà Pha 16 kết luận "vô dụng cho routing
tín hiệu-thô" (ngưỡng ≥0,5 fire 0 file, ngưỡng >0 quá rộng để làm gate nhị phân) — khi đưa vào **mô hình
logistic liên tục** (không cắt ngưỡng nhị phân, dùng φ(x) toàn dải) lại là **hệ số mạnh thứ 2** của toàn
công thức Nhánh B, đúng dấu, rất significant. Bài học: tín hiệu có thể vô dụng như gate nhị phân thô
nhưng vẫn hữu ích như biến liên tục trong công thức calibrate — 2 việc khác nhau.
`compound_near_miss_score` bị loại vì **hằng số 0 trên toàn Nhánh B** — hợp lý về cấu trúc: đây vốn là
tín hiệu "gần đủ điều kiện compound rule" (S2/Pha 8), mà compound rule cần ≥1 match thành phần, nên gần
như luôn đi kèm ≥1 match → rơi vào Nhánh A, không xuất hiện ở Nhánh B (không decisive match).
`always_secret_lexicon_hit_no_rule` không đủ mạnh trên Nhánh B (p=0,35) — khớp phát hiện Pha 16 (tín hiệu
này hiếm, 1,8-2,4% quần thể).

## 2. Nhánh A — đổi target `not_under` → `exact`

| hệ số | model cũ (`not_under`, 04/09) | model mới (`exact`, 15/09) |
|---|---|---|
| const (finance, ref) | 5,040 | 1,298 |
| γ1 base_score | loại — sai dấu | loại — sai dấu (vẫn) |
| **γ2 decisive_distinct_rules** | **loại — sai dấu** | **+3,252** (p<0,0001) — GIỮ được! |
| γ3 has_validator | loại — sai dấu | loại — sai dấu (vẫn) |
| γ4 risk | −9,733 | −7,055 |
| γ5 level_gate_downgrade | loại — p=0,082 (không ý nghĩa) | **−0,428** (p<0,0001) — GIỮ được! |
| γ6 unstructured_numeric | −1,666 | −0,344 |
| n (train ∩ Nhánh A, có decisive) | 13.243 | 13.243 (giống) |
| y=1 rate | 93,9% (not_under dễ đạt) | 82,9% (exact khắt khe hơn) |
| SANITY_OK | True | **True** |
| ECE (validation) | 0,0051 | 0,0327 |

**Phát hiện chính:** Đổi target `not_under`→`exact` giúp **2 hệ số corroboration trước đây bị loại vì
sai dấu/không ý nghĩa (γ2, γ5) giờ GIỮ ĐƯỢC, đúng dấu, rất significant** — đây chính là hiện tượng đã
ghi chú từ lần fit gốc 2026-09-04 (TRƯỚC khi Pha 8 retarget sang not_under): "corroboration là tín hiệu
UNDER-classify, không phải an toàn" khi đo bằng `not_under` (vì càng nhiều rule khớp → dễ leo thang quá
mức → "an toàn" theo not_under nhưng KHÔNG "chính xác" theo exact). Đổi sang `exact` khôi phục đúng vai
trò kỳ vọng của corroboration (nhiều rule độc lập khớp → tin cậy hơn, không chỉ "không rò lọt" mà "đúng
mức").
**Đánh đổi:** ECE tăng từ 0,005 → 0,033 — dự kiến, vì mục tiêu `exact` khó hơn (phải phân biệt đúng cả
over lẫn under, không được "cho qua" over-classify), quần thể y=1 giảm từ 93,9%→82,9%. 0,033 vẫn nằm
trong ngưỡng "ĐẠT" đã dùng ở Pha 5 (< 0,05).
`base_score`/`has_validator` vẫn loại ở cả 2 target — hạn chế đã biết từ lần fit gốc: base_score range
hẹp (0,6-1,0), has_validator âm vì hay đi cùng rule tài chính/ID dễ over-classify (không đổi theo target).

## 3. Kết luận

1. **Nhánh B**: refit thành công, thêm được 1 tín hiệu Lối B có ý nghĩa thống kê mạnh
   (`identifier_volume_near_gate`, hệ số mạnh thứ 2). 2 tín hiệu Lối B khác không đủ mạnh/không áp dụng
   được trên Nhánh B (theo đúng cấu trúc thiết kế, không phải lỗi).
2. **Nhánh A**: đổi target về `exact` giúp mô hình "nhìn thấy" đúng 2 tín hiệu corroboration (số rule
   độc lập khớp, level_gate_downgrade) mà bản `not_under` che mất — công thức giờ phản ánh đúng hơn
   "khả năng nhãn đúng thật", đổi lại ECE thô tăng (vẫn đạt ngưỡng).
3. Cả 2 model **SANITY_OK = True** — qua được kiểm định dấu kỳ vọng.

## 4. PHẠM VI CHƯA LÀM — quan trọng

Model mới (`pha4_model.json`, `pha4a_model.json`) **CHƯA được lan toả** tới:
- `pha5_calibrate.py` (ECE tổng thể + threshold quét theo ngân sách phễu 70/20/5/5).
- `pha7/pha9/pha10_refit.py` (kết hợp A+B, Platt calibration, chốt `pha10_refit.json` — nguồn `conf`
  dùng bởi TOÀN BỘ pipeline Pha 12-16 hiện tại).
- Threshold `T1=0.94`, `T_DOWN=0.95` (Pha 7/14) **được chốt cho model CŨ** — đổi target Nhánh A
  (không còn coi over là "miễn phí") sẽ đổi phân phối `conf` đáng kể, các threshold này **không còn
  đúng nghĩa** cho tới khi refit lại toàn chuỗi.
- **Khuyến nghị**: nếu muốn model mới đi vào production/routing thật, cần 1 Pha tiếp theo (đề xuất Pha
  18) chạy lại Pha 5→7→9→10 trên model A/B mới, đo lại ECE/threshold/leak-recall trước khi thay
  `pha10_refit.json` mà pipeline Pha 12+ đang dùng.

## Kết quả thô

`pha2out/pha4_model.json`, `pha2out/pha4_fit_report.md`, `pha2out/pha4a_model.json`,
`pha2out/pha4a_fit_report.md`, `pha2out/rule_precision_train.json`. Model cũ giữ trong
`pha2out/models/*_20260904*.json` (versioned, không bị xoá) để so sánh/rollback.
