# Pha 18 — So sánh Lớp Regexing (Layer 1) trên các ngưỡng: công thức CŨ vs MỚI (Pha 17)

**Ngày:** 2026-09-15 (bản đầu) → **ĐÃ SỬA LỖI cùng ngày, số liệu bên dưới là bản đúng.**

> ⚠️ **Lỗi đã phát hiện & sửa**: bản chạy đầu tiên có lỗi độ ưu tiên toán tử ở dòng tính `train_A`
> (`(df["split"]=="train") & df["branch"]=="A"` — thiếu ngoặc quanh `df["branch"]=="A"`; vì `&` có độ ưu
> tiên CAO HƠN `==` trong Python, biểu thức bị hiểu thành `((...) & df["branch"]) == "A"`, khiến `train_A`
> RỖNG). Hệ quả: feature `risk` (Nhánh A) dùng precision default đồng nhất cho mọi rule thay vì đo thật
> từ `train_A`, làm sai `conf_old`/`conf_new` ở MỌI ngưỡng. Đã sửa (thêm ngoặc), chạy lại, bảng dưới là số
> liệu ĐÃ SỬA. Phát hiện nhờ đối chiếu với script rút gọn `pha18b_layer_ratio.py` (viết đúng ngoặc ngay từ
> đầu) cho kết quả khác hẳn ở T1=0,95.

**Câu hỏi:** sau khi Pha 17 đổi target Nhánh A (`not_under`→`exact`) + refit Nhánh B (có Lối B thật),
Layer 1 (file giữ nhãn engine khi `conf≥T1`, KHÔNG qua LLM) có tốt hơn không, ở các ngưỡng khác nhau?
**Script:** `scripts/notebooks/pha18_layer1_threshold_eval.py`. **Không đụng** `pha10_refit.json`,
`internal/engine/`, `rules/`. Không gọi LLM.

## 0. Cách so sánh — cô lập đúng biến "đổi target y"

`pha10_refit.json` (nguồn `conf` của pipeline Pha 12-16) đã cộng thêm A-floor + routing V2 (Pha 7-9-10)
— không liên quan câu hỏi Pha 17. Để so sánh SẠCH, cả 2 công thức (cũ/mới) trong Pha này chỉ dùng
**thuần `sigmoid(z_A)` / `sigmoid(z_B)`+Platt**, đúng những gì `pha4_fit.py`/`pha4a_fit.py` tự sinh ra
— không A-floor, không routing V2. Platt (2 tham số a,b) được **fit MỚI trên validation cho từng model**
(không tái dùng Platt cũ đã lồng trong pha10), để công bằng giữa 2 công thức.

- **Model CŨ**: `pha4a_model_..._20260904T092008Z.json` (target `not_under`) +
  `pha4_model_..._20260904T081026Z.json` (trước Lối B).
- **Model MỚI**: `pha4a_model.json` (target `exact`) + `pha4_model.json` (Pha 17, có Lối B).
- Platt fit: CŨ (a=0,959, b=0,121) — MỚI (a=1,135, b=−0,137).
- Holdout dùng được: 3.781 file (branch A=2.937, B=844, short=0, error=0).

## 1. Quét ngưỡng T1 — Layer 1 thuần (route = giữ engine nếu `conf≥T1`) — SỐ LIỆU ĐÃ SỬA LỖI

| T1 | coverage cũ | acc cũ | over cũ | under cũ | coverage mới | acc mới | over mới | under mới |
|---|---|---|---|---|---|---|---|---|
| 0,99 | 9,0% | 95,6% | 4,4% | 0,0% | 0,0% | — | — | — |
| 0,98 | 19,0% | 97,4% | 2,6% | 0,0% | 1,7% | **100,0%** | 0,0% | 0,0% |
| 0,97 | 37,9% | 91,4% | 7,9% | 0,6% | 4,5% | 97,7% | 0,0% | 2,3% |
| 0,96 | 47,7% | 86,6% | 12,6% | 0,8% | 12,6% | **98,5%** | 0,0% | 1,5% |
| 0,95 | 49,4% | 86,4% | 12,4% | 1,2% | 17,8% | **98,7%** | 0,0% | 1,3% |
| 0,94 | 54,0% | 87,1% | 11,6% | 1,4% | 25,2% | 97,2% | 0,2% | 2,6% |
| 0,93 | 65,1% | 87,2% | 10,0% | 2,8% | 29,4% | 96,3% | 0,2% | 3,5% |
| 0,90 | 80,2% | 86,0% | 10,4% | 3,6% | 43,8% | 94,9% | 1,0% | 4,1% |
| 0,87 | 83,2% | 86,1% | 10,1% | 3,8% | 59,0% | 94,0% | 1,2% | 4,8% |
| 0,85 | 85,8% | 86,0% | 10,0% | 4,0% | 65,7% | 93,6% | 1,5% | 5,0% |
| 0,82 | 89,9% | 86,0% | 9,6% | 4,4% | 70,2% | 92,5% | 1,8% | 5,8% |
| 0,80 | 90,6% | 85,9% | 9,5% | 4,6% | 72,3% | 92,1% | 1,9% | 6,0% |
| 0,75 | 91,7% | 85,6% | 9,4% | 5,0% | 83,3% | 90,2% | 4,1% | 5,7% |
| 0,70 | 93,3% | 85,4% | 9,2% | 5,4% | 85,4% | 90,0% | 4,2% | 5,8% |
| 0,50 | 94,6% | 85,2% | 9,1% | 5,8% | 90,3% | 87,9% | 5,5% | 6,7% |

## 2. So tại coverage tương đương (~70%, mốc quen thuộc Pha 8)

| công thức | T1 cần để đạt ~70% | coverage | accuracy | over | under |
|---|---|---|---|---|---|
| **CŨ** | 0,914 | 70,2% | 87,7% | 9,5% | 2,9% |
| **MỚI** | 0,823 | 69,9% | **92,6%** | **1,6%** | 5,8% |

## 2b. Tỉ lệ Lớp 1 / Lớp 2 tại ngưỡng vận hành chuẩn T1=0,95 (Pha 12-16)

(đo trực tiếp bằng script rút gọn `pha18b_layer_ratio.py`, khớp đúng dòng T1=0,95 ở bảng §1)

| công thức | Lớp 1 (regexing, giữ nhãn engine) | Lớp 2 (route xuống LLM) |
|---|---|---|
| **CŨ** | 1.866/3.781 = **49,4%** | 1.915/3.781 = 50,6% |
| **MỚI** | 673/3.781 = **17,8%** | 3.108/3.781 = 82,2% |

Ở đúng ngưỡng T1=0,95 hiện dùng trong pipeline, công thức MỚI route NHIỀU HƠN xuống Lớp 2 (82,2% vs
50,6%) — vì target `exact` khắt khe hơn nên model "dè dặt" hơn nhiều ở việc cho điểm tự tin ≥0,95 (xem
§3.1). Muốn giữ khối lượng Lớp 1 tương đương cũ, cần hạ `T1` cho công thức mới (xem §2: T1≈0,82 cho
cùng ~70% coverage).

## 3. Kết luận

1. **Ở vùng ngưỡng cao (T1≥0,90), công thức MỚI có phân phối "cô đặc" hơn hẳn**: coverage thấp hơn cũ
   rất nhiều ở CÙNG ngưỡng (vd T1=0,95: cũ 49,4% vs mới 17,8%) nhưng **accuracy trong nhóm đó gần như
   tuyệt đối** (97-100%, over≈0%). Nguyên nhân: target `exact` khắt khe hơn (y=1 rate 82,9% vs 93,9% của
   `not_under`, xem Pha 17 §2) → model chỉ cho "rất tự tin" khi file thực sự chắc chắn đúng cả 2 chiều,
   không còn dễ đạt ngưỡng cao chỉ vì "không rò lọt". **Hệ quả trực tiếp**: nếu GIỮ NGUYÊN `T1=0,95` hiện
   dùng trong pipeline, công thức mới sẽ route tới **82,2%** file xuống Lớp 2 (so với 50,6% của công thức
   cũ) — tăng tải LLM đáng kể, cần hạ `T1` nếu muốn giữ khối lượng Lớp 1 tương đương (§2b).
2. **Ở coverage tham chiếu ~70% (mốc Pha 8, so bằng cách hạ T1 phù hợp cho từng công thức)**: công thức
   MỚI vượt trội rõ rệt — accuracy cao hơn nhiều (92,6% vs 87,7%, +4,9 điểm%) VÀ **over-classification
   giảm rất mạnh** (1,6% vs 9,5%, giảm ~5,9 LẦN) — đúng kỳ vọng khi đổi target để không còn "cho qua"
   over miễn phí. **Đánh đổi**: under-classification cao hơn (5,8% vs 2,9%, +2,9 điểm%) — hợp lý vì model
   mới không còn ưu tiên tuyệt đối tránh rò lọt bằng mọi giá; mức tăng under vẫn nhỏ hơn nhiều mức giảm
   over về giá trị tuyệt đối.
3. **Ở coverage rất cao (≥90%, T1 thấp)**: khoảng cách 2 công thức thu hẹp nhưng công thức mới vẫn nhất
   quán tốt hơn (accuracy 87,9-90,0% vs 85,2-85,4%, over thấp hơn ở mọi điểm quét).
4. **Nhận định tổng thể**: công thức MỚI (Pha 17) **cải thiện rõ rệt** cho Layer 1, mạnh hơn đánh giá ban
   đầu (bản có lỗi) cho thấy — đặc biệt giảm over-classification rất mạnh ở mọi mức coverage. **Nhưng cần
   đi kèm việc HẠ ngưỡng T1** (từ 0,95 xuống ~0,82-0,85 tuỳ mục tiêu coverage) khi áp dụng, nếu không khối
   lượng route xuống Lớp 2/LLM sẽ tăng đột biến so với hiện tại.

## 4. Giới hạn & việc chưa làm

- Đây là so sánh **Layer 1 ĐƠN LẬP** (không có Lớp 2/LLM bù under) — số liệu ở đây KHÔNG trực tiếp là
  accuracy/leak-recall của toàn pipeline sản phẩm (Pha 12+), chỉ đo "engine tự đứng một mình tốt tới đâu
  ở từng ngưỡng conf".
- Chưa áp A-floor / routing V2 (Pha 7-9-10) cho model mới — nếu áp, số liệu có thể đổi (A-floor ép RESTRICTED
  luôn conf≥0,97, ảnh hưởng coverage ở ngưỡng cao).
- **Vẫn CHƯA lan toả model mới xuống `pha10_refit.json`** — muốn đưa vào routing/production thật (Pha
  12-16), cần refit lại toàn chuỗi Pha 5→7→9→10 trên model Pha 17 (đã nêu ở cuối báo cáo Pha 17).

## Kết quả thô

`pha2out/pha18_layer1_eval.json` — bảng đầy đủ (19 ngưỡng T1) + Platt params.
