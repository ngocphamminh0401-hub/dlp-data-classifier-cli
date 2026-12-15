# Pha 14 — Quét lại threshold routing trên holdout (maximize accuracy s.t. over ≤ 12%)

**Ngày:** 2026-09-14
**Input:** holdout 3.781 file (`pha2out/features_split.jsonl`, split=holdout), FileConfidence
V-PHA10 (`pha2out/pha10_refit.json`), cache nhãn LLM Pha 12 full 1.487 file `conf<0.95`
(`pha2out/pha12_l2_preds.jsonl`) — **không gọi lại LLM**.
**Script:** `scripts/notebooks/pha14_route_scan.py` → `pha2out/pha14_route_scan.json`.

## 1. Đề bài và lý do chọn cách làm

Bài toán: chọn ngưỡng route xuống Lớp 2 (`T_DOWN`) và policy định tuyến sao cho
**maximize accuracy, subject to over-classification ≤ 12%**, đồng thời báo cáo leak-recall
và tỷ lệ route→Lớp2 tại điểm chọn (không phải ràng buộc, chỉ để giám sát).

- Vì cache `pha12_l2_preds.jsonl` được sinh với `T1=0.95` (Pha 12 chạy FULL quần thể
  `conf<0.95`), **mọi threshold ≤ 0.95 đều mô phỏng được không cần gọi lại LLM** — đúng
  phương pháp Pha 13 đã dùng (`route.py`/`route2.py`, không còn trong repo vì nằm ở scratchpad
  phiên trước → viết lại thành `pha14_route_scan.py`, dùng persistent tại `scripts/notebooks/`).
- Kỷ luật LLM áp dụng: **escalate-only** (`final = max(engine, llm)`) và tùy chọn **cap +1 bậc**
  (`final = min(final, engine+1)`) — đúng theo Pha 13 §2.3 mục (1)(2). **Không** áp cổng
  RESTRICTED theo `matched_rule` vì cache Pha 12 chưa lưu field này (đã ghi rõ trong Pha 13).
- Hai predicate route-down được quét cùng lúc:
  - `v1`: `conf < T_DOWN` (mọi file, baseline Pha 12/13 mục 1.A).
  - `routeA`: `conf < T_DOWN AND (predicted_level ≤ INTERNAL OR special_category_signals ≠ ∅)`
    (predicate "miễn phí" Pha 13 mục 1.B, giảm khối lượng route mà không đổi leak-recall).
- **Khác biệt so với Pha 13**: Pha 13 chỉ quét `T ∈ {0.70…0.95}` và kết luận "đơn điệu, không
  điểm gãy". Task hôm nay mở rộng lưới xuống tới `T=0` (không route file nào — tương đương giữ
  nguyên engine) để tìm đúng cực trị theo đúng nghĩa "maximize accuracy". Việc mở rộng này lộ ra
  một **đỉnh accuracy cục bộ quanh T≈0.55–0.65**, không đơn điệu toàn cục như Pha 13 từng thấy
  (kết luận đó chỉ đúng trong đoạn `[0.70, 0.95]` được quét khi đó).

## 2. Cách thực hiện (tác động vào đâu)

- **Không đụng engine/ruleset/công thức FileConfidence** — đúng ràng buộc khóa ruleset ở
  commit `4c697c7` (xem `chot-pham-vi-ky-thuat-prior-pha2.md`). Toàn bộ việc quét chỉ đọc
  2 file JSON/JSONL có sẵn (`features_split.jsonl`, `pha12_l2_preds.jsonl`) và mô hình
  Pha 10 (`pha10_refit.json`) để tính lại `conf` — sao chép nguyên hàm `conf_row` từ
  `pha12_holdout_pipeline.py` để đảm bảo tái lập đúng con số Pha 12 (đã đối chiếu: N=3.781,
  route 39.3% tại T=0.95 khớp báo cáo Pha 12).
- File mới tạo: `scripts/notebooks/pha14_route_scan.py` (script quét), `pha2out/pha14_route_scan.json`
  (kết quả máy đọc), file báo cáo này.
- Môi trường chạy: venv tạm trong scratchpad phiên (numpy/pandas) — không phải venv persistent
  của repo (repo không có `.venv`).

## 3. Kết quả quét (lưới 25 giá trị T_DOWN × 2 predicate × {escalate, escalate+cap1})

| predicate | cap+1 | T_DOWN | accuracy | over | under | route→L2 | leak-recall toàn cục |
|---|---|---|---|---|---|---|---|
| v1 | ✗ | 0.95 | 77.8% | 19.8% | 2.4% | 39.3% | 0.63 |
| v1 | ✗ | 0.80 | 84.3% | 11.1% | 4.5% | 7.1% | 0.30 |
| v1 | ✓ | 0.70 | 85.2% | 9.6% | 5.2% | 3.5% | 0.19 |
| **v1** | **✓** | **0.62** | **85.3%** | **9.2%** | **5.5%** | **2.2%** | **0.14** |
| v1 | ✓ | 0.50 | 85.2% | 9.0% | 5.8% | 1.7% | 0.10 |
| v1 | ✓ | 0.00 (không route) | 84.7% | 8.9% | 6.4% | 0% | 0.00 |

(routeA cho số gần như trùng v1 ở vùng T thấp — vì ở T≤0.7 hầu hết file route xuống đã tự
nhiên thỏa `pred≤INTERNAL ∨ scs≠∅`, predicate không còn tác dụng lọc thêm nhiều.)

**80/100 cấu hình trong lưới thỏa `over ≤ 12%`.**

### ★ Cấu hình tối ưu theo ĐÚNG đề bài (max accuracy, s.t. over≤12%)
```
predicate = v1 (conf < T_DOWN, không cần lọc thêm)
cap +1 bậc = có
T_DOWN = 0.62
→ accuracy = 85,3%   over = 9,2%   under = 5,5%   route→Lớp2 = 2,2%
   leak-recall toàn cục = 0,14
   leak-recall theo mức bỏ sót: INTERNAL 0,19 (n=84) · CONFIDENTIAL 0,39 (n=36) · RESTRICTED 0,04 (n=123)
```

## 4. Cảnh báo quan trọng — đọc trước khi áp dụng

Điểm tối ưu theo đúng nghĩa toán học của đề bài hôm nay **gần như vô hiệu hóa vai trò
chống rò rỉ của Lớp 2**:

- Route xuống Lớp 2 chỉ còn **2,2%** file (so với baseline hiện tại 39,3%).
- **Leak-recall RESTRICTED chỉ còn 0,04** (4%) — tức 118/123 file bị bỏ sót ở mức nguy hại
  cao nhất (khóa mã hóa, hồ sơ y tế đặc biệt...) **không được Lớp 2 cứu**. So với baseline
  hiện tại (0,49) và target Pha 13 đã đề xuất (**≥ 0,80**), đây là một bước lùi rất lớn.
- Lý do toán học: đa số file bị engine bỏ sót có `conf` **không hề thấp** (engine "tự tin sai"),
  nên hạ `T_DOWN` xuống dưới ngưỡng tối ưu-accuracy sẽ không route được các file đó xuống LLM
  nữa — route ít hơn giúp accuracy nhích lên (vì tránh được các lần LLM escalate sai trên file
  vốn đã đúng) nhưng đổi bằng việc gần như bỏ hẳn khả năng bắt rò rỉ.
- Đây chính là bằng chứng số cho kết luận Pha 13 §4.1: **một target accuracy/over toàn cục
  duy nhất không kiểm soát được rủi ro theo mức** — cần ràng buộc leak-recall RIÊNG cho
  RESTRICTED (Pha 13 đã đề xuất ≥ 0,80) nếu không muốn threshold "tối ưu" biến Lớp 2 thành
  hình thức.

**Khuyến nghị**: nếu chấp nhận đánh đổi này (accuracy thuần túy là mục tiêu duy nhất, không
ràng buộc leak-recall), `T_DOWN=0,62 + cap+1` là điểm chốt đúng đề bài. Nếu vẫn cần Lớp 2 có
tác dụng chống rò rỉ RESTRICTED (khuyến nghị Pha 13), nên chốt ở vùng
**T_DOWN∈[0,90–0,95]** (accuracy 80,6–77,8%, over 16,3–19,8% — **vượt trần 12%**), tức: **với
dữ liệu và mô hình Lớp 2 hiện có, "over≤12%" và "leak-recall RESTRICTED có ý nghĩa" là hai mục
tiêu KHÔNG đồng thời đạt được chỉ bằng chọn threshold** — cần cổng RESTRICTED theo `matched_rule`
hoặc ensemble model (Pha 13 Bước 2–3) trước khi hạ over xuống 12% mà không hi sinh leak-recall.

## 5. Không thay đổi

- Không sửa `internal/engine/`, `rules/`, công thức FileConfidence (`pha10_refit.json`).
- Không route lại pipeline thật (`pha12_holdout_pipeline.py` chưa đổi) — đây là bước phân tích/
  mô phỏng (Bước 1, Pha 13 kế hoạch), chưa "chốt" tham số production.
