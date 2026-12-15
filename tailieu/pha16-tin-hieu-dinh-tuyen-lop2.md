# Pha 16 — Định tuyến Lớp 2 theo tín hiệu đáng ngờ (thay ngưỡng conf thô)

**Ngày:** 2026-09-15 (bản đầu, 6 tín hiệu) → cập nhật cùng ngày sau **rescan Pha 2** (đủ 8 tín hiệu).
**Câu hỏi:** thay vì route mọi file `conf < T` xuống Lớp 2 (Pha 12-15), chỉ route file có tín
hiệu đáng ngờ cụ thể — biến Lớp 2 thành lớp xử lý rủi ro thay vì xử lý mọi file confidence thấp.
**Script:** `scripts/notebooks/pha16_signal_routing.py`. **Không gọi lại LLM** (dùng cache
`pha12_l2_preds.jsonl`), **không đổi** `internal/engine/` (chỉ chạy scanner đã instrument sẵn để
rescan), không đụng `rules/`, `pha10_refit.json`.

## 0. Rescan Pha 2 (đã làm)

2 counter "Lối B" thêm 2026-09-14 vào `telemetry.go` — `always_secret_lexicon_hit_no_rule`,
`identifier_volume_near_gate` — nằm trong thay đổi CHƯA COMMIT của `internal/engine/classifier.go` +
`internal/scanner/scanner.go`. Đã kiểm tra `git diff`: thay đổi **chỉ thêm `tel.X++`** tại nhánh
probe/near-miss có sẵn, KHÔNG đổi `maxLevel`/`events`/logic classification — an toàn để rescan bằng
working tree hiện tại.

Đã chạy lại:
```
go run scripts/pha2_collect.go --root rawdata --out pha2out
go run scripts/pha2_split.go --in pha2out/features.jsonl --out pha2out
```
Kết quả khớp Pha 2 gốc (xác nhận classification không đổi): 25.533 OK / 10 ERROR (zlib), branch
A=19676/B=5857/short=10, GT=PRED 21.500, over 2.232, under 1.811, split 8972/1934/1894 (70/15/15,
forcedTrain=63). 2 cột mới đã có data: `always_secret_lexicon_hit_no_rule` fire 2,4% (605/25.543),
`identifier_volume_near_gate` fire 49,0% (12.519/25.543, nhưng phân phối lệch mạnh về 0 — median 0,04,
p95=0,1, max=0,94 trong nhóm >0) → dùng thêm biến thể ngưỡng chặt `≥0,5`.

## 1. Từng tín hiệu đơn — prevalence, precision, recall (holdout 3.781 file, không phụ thuộc conf/LLM)

| tín hiệu | n fire | prevalence | precision (fire → thật under) | recall (bắt được % rò rỉ) |
|---|---|---|---|---|
| `match_count_0` | 381 | 10,1% | 6,3% | 9,9% |
| `scs_and_le_internal` (Pha13 đã dùng) | 66 | 1,7% | **60,6%** | 16,5% |
| `hr_lexicon_no_rule` | 532 | 14,1% | 6,4% | 14,0% |
| `escalation_near_miss` | 10 | 0,3% | **0,0%** | 0,0% |
| `compound_near_miss` | 832 | 22,0% | 11,9% | **40,7%** |
| `validator_fail_in_ctx` | 155 | 4,1% | 1,3% | 0,8% |
| `always_secret_no_rule` (mới, rescan) | 68 | 1,8% | 5,9% | 1,6% |
| `identifier_volume_near_gate` >0 (loose, mới) | 1.910 | 50,5% | 3,6% | 28,0% |
| `identifier_volume_near_gate` ≥0,5 (strict, mới) | 0 | 0,0% | — | 0,0% |

**Đọc số liệu:**
- **`escalation_near_miss_score` gần như chết** — 0,3% fire, precision 0%. Khớp ghi chú Pha 13 §4.4.
- **`match_count_0`**: precision thấp (6,3%) — xác nhận lại kết luận Pha 13 (0-match hiếm khi là rò rỉ).
- **`scs_and_le_internal`**: vẫn là tín hiệu **precision cao nhất** (60,6%), recall khiêm tốn (16,5%).
- **`compound_near_miss`**: **recall cao nhất** (40,7%) toàn bộ 8 tín hiệu, nhưng precision chỉ 11,9%.
- **`always_secret_no_rule` (tín hiệu mới, kỳ vọng cao nhất theo thiết kế) LẠI YẾU**: chỉ 68 file fire
  trên toàn holdout, precision 5,9%, recall 1,6% — **không đạt kỳ vọng "nhắm đúng nhóm rủi ro cao nhất"**.
  Nguyên nhân khả dĩ: `alwaysSecretLexicon` (từ khóa "mã cvv/mã otp/access token/rửa tiền"...) hiếm khi
  xuất hiện dạng văn bản tự nhiên mà KHÔNG kèm rule tương ứng match — tức rule `credit_card_001` v.v. đã
  coverage tốt các trường hợp có từ vựng này, near-miss thật sự hiếm.
- **`identifier_volume_near_gate`**: biến thể **loose (>0) quá rộng** (50,5% quần thể, precision 3,6% —
  gần như vô nghĩa làm gate). Biến thể **strict (≥0,5) fire 0 file trên holdout** — ngưỡng cắt quá cao so
  với phân phối thực tế (max quan sát 0,94 nhưng cực hiếm, hầu hết < 0,1). Cả 2 ngưỡng đều không dùng
  được — cần thiết kế lại thang đo (vd. chuẩn hoá theo % khoảng cách tới threshold thay vì tỷ lệ thô) nếu
  muốn tín hiệu này có ý nghĩa.

## 2. OR 8 tín hiệu (bỏ biến thể loose của identifier_volume) — route thuần theo tín hiệu, không ngưỡng conf

- route% = **46,2%** (1.746/3.781) — vẫn CAO HƠN baseline `conf<0.95` (39,3%).
- precision = 9,0%. recall = **65,0%** (không đổi so với bản 6 tín hiệu — 2 tín hiệu mới không đóng góp
  thêm recall đáng kể, vì `identifier_volume_near_gate_strict` fire 0 file và `always_secret_no_rule`
  hầu như trùng lặp với các tín hiệu khác).
- 660 file (17,5%) fire tín hiệu nhưng `conf≥0,95` → chưa có nhãn LLM, chưa đo được nếu áp dụng thật.

## 3. So chính sách route đầy đủ (cap +1 bậc, escalate-only), trong vùng có nhãn LLM

| policy | route% | accuracy | over | under | leak-recall toàn cục |
|---|---|---|---|---|---|
| baseline `conf<0.95` (Pha 12) | 39,3% | 78,6% | 18,9% | 2,5% | **0,605** |
| routeA `conf<0.95 & (pred≤INT∨scs)` (Pha 13) | 32,2% | 79,2% | 18,2% | 2,6% | 0,601 |
| tín hiệu (OR 8) & conf<0.95 | 28,7% | 78,7% | 17,2% | 4,1% | 0,366 |
| tín hiệu (OR 8) thuần, không gate conf [*] | 46,2% | 78,7% | 17,2% | 4,1% | 0,366 |
| tín hiệu (OR 8) ∨ conf<0.80 | 49,1% | 79,0% | 17,8% | 3,1% | 0,510 |
| **routeA ∨ (compound_near_miss & conf<0.95)** | 38,6% | 78,6% | 18,9% | 2,6% | 0,601 |
| **routeA ∨ (always_secret_no_rule & conf<0.95)** | 32,2% | 79,2% | 18,2% | 2,6% | 0,601 |

[*] 660 file thiếu nhãn LLM, giữ nguyên nhãn engine khi tính, không suy diễn.

**leak-recall theo mức (rò rỉ engine bỏ sót) — các policy mở rộng KHÔNG cải thiện so với routeA gốc:**

| mức bỏ sót | baseline | routeA (Pha13) | OR8 & conf<0.95 | routeA∨compound_nm | routeA∨always_secret |
|---|---|---|---|---|---|
| INTERNAL (n=84) | 0,869 | 0,869 | **0,238** | 0,869 | 0,869 |
| CONFIDENTIAL (n=36) | 0,528 | 0,528 | 0,528 | 0,528 | 0,528 |
| RESTRICTED (n=123) | 0,447 | 0,439 | 0,407 | 0,439 | 0,439 |

## 4. Kết luận (đã kiểm chứng với đủ 8/8 tín hiệu)

1. **Không tín hiệu near-miss nào (kể cả 2 tín hiệu mới rescan) đủ mạnh để thay ngưỡng `conf<T`.**
   OR 8 tín hiệu vẫn route NHIỀU hơn baseline (46,2%>39,3%) mà leak-recall vẫn sụp (0,605→0,366) — cùng
   nguyên nhân đã thấy ở bản 6 tín hiệu: rò rỉ mức INTERNAL không tương quan với các near-miss counter
   hiện có (0,869→0,238 khi gate theo tín hiệu).
2. **2 tín hiệu mới (`always_secret_no_rule`, `identifier_volume_near_gate`) KHÔNG cứu được kết luận** —
   trái với kỳ vọng ban đầu ("nhắm đúng nhóm rủi ro cao nhất"), cả hai đều fire quá hiếm (68 và 0 file
   strict) hoặc quá rộng vô nghĩa (1.910 file loose) để đóng góp recall. Thử mở rộng routeA bằng 2 tín
   hiệu này (`routeA ∨ signal`) cho kết quả **giống hệt routeA gốc** — không lãi, không lỗ.
3. **`compound_near_miss` vẫn là tín hiệu khả dụng nhất** (recall 40,7% đơn lẻ) nhưng khi dùng để MỞ
   RỘNG routeA (`routeA ∨ (compound_near_miss & conf<0.95)`) cũng **không đổi leak-recall** (0,601→0,601)
   — vì tập file `compound_near_miss` bắt được phần lớn đã nằm trong routeA rồi (trùng lặp cao với
   `pred≤INTERNAL∨scs`), không phải phần bổ sung độc lập.
4. **`escalation_near_miss_score` xác nhận lại là vô dụng** (0,3% fire, precision 0%) — nên xem lại thiết
   kế (cửa sổ penumbra 300-900B) hoặc loại khỏi routing.
5. **routeA của Pha 13 (`conf<0.95 & (pred≤INTERNAL∨scs)`) vẫn là lựa chọn tốt nhất đã kiểm chứng** —
   không tín hiệu near-miss nào trong 8 tín hiệu hiện có (kể cả sau rescan) cải thiện được nó.

## 5. Khuyến nghị hành động

- **KHÔNG đổi routing hiện tại** (`conf<0.95 & (pred≤INT∨scs)`, Pha 13) — 8/8 tín hiệu near-miss đã thử
  đều không cải thiện leak-recall khi dùng để mở rộng hoặc thay thế.
- **Nguyên nhân gốc vẫn là Pha 13 §1.E/Pha 8 đã chỉ ra**: rò rỉ INTERNAL "âm thầm" không để lại near-miss
  telemetry nào — cần **coverage ruleset** (thêm rule/threshold mới) chứ không phải **routing tinh vi
  hơn** để bắt được nhóm này. Đây là giới hạn của cách tiếp cận "tín hiệu near-miss", không phải lỗi
  thực thi phân tích.
- Nếu muốn tiếp tục hướng tín hiệu: cần **thiết kế lại** `identifier_volume_near_gate` (thang đo hiện
  không phân biệt được "gần ngưỡng" theo cách hữu ích) và điều tra tại sao `always_secret_no_rule` hiếm
  hơn kỳ vọng (có thể coverage rule nhóm always-secret đã đủ tốt, không phải blind spot như giả định).
- KHÔNG đụng engine/ruleset/threshold `T_DOWN` — thuần phân tích, giữ kỷ luật Pha 13/14/15.

## Kết quả thô

`pha2out/pha16_signal_routing.json` — chi tiết per-signal + policy compare (JSON đầy đủ, bản cập nhật
sau rescan).
