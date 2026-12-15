# Pha 12 — Đánh giá pipeline 2 lớp (Regexing → LLM) trên HOLDOUT

**Ngày:** 2026-09-10
**Script:** `scripts/notebooks/pha12_holdout_pipeline.py`
**Kết quả máy:** `pha2out/pha12_result.json`, `pha2out/pha12_l2_preds.jsonl`, log `pha2out/pha12_rerun.log`

## 1. Cấu hình đã chạy

| Thành phần | Giá trị |
|---|---|
| Tập đánh giá | `features_split.jsonl` split=`holdout` — **3.781 file** (sau khi loại `branch=error`) |
| Lớp 1 (Regexing) | Engine hiện tại (ruleset khoá ở `4c697c7`), FileConfidence công thức V‑Pha10 (`pha10_refit.json`) |
| Ngưỡng định tuyến | **conf < 0.95 → đẩy xuống Lớp 2** |
| Lớp 2 (LLM) | **phi4-mini** (Ollama, `phi4-mini:latest`, 3.8B Q4_K_M), temp 0, prompt `classification_prompt_phi4.txt`, cắt 6000 ký tự |
| Phủ Lớp 2 | **Toàn bộ 1.487 file** conf<0.95 (lần Pha 12 trước chỉ lấy mẫu 400) |
| Thời gian Lớp 2 | ~16.700 s (~4,6 h), ~11 s/file |

Định tuyến: **Lớp 1 giữ 2.294 file (60,7%)** — Lớp 2 nhận **1.487 file (39,3%)**.

## 2. Kết quả per-layer

### Lớp 1 — Regexing (2.294 file, giữ nguyên nhãn engine)
| %file | đúng | over | under |
|---|---|---|---|
| 60,7% | **85,9%** | 12,9% | **1,2%** (28 file lọt) |

Lớp 1 làm tốt: under-classification chỉ 1,2%. Đây là nhóm engine tự tin và phần lớn đúng.

### Lớp 2 — nhóm conf < 0.95 (1.487 file)
| Phương án | đúng | over | under | leak-recall (bắt lại under của engine) |
|---|---|---|---|---|
| Engine baseline (không LLM) | **82,7%** | 2,8% | 14,5% | — |
| LLM **thay thẳng** nhãn | 59,4% | 28,8% | 11,8% | 0,71 (153/215) |
| LLM **escalate-only** (`max(engine, llm)`) | 65,3% | 30,5% | **4,2%** | 0,71 (153/215) |

### Tổng pipeline (Lớp 1 thực tế + Lớp 2)
| Phương án | đúng | over | under | leak-recall toàn cục |
|---|---|---|---|---|
| **Engine một mình** (toàn holdout) | **84,7%** | 8,9% | 6,4% (243 file) | — |
| Pipeline, LLM thay thẳng | 75,5% | 19,1% | 5,4% | 0,63 (153/243) |
| Pipeline, LLM escalate-only | 77,8% | 19,8% | **2,4%** | 0,63 (153/243) |

## 3. Nhận định

### 3.1. Ngưỡng 0.95 định tuyến quá rộng
39,3% holdout rơi xuống Lớp 2, **nhưng engine đã đúng 82,7% trên chính nhóm đó**. FileConfidence đang phạt tự tin ở nhiều file engine vốn phân loại đúng (chủ yếu PUBLIC/CONFIDENTIAL) — near-miss `proximity_reject` / `numeric_density` kéo điểm xuống. Nhóm gửi cho LLM vì thế là "engine đúng nhưng điểm thấp" chứ không phải "engine sai".

### 3.2. phi4-mini làm tụt chất lượng tổng
- Độ chính xác pipeline **giảm 84,7% → 77,8%** (escalate-only) hoặc 75,5% (thay thẳng).
- Trên 1.230 file Lớp 2 mà **engine vốn ĐÚNG**, phi4-mini phá **31% (377 file)** — toàn bộ là over-classification.
- Nặng nhất: **179/619 file CONFIDENTIAL bị đẩy lên RESTRICTED** (special_category/auth_secret bắt nhầm — mô hình nhạy với "sức khoẻ", "hợp đồng", giọng văn nghiêm trọng dù prompt đã có quy tắc an toàn Q4).
- PUBLIC: 33% bị nâng mức (INTERNAL/CONFIDENTIAL).

### 3.3. Đổi lại: giảm rò rỉ dữ liệu
- Under-classification toàn cục **6,4% → 2,4%** (escalate-only).
- Bắt lại **153/243 (63%)** file engine bỏ sót; riêng nhóm Lớp 2 là **71%**.
- RESTRICTED: engine bỏ sót 100% nhóm này (đúng như thiết kế — chúng nằm ở đây vì conf thấp), phi4-mini cứu được 55%.

### 3.4. Kết luận
Pipeline `regex→phi4-mini @0.95` **đánh đổi 7 điểm accuracy và gấp đôi over-classification để lấy leak-recall 0,63**. Với DLP, giảm rò rỉ có giá trị, nhưng mức over-classification ~20% (1 trên 5 file bị gắn nhầm mức cao hơn) sẽ gây mệt mỏi vận hành và làm người dùng mất tin vào nhãn. **Ở trạng thái hiện tại phương án này chưa nên đưa vào sản xuất.**

## 4. Khả năng cải thiện

### 4.1. Định tuyến — thu hẹp nhóm gửi LLM (ưu tiên cao)
- **Hạ ngưỡng xuống 0.85–0.90** hoặc dùng ngưỡng chốt Pha 7 (t1=0.94/t2=0.82/t3=0.74) thay vì cứng 0.95. Cần quét lại lưới ngưỡng trên holdout tối ưu `accuracy pipeline` thay vì chỉ `Tier1%`.
- **Chỉ route khi engine "im lặng đáng ngờ"**: match_count=0 hoặc pred=PUBLIC/INTERNAL mà có `special_category_signals` / `hr_sensitive_lexicon_no_rule` / `escalation_near_miss`. Không route file engine đã ra CONFIDENTIAL với validator pass.
- Bổ sung tín hiệu under-class vào engine (Lối B của Pha 8: `always_secret_lexicon_hit_no_rule`, `compound_near_threshold`, `identifier_volume_near_gate`) → FileConfidence phân biệt "đúng mà điểm thấp" với "có nguy cơ sót" → nhóm Lớp 2 nhỏ và giàu tín hiệu hơn.

### 4.2. Dùng LLM escalate-only + chặn trần (giảm over-class)
- **Không cho LLM hạ mức** (đã làm) và **chỉ cho nâng tối đa 1 bậc** trừ khi có bằng chứng khoá/mật khẩu/private key rõ ràng.
- **Chặn CONFIDENTIAL→RESTRICTED** trừ khi `matched_rule ∈ {auth_secret, special_category, legal_investigation, ma_strategy}` VÀ engine cũng thấy tín hiệu tương ứng (`special_category_signals>0`). Ước tính loại được phần lớn 179 FP CONF→RES.
- Chỉ áp nhãn LLM khi `need_review=false`; `need_review=true` → giữ nhãn engine + gắn cờ human review.

### 4.3. Nâng chất Lớp 2
- **Đổi model**: thử `qwen3:4b` (đã có, hỗ trợ thinking) hoặc `llama3:8b`. Log Pha 11 có sẵn kết quả gemma/qwen để so — nên chạy lại pha12 với qwen3:4b trên cùng 1.487 file.
- **Prompt**: thêm negative example cho chính lỗi đang gặp — "hợp đồng lao động / hồ sơ y tế KHÔNG có chẩn đoán cụ thể → CONFIDENTIAL, KHÔNG phải RESTRICTED"; nhấn "RESTRICTED chỉ khi có chuỗi khoá/token/mã bệnh thực sự trích dẫn được".
- **Few-shot động**: nhét 2–3 ví dụ cùng domain (finance/healthcare/hr/insurance) vào prompt theo `domain` của file.
- **Ensemble**: chạy 2 model, chỉ escalate khi cả hai đồng ý nâng mức.

### 4.4. Tận dụng cả `matched_rule` LLM trả về
phi4-mini xuất `matched_rule` — hiện bị bỏ. Dùng nó làm cổng: escalate lên RESTRICTED chỉ khi `matched_rule` thuộc nhóm auth/special/legal/ma, ngược lại kẹp ở CONFIDENTIAL.

### 4.5. Đo thêm
- Precision/recall RESTRICTED riêng (mức quan trọng nhất cho DLP).
- Chi phí: 11 s/file × 39% khối lượng — nếu thu hẹp route xuống ~15% thì thời gian giảm tương ứng.
- ECE của nhãn LLM khi có `need_review`.

---

# 5. Phân tích: vì sao FileConfidence (dựa trên match + near-miss) vẫn sai nhiều — cả over lẫn under

Số liệu dưới đây tính lại `conf` V‑Pha10 trên toàn holdout 3.781 file (script `scratchpad/diag.py`).

## 5.1. conf gần như KHÔNG phân biệt được đúng/sai ở Nhánh A

| Nhánh | conf median (đúng) | conf median (sai) | AUC (P[conf_đúng > conf_sai]) | n đúng / n sai |
|---|---|---|---|---|
| **A** (có match quyết định) | 0,979 | 0,970 | **0,593** | 2.505 / 484 |
| **B** (không match quyết định) | 0,904 | 0,794 | 0,773 | 696 / 96 |

Nhánh A — nơi chứa **83%** file holdout — có AUC 0,59, gần như tung đồng xu. Điểm tin cậy cho file engine sai chỉ thấp hơn file đúng đúng **1 điểm phần trăm** (0,970 vs 0,979). Ngưỡng 0.95 vì thế cắt gần như ngẫu nhiên: cùng lúc **giữ lại 295 file over‑class** ở Lớp 1 và **đẩy 1.230 file engine‑đúng** xuống Lớp 2.

## 5.2. Over‑classification: công thức KHÔNG THỂ phát hiện — do thiết kế

- Nhánh A của V‑Pha10 fit với đích **`not_under`**: `y = 1 ⇔ gt_idx ≤ pred_idx`. Nghĩa là **mọi file over‑class được gán nhãn "đúng" khi fit** → mô hình không có tham số nào biểu diễn "file này có thể bị nâng mức nhầm".
- Hệ quả đo được: `conf` của nhóm over‑class (mean **0,968**) còn **cao hơn** nhóm exact (0,952). **88%** file over‑class có `conf ≥ 0.95` → lọt thẳng Lớp 1, không bao giờ được LLM soi.
- 337 file over‑class (8,9% holdout), 297 nâng 1 bậc, 40 nâng ≥ 2 bậc. Rule quyết định hay gặp: `vn_name_001` (100), `email_001` (78), `health_001` (77). Cơ chế: tài liệu có **tên người + email** → engine ra CONFIDENTIAL dù thực chất INTERNAL/PUBLIC; `health_001` fire → RESTRICTED.
- Near‑miss **không giúp** vì chúng đo "suýt match thêm" — nhóm over‑class có near‑miss *thấp hơn* (proximity_reject 0,08 vs 0,52 ở exact). Near‑miss tương quan với under, không phải over.

→ Muốn `conf` bắt được over‑class thì phải: (a) đổi đích fit sang `exact` hoặc thêm nhánh phạt over, và (b) thêm feature FP‑prone (precision rule thấp, rule chỉ dựa `vn_name`/`email` đơn lẻ, match không có bằng chứng số/định danh mạnh).

## 5.3. Under‑classification: near‑miss có tín hiệu nhưng tỷ lệ tín hiệu/nhiễu quá thấp

Trung bình near‑miss theo hướng lỗi (holdout):

| feature | exact | over | **under** |
|---|---|---|---|
| proximity_reject_count | 0,52 | 0,08 | 0,53 |
| keyword_hit_no_match_primary_rules | 3,70 | 4,14 | 4,20 |
| level_gate_downgrade_count | 0,37 | 0,87 | **1,52** |
| unstructured_numeric_hits | 0,30 | 0,07 | **0,71** |
| compound_near_miss_score | 0,28 | 0,07 | **0,49** |
| escalation_near_miss_score | 0,00 | 0,00 | **0,00** |

- `proximity_reject` và `keyword_hit_no_match` — 2 feature có |hệ số| lớn nhất trong công thức — **gần như bằng nhau giữa under và exact**. Chúng fire trên hầu hết file (proximity_reject ≠ 0 ở ~30%+, keyword_hit_no_match median ~4) nên **không phân biệt được** file rò với file bình thường.
- Chỉ 1% file under là "câm" (mọi near‑miss = 0) — nhưng exact cũng 1% câm. "Có near‑miss" ≈ mọi file → thông tin ≈ 0.
- Feature có tách được chút: `level_gate_downgrade`, `unstructured_numeric_hits`, `compound_near_miss` (under gấp 1,5–4× exact) — nhưng hệ số của chúng nhỏ.

## 5.4. Điểm mù cấu trúc: engine bỏ sót mà KHÔNG để lại dấu vết

243 file under‑class, phân bố:

| GT thật → engine gán | số file |
|---|---|
| RESTRICTED → CONFIDENTIAL | **94** |
| INTERNAL → PUBLIC | 84 |
| CONFIDENTIAL → INTERNAL | 35 |
| RESTRICTED → INTERNAL | 18 |
| RESTRICTED → PUBLIC | 11 |

- **94 file RESTRICTED→CONFIDENTIAL** là nhóm y tế đặc biệt: engine match `health_001` → CONFIDENTIAL nhưng **không có gate nâng lên RESTRICTED khi có chẩn đoán/kết quả xét nghiệm**. Đây đúng là việc `escalation_near_miss_score` phải bắt — nhưng feature này **chỉ nonzero ở 0,5% (134/25.543) toàn corpus**, thực tế là **feature chết**. Counter được thiết kế cho đúng loại rò rỉ này lại không sinh tín hiệu.
- 60% file under nằm ở Nhánh A (có match), 10% `match_count = 0` (engine mù hoàn toàn). Nhánh A đã cho những file này `conf` cao vì có match "đúng một phần".

## 5.5. Silent leak: 28 file rò rỉ lọt Lớp 1 (`conf ≥ 0.95` nhưng under)

- 18/28 domain healthcare; 93% chứa PII; 15 rò 1 bậc, 13 rò 2 bậc.
- Đều CÓ near‑miss (0% câm) — near‑miss fire nhưng hệ số/giá trị không đủ kéo `conf` xuống dưới 0,95.
- Bản chất: engine tự tin gán CONFIDENTIAL cho bệnh án (có `health_001` + tên + PII), công thức **không có feature "có chẩn đoán cụ thể → nên là RESTRICTED"**.

## 5.6. Kết luận phân tích

Công thức "dựa trên match + near‑miss" thất bại vì 3 lý do độc lập:

1. **Đích fit `not_under`** làm Nhánh A mù hoàn toàn với over‑classification (8,9% holdout, conf trung bình 0,97).
2. **Near‑miss là tín hiệu nhiễu**: `proximity_reject`/`keyword_hit_no_match` fire ở hầu hết file, giá trị giữa under và exact gần bằng nhau → AUC Nhánh A chỉ 0,59.
3. **Counter cho under‑class quan trọng nhất (`escalation_near_miss_score`) gần như chết** (0,5% nonzero) → nhóm rò lớn nhất (94 file health RESTRICTED→CONF) không có tín hiệu riêng.

Đây là lý do vì sao cần **Lối B của Pha 8** (sửa engine): thêm counter under‑class *thực sự fire* và vá coverage ruleset (gate special‑category cho `health_001`, volume `vn_id`), rồi rescan + refit — chứ không thể tinh chỉnh tiếp công thức trên telemetry hiện có.

## 5.7. Việc làm được ngay không cần đụng engine

- **Nhánh A đổi đích fit về `exact`** (hoặc fit 2 đầu: 1 model P(under), 1 model P(over)) — ít nhất `conf` sẽ phản ánh cả over.
- Thêm feature FP‑prone vào Nhánh A: `decisive_rule chỉ gồm {vn_name_001, email_001}` (không có định danh mạnh) → hạ conf; `precision_train(rule) < 0.8` → hạ conf.
- Với healthcare: nếu `health_001` match VÀ `special_category_signals` không rỗng → ép `conf < t1` (route sang LLM) bất kể điểm.
- Đưa `escalation_near_miss_score` ra khỏi công thức (chết) và thay bằng `hr_sensitive_lexicon_no_rule` + `compound_near_miss` với hệ số fit lại.

---

# 6. Lộ trình đề xuất
1. Quét lại ngưỡng trên holdout, mục tiêu tối đa accuracy pipeline với ràng buộc over-class ≤ 12%.
2. Áp cổng `matched_rule` + chặn nhảy 2 bậc (4.2, 4.4) — chạy lại đánh giá (không cần gọi LLM lại, tái dùng `pha12_l2_preds.jsonl`).
3. Nếu vẫn chưa đạt: đổi qwen3:4b + prompt vá (4.3), chạy lại Lớp 2.
4. Song song: bổ sung counter under-class vào engine (Lối B Pha 8) rồi rescan Pha 2 + refit FileConfidence.
