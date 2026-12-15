# Pha 13 — Phân tích & kế hoạch thu hẹp + cải thiện routing (regex → LLM)

**Ngày:** 2026-09-10
**Đầu vào:** holdout 3.781 file, nhãn phi4-mini có sẵn cho toàn bộ 1.487 file `conf < 0.95` (`pha2out/pha12_l2_preds.jsonl`).
**Script mô phỏng:** `scratchpad/route.py`, `scratchpad/route2.py` (mô phỏng lại mọi policy là tập con của `conf<0.95` bằng nhãn LLM đã cache — không phải gọi lại LLM).

Ngữ cảnh: pipeline hiện tại `conf<0.95 → phi4-mini (escalate-only)` cho **acc 77,8% / over 19,8% / under 2,4% / leak-recall 0,63**, so với engine một mình **acc 84,7% / over 8,9% / under 6,4%**. Tức Lớp 2 hiện là **lớp tăng recall, đánh đổi bằng accuracy** — không có ngưỡng nào để LLM vừa tăng recall vừa tăng accuracy (xem §1.A).

---

## 1. Phân tích dữ liệu

### 1.A. Quét ngưỡng `conf` (route = `conf < t`, escalate-only)

| t | route% | acc | over | under | leak-recall |
|---|---|---|---|---|---|
| 0.95 | 39,3% | 77,8% | 19,8% | 2,4% | 0,63 |
| 0.93 | 31,2% | 79,9% | 17,4% | 2,7% | 0,58 |
| 0.90 | 24,3% | 80,6% | 16,3% | 3,1% | 0,51 |
| 0.87 | 17,7% | 81,9% | 14,4% | 3,6% | 0,43 |
| 0.85 | 14,0% | 82,2% | 13,9% | 3,9% | 0,40 |
| 0.80 | 7,1% | 84,3% | 11,1% | 4,5% | 0,30 |
| 0.70 | 3,5% | 85,0% | 9,8% | 5,2% | 0,19 |

**Quan hệ đơn điệu**: hạ ngưỡng → route ít hơn → accuracy tăng, over giảm, nhưng leak-recall giảm. Không có điểm gãy. Việc chọn ngưỡng = chọn điểm đánh đổi, **cần `RECALL_TARGET` (Pha 0 chưa chốt)** làm ràng buộc.

### 1.B. Định tuyến có điều kiện (tập con của `conf<0.95`, cùng nhãn LLM)

| policy | route% | acc | over | under | leak-recall |
|---|---|---|---|---|---|
| `conf<0.95` (baseline) | 39,3% | 77,8% | 19,8% | 2,4% | 0,63 |
| `conf<0.90` | 24,3% | 80,6% | 16,3% | 3,1% | 0,51 |
| `conf<0.95 & match_count==0` | 8,0% | 82,0% | 12,0% | 6,0% | **0,07** |
| `conf<0.95 & pred≤INTERNAL` | 20,5% | 80,9% | 15,2% | 3,8% | 0,40 |
| **`conf<0.95 & (pred≤INTERNAL ∨ scs>0)`** | **32,2%** | **78,4%** | 19,2% | 2,4% | **0,63** |

(`scs` = `special_category_signals` không rỗng)

**Phát hiện chính:**
- `match_count==0` **không phải** nơi chứa rò rỉ (leak-recall chỉ 0,07) — engine mù hoàn toàn rất hiếm; rò rỉ nằm ở file **có match nhưng thiếu escalation**.
- Predicate **`(pred≤INTERNAL ∨ scs>0)`** giữ **nguyên leak-recall 0,63** trong khi **giảm 7 điểm khối lượng route**. Phần bị loại (268 file) gồm **244 exact, 22 over, chỉ 2 under** — toàn file engine đã đúng/thận trọng, LLM chỉ làm hại.

### 1.C. Nhóm "kéo file `conf≥0.95` xuống" (population — cần chạy LLM bổ sung)

Nhóm `conf≥0.95` (2.294 file): 1.971 exact, **295 over**, 28 under.

| predicate | n | bắt over | bắt under | kéo nhầm exact |
|---|---|---|---|---|
| **`decisive_rule ⊆ {vn_name_001, email_001, dob_001}`** | **179** | **142/295** | 13/28 | **24** |
| `scs>0` | 1.194 | 63 | 22 | 1.109 |
| `domain==healthcare & pred<3` | 236 | 34 | 18 | 184 |
| `level_gate_downgrade≥2` | 106 | 29 | 7 | 70 |

Predicate **"decisive chỉ gồm tên/email/ngày sinh"** cực sạch: **87% (155/179) là file lỗi**, chủ yếu over‑class do bằng chứng yếu (có tên + email → engine ra CONFIDENTIAL/RESTRICTED). Đây là nhóm nên đưa LLM soi lại.

### 1.D. Kỷ luật nhãn LLM (mô phỏng trên routeA)

| policy | route% | acc | over | under | leak-recall |
|---|---|---|---|---|---|
| routeA `(pred≤INT ∨ scs)`, escalate | 32,2% | 78,4% | 19,2% | 2,4% | 0,63 |
| \+ cap escalate tối đa +1 bậc | 32,2% | 79,2% | 18,2% | 2,6% | 0,60 |
| \+ chặn CONF→RESTRICTED (mù) | 32,2% | 81,7% | 14,3% | 4,0% | **0,38** |

- **cap +1 bậc**: lãi nhẹ (acc +0,8, over −1,0), gần như miễn phí.
- **chặn CONF→RES mù**: acc +3,3 và over −5, **nhưng leak-recall sụp 0,63→0,38** — vì phần lớn rò rỉ RESTRICTED thật *chính là* các escalation CONF→RES. Chặn mù không dùng được.

**phi4-mini precision nhãn RESTRICTED = 18%** (gán RESTRICTED 319 lần, đúng 59). Riêng CONF→RES: 54 đúng / 149 sai (precision 27%). → **Không thể tin nhãn RESTRICTED của phi4-mini**; chặn CONF→RES chỉ dùng được nếu có **cổng theo `matched_rule`** LLM trả về (special_category / auth_secret / legal / ma) — mà cache hiện chưa lưu field này.

### 1.E. Kết luận phân tích

1. Thu hẹp route bằng **`(pred≤INTERNAL ∨ scs>0)`** là "bữa trưa miễn phí": −7pp khối lượng, leak-recall không đổi.
2. Hạ ngưỡng thêm (0,95→0,90) đổi tuyến tính recall lấy accuracy — cần target.
3. Nhóm over‑class bằng chứng yếu (`decisive ⊆ {vn_name, email, dob}`, 179 file) đang lọt Lớp 1 — nên route xuống, cần chạy LLM.
4. Kỷ luật LLM: cap +1 bậc = nên làm ngay; chặn CONF→RES **bắt buộc phải kèm cổng `matched_rule`**, cần chạy lại Lớp 2 lưu thêm field.
5. phi4-mini quá yếu ở RESTRICTED (P=18%). RESTRICTED cần cơ chế khác: ensemble 2 model, model lớn hơn, hoặc gate engine chuyên biệt (Lối B Pha 8).

---

## 2. Thiết kế routing v2

Cổng 2 nhánh, thay cho `conf < 0.95` cứng.

### 2.1. Nhánh "route‑down" (hạ file điểm thấp xuống LLM)
```
route_down = conf < T_DOWN  AND  (predicted_level ≤ INTERNAL  OR  special_category_signals ≠ ∅)
```
- `T_DOWN` mặc định **0,95** (giữ leak-recall 0,63) — hoặc **0,90** nếu chấp nhận leak-recall ~0,55 để +2pp accuracy.
- Loại khỏi route: file `pred ≥ CONFIDENTIAL` không có tín hiệu special-category và `conf ∈ [T_DOWN', 0.95)` — engine đã thận trọng, LLM chỉ gây over.

### 2.2. Nhánh "route‑up" (kéo file tự tin nhưng bằng chứng yếu)
```
route_up = conf ≥ 0.95  AND  decisive_rule_ids ≠ ∅  AND  decisive_rule_ids ⊆ WEAK_EVIDENCE_RULES
WEAK_EVIDENCE_RULES = {vn_name_001, email_001, dob_001}   # chốt lại sau khi đo precision từng rule trên train
```
- ~179 file holdout, 87% là lỗi. Chi phí LLM thấp.
- Có thể mở rộng: thêm rule có `precision_train < 0.80` và không có validator.

### 2.3. Kỷ luật nhãn LLM (áp cho cả 2 nhánh)
1. **escalate-only**: `final = max(engine, llm)` — LLM không được hạ mức.
2. **cap +1 bậc**: `final = min(final, engine + 1)` trừ khi (3).
3. **cổng RESTRICTED**: cho phép `final = RESTRICTED` chỉ khi `llm.label = RESTRICTED` **và** `llm.matched_rule ∈ {auth_secret, special_category, legal_investigation, ma_strategy}` **và** (`engine special_category_signals ≠ ∅` hoặc `engine has_auth_secret`). Ngược lại kẹp ở CONFIDENTIAL.
4. **need_review**: `llm.need_review = true` → giữ nhãn engine, gắn cờ human‑review (không đổi nhãn tự động).

### 2.4. Tham số cần chốt
| tham số | mặc định | phụ thuộc |
|---|---|---|
| `T_DOWN` | 0,95 | `RECALL_TARGET` (Pha 0) |
| `WEAK_EVIDENCE_RULES` | {vn_name, email, dob} | precision rule trên train |
| model Lớp 2 | phi4-mini | so qwen3:4b / ensemble (§3) |

---

## 3. Kế hoạch thực hiện

### Bước 1 — Không gọi lại LLM (mô phỏng trên cache) ✅ một phần đã làm
- [x] Đo routeA `(pred≤INT ∨ scs)` + cap+1 → acc 79,2 / over 18,2 / leak-recall 0,60.
- [ ] Đóng gói routing v2 (§2.1–2.3, bỏ cổng RESTRICTED vì thiếu field) vào `pha12_holdout_pipeline.py` sau `--policy v2`, in bảng per-layer.
- [ ] Quét `T_DOWN ∈ {0.95, 0.93, 0.90, 0.87}` × {escalate, escalate+cap1} → bảng đánh đổi, chọn theo target.

### Bước 2 — Chạy LLM bổ sung (nhỏ, ~1–1,5 h)
- [ ] Chạy phi4-mini cho **179 file route‑up** (`conf≥0.95 & decisive⊆WEAK`) + ~200 file `conf∈[0.90,0.95)` chưa có nhãn ở các nhánh mới → cập nhật `pha12_l2_preds.jsonl`.
- [ ] **Sửa `call_llm` lưu thêm `matched_rule` và `need_review`** vào cache (hiện chỉ lưu `llm_label`). Chạy lại toàn bộ Lớp 2 với schema mới (dùng cache label cũ để so, nhưng cần matched_rule ⇒ buộc gọi lại — cân nhắc chỉ gọi lại nhóm CONF→RES).
- [ ] Mô phỏng lại §2.3 đầy đủ (có cổng RESTRICTED) → kỳ vọng over giảm mạnh mà leak-recall giữ > 0,55.

### Bước 3 — So model Lớp 2
- [ ] Chạy `qwen3:4b` (đã cài) trên cùng tập route của v2, so precision RESTRICTED / over-rate.
- [ ] Thử **ensemble**: chỉ escalate khi phi4-mini và qwen3 **đồng ý** nâng mức. Kỳ vọng cắt over.
- [ ] Prompt vá: thêm negative example cho lỗi CONF→RES ("hợp đồng lao động / hồ sơ y tế KHÔNG có chẩn đoán → CONFIDENTIAL").

### Bước 4 — Chốt & tài liệu hóa
- [ ] Chọn (policy, T_DOWN, model) theo `RECALL_TARGET`.
- [ ] Cập nhật `cong-thuc-tinh-diem-file-confidence.md` + báo cáo holdout.
- [ ] Ghi rõ: routing v2 chỉ giảm triệu chứng; nguyên nhân gốc (công thức mù over-class, `escalation_near_miss` chết) vẫn cần Lối B Pha 8.

### Song song (ngoài phạm vi routing) — Lối B Pha 8
Bổ sung counter under-class *thực sự fire* + vá coverage ruleset (gate special-category cho `health_001`, volume `vn_id`), rescan Pha 2, refit FileConfidence với đích **`exact`** cho Nhánh A (để `conf` biểu diễn được cả over). Sau đó routing v2 chạy trên `conf` mới.

---

## 4. Quyết định cần người dùng chốt — BASELINE AN TOÀN ĐỀ XUẤT

### Dữ liệu nền cho quyết định: leak-recall hiện tại theo mức (ngược với mức độ nguy hại)

| engine bỏ sót | n | vào Lớp 2 | phi4 escalate cứu | **leak-recall theo mức** |
|---|---|---|---|---|
| INTERNAL → thấp hơn (nguy hại thấp) | 84 | 82 | 73 | **0,87** |
| CONFIDENTIAL → thấp hơn | 36 | 23 | 20 | 0,56 |
| **RESTRICTED → thấp hơn (nguy hại cao nhất)** | 123 | 110 | 60 | **0,49** |

phi4-mini cứu tốt rò rỉ *ít quan trọng* (INTERNAL 0,87) và cứu kém rò rỉ *nghiêm trọng nhất* (RESTRICTED 0,49). → **một target toàn cục duy nhất là sai chỉ số**; phải đặt target **theo mức**, siết chặt ở RESTRICTED.

### 4.1. `RECALL_TARGET` — baseline: **theo mức, không phải toàn cục**

| mức rò | target leak-recall | hiện tại |
|---|---|---|
| RESTRICTED (auth secret, health special-category) | **≥ 0,80** | 0,49 ❌ |
| CONFIDENTIAL | ≥ 0,60 | 0,56 |
| INTERNAL / PUBLIC | ≥ 0,40 (không đầu tư quá) | 0,87 ✅ |
| **toàn cục (tham chiếu)** | **≥ 0,60** | 0,63 |

**Tại sao không lấy 0,90 toàn cục:** Pha 5 §5.4 đã chứng minh **không cấu hình nào** đạt recall ≥ 0,90 với ngân sách phễu chấp nhận được — 0,90 là mục tiêu bất khả thi với engine + phi4-mini hiện tại, đặt nó = tự động conflict. **Tại sao 0,60 toàn cục:** đó là mức pipeline hiện đã đạt (0,63) ⇒ *chứng minh khả thi*, dùng làm sàn không lùi. **Tại sao RESTRICTED ≥ 0,80:** rò rỉ RESTRICTED (khóa mã hóa, hồ sơ y tế) là thiệt hại thật của DLP; 0,49 nghĩa là **cứ 2 file bí mật lọt thì chỉ chặn được 1** — không chấp nhận được. Đây là ràng buộc buộc phải làm ensemble/model lớn hơn cho nhánh RESTRICTED (§4.3).

### 4.2. Ngưỡng over-classification đầu ra — baseline: **≤ 12%**

- Engine một mình: 8,9%. Baseline v1 (`conf<0.95`): 19,8%. routeA + cap+1: 18,2%.
- **Tại sao 12%:** over-classification ≈ chi phí vận hành (file bị khóa nhầm mức cao → nhân viên phải xin mở, đội review quá tải, mất niềm tin vào nhãn → bỏ qua cảnh báo thật). Ngưỡng hợp lý là **không quá ~1,3× baseline engine** (8,9% × 1,3 ≈ 11,6% → làm tròn 12%). 19,8% (1/5 file bị gắn nhầm) vượt xa mức lớp LLM còn "có lãi ròng".
- Hệ quả: 12% **không đạt** được chỉ bằng thu hẹp route trên cache (routeA+cap1 = 18,2%). Buộc phải kèm **cổng RESTRICTED theo `matched_rule`** (Bước 2) và/hoặc **ensemble** (Bước 3), hoặc hạ `T_DOWN` xuống 0,90 (routeA+cap1 @0.90 ≈ over 15% → vẫn cần thêm 1 lớp).

### 4.3. Đổi/ensemble model Lớp 2 — baseline: **CÓ, nhưng phạm vi hẹp**

- **Làm:** ensemble **phi4-mini + qwen3:4b** (cả hai đã cài, không cần hạ tầng mới), **chỉ dùng làm cổng cho escalation lên RESTRICTED** — chỉ nâng lên RESTRICTED khi **cả hai model đồng ý**. CONFIDENTIAL trở xuống giữ phi4-mini đơn.
- **Chưa làm:** kéo model lớn hơn (llama3:8b) — hoãn tới khi đo xong ensemble.
- **Tại sao:** phi4-mini precision nhãn RESTRICTED = **18%** (§1.D) — không dùng một mình được. Ensemble là can thiệp **rẻ nhất** đánh trúng lỗi đã chứng minh, tái dùng model có sẵn, chi phí bị chặn (chỉ chạy trên tập route ~1.500 file, ~2× thời gian). Nếu ensemble vẫn không kéo RESTRICTED precision lên > 0,5 → mới tính model lớn hơn hoặc gate engine chuyên biệt.

### 4.4. Ưu tiên routing v2 hay Lối B Pha 8 — baseline: **routing v2 TRƯỚC, tuần tự (không song song)**

- **Tại sao routing v2 trước:** (a) tính bằng ngày, không đụng engine, không rủi ro hồi quy classification; (b) **cần làm dù sao** — kể cả sau Lối B vẫn phải route dựa trên `conf`; (c) cho feedback nhanh để chốt tham số; (d) Lối B phụ thuộc việc các counter mới *thực sự fire* — lần trước `escalation_near_miss_score` chết (0,5% nonzero), rủi ro cao.
- **Tại sao tuần tự:** băng thông hạn chế; Lối B cần rescan 25k corpus + refit lại toàn bộ công thức A/B/Platt — làm song song với routing v2 sẽ khiến cả hai đo trên `conf` khác nhau, không so được.
- **Trình tự:** routing v2 (Bước 1–3) → ship pipeline tốt hơn → Lối B Pha 8 như bản sửa gốc → routing v2 chạy lại trên `conf` mới.

### 4.5. Bảng cấu hình baseline an toàn (chốt tạm để bắt đầu)

| tham số | giá trị baseline | điều kiện nới lỏng |
|---|---|---|
| routing | v2 hai nhánh (§2.1–2.2) | — |
| `T_DOWN` | **0,95** | hạ 0,90 nếu over vẫn > 12% sau cổng RESTRICTED |
| kỷ luật LLM | escalate-only + cap +1 bậc + cổng RESTRICTED theo `matched_rule` + `need_review`→human | — |
| model Lớp 2 | phi4-mini; **ensemble phi4+qwen3 cho nhánh →RESTRICTED** | model lớn hơn nếu RESTRICTED precision < 0,5 |
| target leak-recall | RESTRICTED ≥ 0,80 · CONFIDENTIAL ≥ 0,60 · toàn cục ≥ 0,60 | — |
| trần over đầu ra | ≤ 12% | — |
| thứ tự công việc | routing v2 → Lối B Pha 8 | — |

Các giá trị này là **điểm khởi đầu bảo thủ** (giữ nguyên khả năng đã chứng minh, chỉ siết chỗ nguy hiểm nhất). Sau Bước 1–3 có số thật thì tinh chỉnh.
