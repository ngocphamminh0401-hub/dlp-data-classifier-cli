# Pha 15 — Guardrail Lớp 2 (matched_rule gating, cap +1 bậc, chặn CONF→RES yếu, need_review→human)

**Ngày:** 2026-09-14
**Input:** holdout 3.781 file, cache Pha 12 (`pha2out/pha12_l2_preds.jsonl`, full 1.487 file `conf<0.95`)
+ nhãn bổ sung mới `pha2out/pha15_confres_preds.jsonl` (232 file, xem §1).
**Script:** `scripts/notebooks/pha15_call_confres.py` (gọi LLM có kiểm soát) +
`scripts/notebooks/pha15_guardrail_scan.py` (áp guardrail + tính metric, không gọi LLM).

## 0. Việc đã làm (tóm tắt tác động)

- **Không đụng** `internal/engine/`, `rules/`, `pha10_refit.json`.
- **Không sửa/ghi đè** `pha12_l2_preds.jsonl` gốc.
- 4 file mới: `pha15_call_confres.py`, `pha15_guardrail_scan.py`,
  `pha2out/pha15_confres_preds.jsonl` (232 dòng, có `matched_rule`/`need_review`/`reason`),
  `pha2out/pha15_guardrail_result.json`, và báo cáo này.
- Đã gọi **phi4-mini 232 lần** (Ollama local) — CHỈ cho nhóm cần thiết, xem lý do ở §1.

## 1. Vì sao chỉ cần gọi lại 232/1.487 file (không phải toàn bộ)

`pha12_l2_preds.jsonl` (cache gốc Pha 12) chỉ lưu `llm_label` — hàm `call_llm()` cũ trong
`pha12_holdout_pipeline.py` parse JSON model trả về rồi **chỉ giữ field `label`**, vứt
`matched_rule`/`need_review`/`reason` dù model có sinh ra (prompt `classification_prompt_phi4.txt`
dòng 64-66 yêu cầu cả 4 field). Đây là lỗ hổng dữ liệu Pha 13 đã tự ghi chú trước
(`tailieu/pha13-...md` dòng 122) nhưng chưa vá.

Guardrail `matched_rule gating` (1) và `chặn CONF→RES yếu` (3), theo đúng thiết kế Pha 13 §2.3(3),
là **một cổng duy nhất** chỉ áp cho escalation lên RESTRICTED. Sau khi áp guardrail (2) "cap +1
bậc", đường DUY NHẤT để nhãn cuối = RESTRICTED qua escalation là `engine=CONFIDENTIAL & llm=RESTRICTED`
(mọi đường khác — `PUBLIC→CONFIDENTIAL`, `PUBLIC→RESTRICTED`, `INTERNAL→RESTRICTED` — đều bị cap
kẹp xuống thấp hơn RESTRICTED). Đo được đúng **232 file** thuộc nhóm này trong holdout. `need_review`
(guardrail 4) cũng chủ yếu có ý nghĩa ở ranh giới CONFIDENTIAL/RESTRICTED (prompt dòng 22: model được
dặn đặt `need_review=true` khi phân vân CONF/RES). → gọi lại đúng 232 file là **đủ dữ liệu** để dựng
cả 4 guardrail mà không cần đụng 1.255 file L2 còn lại.

Gọi lại dùng **cùng model/prompt/temperature=0** như Pha 12, text lấy từ cache có sẵn
`pha12_l2_text.jsonl` (không đọc lại file gốc). Kết quả: **228/232 (98,3%) khớp lại `label`** so
với lần chạy Pha 12 — xác nhận model đủ ổn định để tin cậy nhãn cũ, 4 file lệch (<2%) không đáng kể.

## 2. Guardrail đã áp (đúng theo Pha 13 §2.3)

| # | Guardrail | Áp dụng cho |
|---|---|---|
| 1+3 | `final=RESTRICTED` chỉ khi `matched_rule ∈ {auth_secret, special_category, legal_investigation, ma_strategy}` **và** engine có bằng chứng tương ứng (`special_category_signals≠∅` hoặc `has_auth_secret`). Không thỏa → kẹp ở CONFIDENTIAL. | 232 file CONFIDENTIAL→RESTRICTED |
| 2 | `final = min(max(engine,llm), engine+1)` — không cho nhảy quá 1 bậc | toàn bộ 1.487 file route |
| 4 | `need_review=true` → giữ nguyên nhãn engine, gắn cờ `human_review`, KHÔNG tự động đổi nhãn | 232 file CONFIDENTIAL→RESTRICTED (nơi field này có ý nghĩa) |

Thứ tự áp: (4) trước — nếu `need_review` thì dừng, giữ nhãn engine; nếu không mới xét (1)+(3).

## 3. Kết quả trên holdout (route = `conf<0.95`, giữ nguyên T1 gốc — KHÔNG đổi threshold)

| Policy | accuracy | over | under | route→L2 | leak-recall toàn cục | leak-recall RESTRICTED |
|---|---|---|---|---|---|---|
| A. baseline escalate-only (Pha 12 gốc) | 77,8% | 19,8% | 2,4% | 39,3% | 0,63 | 0,49 |
| B. + cap +1 bậc | 78,6% | 18,9% | 2,5% | 39,3% | 0,60 | 0,45 |
| **C. + matched_rule gate + chặn CONF→RES yếu + need_review→human** | **80,4%** | **15,7%** | 3,9% | 39,3% | 0,40 | **0,04 (tự động)** |

### Phân rã 232 file CONFIDENTIAL→RESTRICTED (không chồng lấn, tổng = 232)
| kết quả | n | ghi chú |
|---|---|---|
| qua gate, giữ RESTRICTED tự động | 58 | matched_rule mạnh + có bằng chứng engine |
| `need_review=true` → giữ CONFIDENTIAL, gắn cờ người xử lý | 157 (67,7%) | model tự nhận phân vân CONF/RES |
| không need_review nhưng thiếu bằng chứng mạnh → kẹp CONFIDENTIAL | 17 | matched_rule yếu (`pii_basic`, `financial_confidential`, rỗng...), KHÔNG được người xem lại |

`matched_rule` model trả trong 232 file: `special_category` 206, `ma_strategy` 9,
`legal_investigation` 5, `financial_confidential` 3, `pii_basic` 3, `auth_secret` 3, rỗng 3.

## 4. Đọc đúng con số leak-recall RESTICTED — KHÔNG chỉ nhìn "0,04"

`leak-recall RESTRICTED = 0,04` ở bảng §3 là **leak-recall TỰ ĐỘNG** (pipeline tự quyết định, không
tính hàng đợi người xử lý). Đây KHÔNG phải "guardrail làm mất 92% khả năng bắt rò rỉ" — phần lớn số
đó được **chuyển sang người xử lý (`need_review`)**, đúng như thiết kế guardrail (4). Phân rã 123 file
RESTRICTED bị engine bỏ sót (mẫu số leak-recall):

| | n | leak-recall |
|---|---|---|
| tự động bắt được (qua gate) | 5 | 0,041 |
| vào hàng đợi `need_review` (chờ người quyết) | 45 | — (tiềm năng, xem dưới) |
| **mất hoàn toàn** — không qua gate, KHÔNG được flag review | **5** | 0,041 (residual risk thật) |
| **nếu người xử lý ĐÚNG 100%** (auto + review) | 50 | **0,407** |

- **Trần thực tế nếu vẫn giữ cap +1 bậc**: chỉ 55/123 file RESTRICTED bị bỏ sót nằm trong nhóm
  `engine=CONFIDENTIAL→llm=RESTRICTED` (55/123 = 0,447, khớp đúng số đo được ở policy B) — 68 file
  còn lại **không thể cứu được bằng escalation 1 bậc** (engine dự đoán PUBLIC/INTERNAL cho file thật
  ra là RESTRICTED, cap+1 chặn đường tới RESTRICTED). Đây là giới hạn của cap+1, không phải của
  guardrail 1/3/4.
- **5 file "mất hoàn toàn"** (gt=RESTRICTED, `matched_rule` yếu, không có `need_review`) là rủi ro
  còn sót thật sự — LLM tự tin nhầm (đưa ra `matched_rule` không khớp bằng chứng nhưng cũng không tự
  nhận phân vân). Danh sách: `healthcare__top_secret/health_top_00084.docx`,
  `hr__top_secret/hr_top_00319.pdf`, `insurance__top_secret/ins_top_00339.pdf`,
  `insurance__top_secret/ins_top_00755.docx`, `insurance__top_secret/ins_top_00761.pdf`.
- **Chi phí vận hành**: `need_review` chiếm **10,6% quần thể Lớp 2** (157/1.487) — tức cứ ~10 file
  đưa vào Lớp 2 thì có ~1 file cần người xem lại thủ công. Cần cân nhắc năng lực đội review.

## 5. Kết luận

- Guardrail (2)+(1)+(3)+(4) **giảm mạnh over-classification tự động** (19,8%→15,7%, cắt gần 1/5)
  và **tăng accuracy tự động** (77,8%→80,4%) đúng như kỳ vọng Pha 13 §1.E.
- **Đổi lại**: leak-recall RESTRICTED *tự động* gần như về 0 (0,04) — nhưng phần lớn (45/50 file có
  thể cứu) được **chuyển đúng sang người xử lý** chứ không bị âm thầm bỏ qua. Nếu đội review xử lý
  tốt, leak-recall thực tế (auto+human) ≈ 0,41 — vẫn thấp hơn baseline 0,49 vì cap+1 tự nó đã giới
  hạn trần ở 0,45 (§4), và guardrail siết thêm 5 file bị kẹp nhầm.
- **Còn 5 file RESTRICTED thật bị "mất trắng"** (không tự động, không human-review) — nguyên nhân là
  `matched_rule` LLM trả không khớp tập mạnh dù model không tự nhận phân vân. Rủi ro dư thấp (5/123 ≈
  4%) nhưng có thật — nên theo dõi, có thể nới `need_review` cho các `matched_rule` ngoài whitelist
  thay vì kẹp thẳng.
- **Không đổi threshold `T_DOWN`** trong bước này — đây là bổ sung guardrail lên trên pipeline `conf<0.95`
  sẵn có, tách biệt với việc chọn `T_DOWN` (Pha 14). Có thể kết hợp cả hai (Pha 14 + Pha 15) ở bước sau.
