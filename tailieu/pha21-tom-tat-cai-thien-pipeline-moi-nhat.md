# Pha 21 — Cải thiện của Policy C (guardrail Lớp 2 đầy đủ) so với các mốc cũ

**Ngày:** 2026-10-02 (tổng hợp lại từ Pha 15, 2026-09-14)
**Tập dữ liệu:** holdout 3.781 file (synthetic, 4 domain × 4 mức nhãn, chưa từng dùng để fit)
**Script nguồn:** `scripts/notebooks/pha15_guardrail_scan.py` — kết quả thô:
`pha2out/pha15_guardrail_result.json`.

---

## 1. Ba mốc cải thiện liên tiếp (1.487 file Lớp 2)

| Mốc | accuracy | over | under | leak-recall RESTRICTED |
|---|---|---|---|---|
| **A.** escalate-only thô (`max(engine, llm)`, chưa có guardrail nào) | 77,8% | 19,8% | 2,4% | 0,49 |
| **B.** A + guardrail (2): cap +1 bậc | 78,6% | 18,9% | 2,5% | 0,45 |
| **C.** B + guardrail (1)+(3)+(4): matched_rule gate + chặn CONF→RES yếu + need_review→human | **80,4%** | **15,7%** | 3,9% | 0,04* |

\* leak-recall tự động — xem §3 để đọc đúng số này (không phải "mất 92% khả năng bắt rò rỉ").

---

## 2. Đóng góp riêng của từng guardrail

### Guardrail (2) — cap +1 bậc: A → B

- **+0,8 điểm accuracy** (77,8%→78,6%), **over giảm 0,9 điểm** (19,8%→18,9%)
- Đánh đổi: leak-recall RESTRICTED giảm nhẹ (0,49→0,45) — vì chặn một số escalation nhảy ≥2 bậc
  từng cứu được vài file, nhưng đa số escalation ≥2 bậc là sai (over-class), nên lãi ròng dương.
- **Gần như miễn phí**: cải thiện nhỏ nhưng không có chi phí vận hành mới (không cần người review).

### Guardrail (1)+(3)+(4) — matched_rule gate + chặn CONF→RES yếu + need_review→human: B → C

Đây là phần đóng góp **lớn nhất**, áp riêng cho 232 file `engine=CONFIDENTIAL & llm=RESTRICTED`:

- **+1,8 điểm accuracy** (78,6%→80,4%), **over giảm 3,2 điểm** (18,9%→15,7%) — mạnh hơn hẳn guardrail
  (2) cả về quy mô tác động dù chỉ áp lên một nhóm nhỏ (232/1.487 = 15,6% Lớp 2).
- Cơ chế: thay vì tin mọi nhãn RESTRICTED của LLM, chỉ giữ khi **vừa có `matched_rule` thuộc nhóm
  bằng chứng mạnh (auth_secret/special_category/legal_investigation/ma_strategy) VỪA được engine
  tự xác nhận tín hiệu tương ứng** — hai điều kiện độc lập cùng đúng mới tin, giảm mạnh false
  positive (LLM tự tin nhầm CONFIDENTIAL→RESTRICTED, vốn là lỗi phổ biến nhất của phi4-mini theo
  Pha 13).
- Phân rã 232 file sau khi áp guardrail:

  | kết quả | n | % |
  |---|---|---|
  | qua gate, giữ RESTRICTED tự động | 58 | 25,0% |
  | chuyển `need_review` → người xử lý | 157 | 67,7% |
  | kẹp về CONFIDENTIAL (thiếu bằng chứng, không review) | 17 | 7,3% |

---

## 3. Đọc đúng chi phí/đánh đổi — không chỉ nhìn số thô

- **under tăng nhẹ** (2,4%→3,9%, +1,5 điểm) và **leak-recall RESTRICTED tự động giảm mạnh**
  (0,45→0,04) khi so B→C — nhưng phần lớn phần "giảm" này **không phải mất rò rỉ, mà chuyển đúng
  sang con người**: 157/232 file (67,7%) được gắn cờ `need_review` thay vì tự động đổi nhãn sai.
  Nếu đội review xử lý đúng, leak-recall thực tế (auto + human) ước tính ≈ 0,41 — **vẫn thấp hơn A
  (0,49)** vì cap+1 (guardrail 2) đã tự giới hạn trần ở 0,45, và guardrail siết thêm loại bỏ 17 file
  bị kẹp nhầm không được review.
- **Chi phí vận hành mới phát sinh ở C**: 10,6% toàn bộ Lớp 2 (157/1.487) cần người xem lại thủ
  công — guardrail (2) không có chi phí này, guardrail (1)+(3)+(4) là nguồn chi phí duy nhất.
- **Rủi ro dư còn lại**: 5/123 file RESTRICTED thật (≈4%) bị "mất trắng" — không tự động giữ đúng,
  không được flag review — do `matched_rule` LLM trả về không khớp bằng chứng mạnh nhưng model
  cũng không tự nhận phân vân. Rủi ro thấp nhưng có thật, cần theo dõi.

---

## 4. Kết luận

So với mốc cũ nhất (escalate-only thô, Policy A — tức là trạng thái "có LLM nhưng chưa có kỷ luật
nào áp lên nó"), toàn bộ 2 lớp guardrail của Pha 15 mang lại:

```
A (escalate-only thô)        → C (guardrail đầy đủ)
accuracy  77,8%               → 80,4%   (+2,6 điểm)
over      19,8%                → 15,7%   (−4,1 điểm, giảm ~1/5)
```

đổi lại **under tăng 1,5 điểm** (2,4%→3,9%) và phát sinh **10,6% khối lượng cần người review** —
đây là đánh đổi được đánh giá hợp lý vì phần lớn rủi ro "tăng under" thực chất là rủi ro được
chuyển có kiểm soát sang con người, không phải rò rỉ âm thầm. Guardrail (1)+(3)+(4) (matched_rule
gate) đóng góp phần lớn cải thiện accuracy/over trong C, còn guardrail (2) (cap+1) là cải thiện nhỏ
nhưng "miễn phí" áp dụng trước đó.

**Đây là policy đang chạy production, con số overall chính thức: accuracy 80,4% / over 15,7% /
under 3,9%.**

---

*Ghi chú: một hướng cải thiện khác (cổng dựa trên `conf_llm`, Pha 20) đã được thử nghiệm sau Policy
C nhưng bị loại do triệt tiêu leak-recall RESTRICTED — xem `tailieu/pha20-cong-thuc-tin-cay-lop-llm.md`
nếu cần chi tiết, không phải trọng tâm báo cáo này.*
