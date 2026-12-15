# scripts/notebooks — Pha 4/5 (fit + calibration)

Công cụ đã chốt (freeze doc mục 5): **Notebook Python + `statsmodels`** (`Logit` /
`GLM` binomial). `scikit-learn` chỉ để cross-check accuracy/AUC, không thay kiểm
định hệ số (p-value / Wald).

## Cài đặt

```bash
python -m venv .venv && . .venv/Scripts/activate   # Windows: .venv\Scripts\activate
pip install -r scripts/notebooks/requirements.txt
```

## Chạy Pha 4

Cần trước: `pha2out/features_split.jsonl` (Pha 2) và `pha2out/pha3_base_rate.json`
(Pha 3, `confirmed == true`).

```bash
# headless (khuyến nghị cho CI / lần chạy chính thức)
python scripts/notebooks/pha4_fit.py

# hoặc mở notebook để tinh chỉnh k của φ theo residual (§4.1)
jupyter lab scripts/notebooks/pha4_fit.ipynb
```

`pha4_fit.py` và `pha4_fit.ipynb` là **cùng nội dung** (cặp jupytext, format
`py:percent`). Sửa file `.py`, đồng bộ lại:

```bash
jupytext --sync scripts/notebooks/pha4_fit.py
```

### Biến môi trường (override config)

| biến | mặc định | ý nghĩa |
|---|---|---|
| `PHA4_IN` | `pha2out/features_split.jsonl` | input |
| `PHA4_PHA3` | `pha2out/pha3_base_rate.json` | β0 khởi tạo + cổng chặn |
| `PHA4_OUT` | `pha2out` | thư mục xuất |
| `PHA4_MIN_LENGTH` | `200` | `threshold_min_length` §4.3 — file ngắn hơn → route `short`, KHÔNG vào fit |
| `PHA4_ERR_THRESHOLD` | `0.30` | `threshold_error` §4.3 — `chunk_error_ratio` vượt → route `error` |
| `PHA4_PHI_PCTL` | `75` | phân vị chọn `k` cho φ(x)=1−exp(−x/k) (§4.1) |
| `PHA4_ALPHA` | `0.05` | ngưỡng Wald loại feature (§4.3) |

| `PHA4_FORCE_FIT` | — | `1` = bỏ qua cổng chặn Pha 3 |
| `PHA4_DOMAIN_INTERCEPT` | `1` | §4.5: β0 riêng theo domain (shared slopes) — mặc định BẬT |
| `PHA4_DROP` | — | loại thêm feature trước fit (thử nghiệm) |

**Nhánh B (§4.3)** = file được quét đủ, `effLen ≥ MIN_LENGTH`, `chunk_error_ratio ≤ ERR_THRESHOLD`,
**KHÔNG** có decisive match.

```
z = β0[domain]                                # §4.5 — intercept riêng từng domain
  + β1·φ(keyword_hit_no_match_primary_rules)   # rule có PRIMARY keyword hit, 0 match
  + β2·φ(validator_fail_count)
  + β4·φ(proximity_reject_count)
  + β5·φ(negation_suppress + negation_downgrade)
  + β6·φ(level_gate_downgrade_count)
  + β7·doc_context_discount_applied            # 0/1
  + β8·φ(unstructured_numeric_density)
FileConfidence_B = sigmoid(z)
```

- **β3 (`context_required_skip`) BỎ HẲN** — sàn ~40/file, đo verbosity không phải near-miss.
- **b1** = `keyword_hit_no_match_primary_rules` (đếm rule có PRIMARY hit, 0 match — engine
  Pha 1 bổ sung), thay cho `keyword_hit_no_match_total` (sàn cao).
- Fit tự loại feature **sai dấu** (β > 0, §4.4) rồi **p > α** (§4.3) → β = 0.
- **b2/b5** thường bị loại: hiếm trong branch B (validator/negation → thường có match →
  branch A). β = 0 là hạn chế cấu trúc, không phải fit sai (report ghi rõ).
- Mục 4.2 **là** mục 7.2 (một model, ước lượng bằng MLE).

### Đầu ra

| file | nội dung |
|---|---|
| `pha2out/pha4_model.json` | β0..β8, p-value, std err, `k` của φ, feature bị loại + lý do, so sánh thứ tự \|βᵢ\|, `sanity_ok`, **version ruleset** (git HEAD + sha256 `rules/*.yaml`) |
| `pha2out/models/pha4_model_<git>_<ts>.json` | bản versioned, không ghi đè — truy vết khi recalibrate |
| `pha2out/pha4_fit_report.md` | bảng hệ số + giải trình (DoD) |

### Cổng chặn

- Pha 3 `confirmed == false` → notebook **dừng** (không fit).
- `sanity_ok == false` (đặc biệt `|β7| > |β5|`) → exit code 3, report ghi rõ
  "không dùng làm final" — theo §4.4, nghi leakage / feature sai.

## Chạy Pha 5 (ECE + threshold)

Cần trước: `pha2out/pha4_model.json` (`sanity_ok == true`).

```bash
python scripts/notebooks/pha5_calibrate.py
```

| biến | mặc định | ý nghĩa |
|---|---|---|
| `PHA5_MODEL` | `pha2out/pha4_model.json` | model Pha 4 |
| `PHA5_ERR_THRESHOLD` | `0.30` | §4.3 — `error` route (loại khỏi phễu) |
| `PHA5_HIGH_DEFAULT` | `` | `short` route → confidence này (rỗng = `max(sigmoid(β0), 0.95)`) |
| `PHA5_BUDGET` | `0.70,0.20,0.05,0.05` | ngân sách phễu 4 tầng (freeze doc mục 3) |
| `PHA5_RECALL_TARGET` | `0.90` | recall tối thiểu "miss thật" — **⚠️ chưa chốt Pha 0** |
| `PHA5_BUCKETS` | `10` | số bucket ECE |
| `PHA5_ECE_MAX` | `0.05` | ngưỡng ECE chấp nhận |
| `PHA5_PLATT` | — | `1` = fit Platt scaling bổ sung nếu ECE vượt ngưỡng |
| `PHA5_GRID_LO/HI/STEP` | `0.50/0.99/0.02` | lưới quét `(t1,t2,t3)` |
| `PHA5_CAUGHT_TIER` | `2` | file `y=0` "được bắt" nếu leo thang ≥ Tier N (2 = không ở Tier1) |

### Đầu ra

| file | nội dung |
|---|---|
| `pha2out/pha5_reliability_B.png` | reliability diagram nhánh B |
| `pha2out/pha5_report.md` | ECE + bảng bucket + top ứng viên threshold + hold-out (DoD) |
| `pha2out/pha5_threshold_scan.csv` | toàn bộ lưới `(t1,t2,t3)` đã quét |
| `pha2out/pha5_result.json` (+ versioned) | ngưỡng chọn, ECE val/holdout, phễu hold-out, conflict flag |

### Cổng chặn Pha 5

- Không bộ `(t1,t2,t3)` nào đạt `recall ≥ PHA5_RECALL_TARGET` → exit 4, report
  ghi "**MÂU THUẪN §5.4** — báo bên sở hữu rule set, không ép threshold".
- Hold-out chỉ chạy **một lần**, sau khi threshold đã chốt trên validation (§5.5).

## Chạy Pha 4A (fit Nhánh A)

Song song Pha 4 — fit logistic cho **Nhánh A** (file có decisive match) thay công
thức cộng-trừ do tay.

```bash
python scripts/notebooks/pha4a_fit.py
```

```
z_A = γ0[domain]
    + γ1·base_score                        # min confidence decisive matches
    + γ2·φ(decisive_distinct_rules)
    + γ3·has_validator                     # 0/1
    + γ4·risk                              # = 1 − min(precision §7.2 rule decisive)
    + γ5·φ(level_gate_downgrade_count)     # near-miss under-classification
    + γ6·φ(unstructured_numeric_hits)      # near-miss under-classification
FileConfidence_A = sigmoid(z_A)
```

**Target `PHA4A_TARGET`:**
- **`not_under` (MẶC ĐỊNH)**: `y_A = 1 ⇔ gt_idx ≤ pred_idx` — "KHÔNG rò lọt".
  Over-classification (engine chấm CAO hơn thật) = AN TOÀN cho phễu (không lộ dữ
  liệu, chỉ tốn chi phí) → **không phạt**. `risk = 1 − P(gt ≤ pred | rule)`.
- `exact`: `y_A = 1 ⇔ gt_idx == pred_idx` (phạt cả 2 hướng sai). `risk` = FP-prone.

Dấu kỳ vọng γ1,γ2,γ3 > 0 · γ4,γ5,γ6 < 0. Fit tự loại feature sai dấu / p > α.

| biến | mặc định | ý nghĩa |
|---|---|---|
| `PHA4A_TARGET` | `not_under` | `not_under` (gt≤pred) hoặc `exact` (gt==pred) |
| `PHA4A_DOMAIN_INTERCEPT` | `1` | γ0 riêng theo domain |
| `PHA4A_FP_PRONE` | `health_001,bank_account_001,credentials_001` | prior precision thận trọng hơn |

Đầu ra: `pha2out/pha4a_model.json` (có `feature_spec` để Pha 5 dựng lại
model-driven) (+ versioned), `pha4a_fit_report.md`, `rule_precision_train.json`
(§7.2 đo trên **TRAIN**, target-aware).

**Pha 5 tự nạp `pha4a_model.json`** cho `file_confidence_A` (đọc `feature_spec`);
nếu thiếu → fallback công thức hand-tuned. `PHA5_A_MODEL` để trỏ file khác.

> ⚠️ **Hệ quả `not_under`**: file over-classify vào Tier 1 giữ nhãn over-classify
> (không ai sửa) → phân bố đầu ra lệch 70/20/5/5 (freeze doc mục 3). Ngoài phạm
> vi FileConfidence — quyết định sản phẩm.

> ⚠️ Cần `features_split.jsonl` bản **MỚI** — `pha2_collect.go` bổ sung `decisive_*`,
> `matches[]` (per-match `level`/`validated`), `keyword_hit_no_match_primary_rules`.
> Kèm thay đổi engine (không đổi classification): `models.PublicMatch`/`ScanMatch`
> thêm `Level`/`Validated`; telemetry thêm `KeywordHitNoMatchPrimaryRuleCount`.
>
> **miss thật** = `gt_idx − pred_idx ≥ 1` (engine under-classify) — đúng cho cả 2 nhánh.

> ⚠️ **β mapping** (feature ↔ βᵢ, và `EXPECTED_ORDER`) trong `pha4_fit.py` một phần
> tái dựng từ gợi ý thứ tự ở spec §4.4 — chưa có bảng thiết kế mục 4.2. Đối
> chiếu lại khi có bảng; chỉ cần sửa 2 hằng số `BETA_MAP` / `EXPECTED_ORDER`.
