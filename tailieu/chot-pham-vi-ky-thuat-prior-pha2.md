# Chốt phạm vi kỹ thuật — Lớp prior/hiệu chỉnh (trước Pha 2)

**Trạng thái:** 3/5 mục đã chốt · 2/5 mục còn mở (source_type, threshold) — chờ ký phần đã chốt, tiếp tục làm rõ phần còn lại
**Ngày lập:** 2026-09-04 — **Ngày rà soát/chốt lần 1:** 2026-09-04
**Người soạn:** (engine team) · **Người rà soát kỹ thuật:** Claude (phiên làm việc cùng ngày, đối chiếu trực tiếp với code + `rawdata/`)
**Các bên phê duyệt:** Chủ sở hữu sản phẩm DLP · Chủ nhiệm ruleset · Đầu mối dữ liệu log/telemetry

Mục tiêu tài liệu: khóa các đầu vào KHÔNG được thay đổi trong lúc triển khai lớp
prior, để dữ liệu lấy ở Pha 2 còn giá trị khi fit mô hình ở Pha 4.

---

## 1. Rule set version đang khóa — ✅ ĐÃ CHỐT

| Hạng mục | Giá trị |
|---|---|
| Repo / branch | `dlp-classifier` · `fix/table-format-and-dead-fields` |
| Commit khóa | `4c697c7` (feat: vá lỗ hổng bảng, bật strict_tags_only, dọn dead field) |
| Tag đề xuất | `ruleset-freeze-2026-09` — **cần tạo & push trước khi lấy dữ liệu Pha 2** |
| Số rule leaf | 52 rule đơn + 17 compound rule (đối chiếu `tailieu/RULES.md`, tự động tổng hợp từ `rules/rules.yaml`) |

**Đã xác minh trực tiếp với code** (`internal/engine/classifier.go:37-42`): enum `ClassificationLevel` = `Public(0) / Internal(1) / Confidential(2) / Secret(3)` — đúng 4 giá trị, không đổi trong session vừa qua (chỉ thêm pattern, xóa 4 dead field không liên quan `FinalLevel`/`RuleMatch.Level`).

⚠️ **Lưu ý tên gọi 2 tầng khác nhau — dễ nhầm khi code Pha 2:** hằng số Go trong engine là `Secret`, nhưng chuỗi hiển thị ở tầng `scanner` (`internal/scanner/result.go:21`, field `ScanResult.LevelName`) lại là `"RESTRICTED"`, và tên thư mục dataset là `__top_secret`. Cả 3 đều CÙNG 1 mức (giá trị 3) — khi viết code dump feature Pha 2, chỉ dùng **1 tên chuẩn duy nhất** (khuyến nghị: theo `LevelName` — chuỗi đang dùng xuyên suốt `eval_confusion.go`), map rõ ràng 3 tên còn lại về nó, tránh lẫn lộn.

⚠️ **Cảnh báo drift đã xảy ra thật trong session này** (không phải giả định): `rules/pii/vn_name.yaml`, `rules/pii/health.yaml` đã bị sửa nội dung pattern + `level_gate.strict_tags_only`, và `internal/extractor/pdf.go` đã đổi thuật toán tái dựng layout — tất cả nằm TRONG commit `4c697c7` đang khóa nên bản thân version khóa là nhất quán, nhưng **bất kỳ commit nào SAU `4c697c7` chạm vào `rules/` hoặc `internal/engine/`, `internal/extractor/` đều phải dừng lấy dữ liệu Pha 2 và làm lại từ đầu** (đúng cảnh báo "drift" mục 8 của thiết kế File Confidence gốc).

**Người phê duyệt khóa version:** ___________________  Ngày: _______

### Danh sách level (KHÓA — không thêm/bớt/đổi nghĩa)

Enum engine `ClassificationLevel` = `FinalLevel` = `RuleMatch.Level` = 4 giá trị:

| # | Engine const | YAML | Proto enum |
|---|---|---|---|
| 0 | `Public` | `PUBLIC` | `CLASSIFICATION_LEVEL_PUBLIC` |
| 1 | `Internal` | `INTERNAL` | `CLASSIFICATION_LEVEL_INTERNAL` |
| 2 | `Confidential` | `CONFIDENTIAL` | `CLASSIFICATION_LEVEL_CONFIDENTIAL` |
| 3 | `Secret` | `SECRET` (alias cũ `RESTRICTED` → map về `Secret`) | `CLASSIFICATION_LEVEL_SECRET` |

> Ràng buộc: trong suốt quá trình triển khai prior, KHÔNG sửa `result_level` /
> `level` / `fallback_level` / compound của bất kỳ rule nào, KHÔNG thêm level thứ 5.
> Mọi thay đổi ruleset phải cắt version mới và làm lại việc lấy dữ liệu.
> Nếu có kế hoạch sửa YAML song song → phải hoãn hoặc fork freeze branch.

**Người phê duyệt khóa version:** ___________________  Ngày: _______

---

## 2. Danh sách `source_type` có prior riêng — ⏳ CHƯA CHỐT (quyết định tạm thời bên dưới)

`source_type` HIỆN CHƯA tồn tại trong engine/proto (`ScanRequest` chỉ có `path`,
`min_confidence`, `recursive`, ...). Đây là field mới cần bổ sung ở tầng gọi.

### 2.0 Xung đột tên gọi cần xử lý TRƯỚC — phát hiện khi rà soát `tailieu/`

File `ke-hoach-bo-du-lieu-phan-loai-nhay-cam.md` (mục 5, schema JSONL) đã dùng
đúng tên `source_type` với nghĩa **KHÁC HẲN**: nguồn gốc tạo mẫu dữ liệu huấn
luyện (`"public" | "synthetic"`) — không phải kênh ingestion runtime. Đã xác
nhận field này **thật sự tồn tại** trong `rawdata/*/_metadata.jsonl` hiện có.

→ **Bắt buộc đổi tên 1 trong 2 khái niệm trước khi viết code Pha 2** — đề xuất:
đổi field ở tài liệu này thành `ingestion_channel`, giữ nguyên `source_type` =
provenance dữ liệu (đã có sẵn, không đụng vào).

### 2.1 Đối chiếu với dữ liệu thật — CHƯA CÓ CĂN CỨ ĐỂ CHỐT DANH SÁCH CUỐI

Đã kiểm tra `_metadata.jsonl` của 3 folder (`finance_banking__confidential/
internal/top_secret`, 800 mẫu/folder = 2.400 mẫu):

```
source_type = {"synthetic": 800}   -- cả 3 folder, 100% synthetic, 0% public
```

**Kết luận bằng dữ liệu:** toàn bộ corpus hiện có là văn bản LLM sinh, không có
1 mẫu nào gắn với kênh ingestion thật (email/file-share/web-upload/...). Không
có cơ sở dữ liệu lịch sử nào để ước lượng prior riêng cho từng `ingestion_channel`
ở thời điểm này — khớp với xác nhận trực tiếp của Chủ sở hữu sản phẩm: **hiện
chưa có hệ thống ingestion thật ghi nhận nguồn file**.

### 2.2 Quyết định tạm thời (đến khi có ingestion log thật)

**Dùng 1 `ingestion_channel` DUY NHẤT ("unified") với prior chung** — `β0`
(intercept) là 1 giá trị chung, không tách theo nguồn. Bảng 6 loại đề xuất bên
dưới GIỮ LẠI làm khung mở rộng tương lai (không xóa), nhưng đánh dấu rõ trạng
thái "chưa áp dụng — thiếu dữ liệu lịch sử", không để trống ngầm hiểu như bản
nháp trước:

| `ingestion_channel` (đổi tên từ `source_type`) | Mô tả | Nguồn dữ liệu lịch sử | Đầu mối | Trạng thái |
|---|---|---|---|---|
| `email` | Đính kèm / nội dung mail ra ngoài | Mail gateway log | _____ | Chưa có dữ liệu |
| `internal_file_share` | SharePoint / file server nội bộ | Audit log file share | _____ | Chưa có dữ liệu |
| `web_upload` | Upload qua trình duyệt (webmail, cloud, form) | Proxy / CASB log | _____ | Chưa có dữ liệu |
| `endpoint_removable` | Copy ra USB / ổ ngoài tại endpoint | Agent endpoint log | _____ | Chưa có dữ liệu |
| `cloud_sync` | OneDrive / Google Drive / Dropbox sync | CASB / API connector | _____ | Chưa có dữ liệu |
| `other` / `unified` | **Dùng NGAY cho Pha 2** — mọi file, không phân biệt nguồn | `rawdata/` (2.400+ mẫu synthetic hiện có) | engine team | **Đang dùng** |

**Điều kiện để mở khóa mục này:** có ≥1 nguồn log ingestion thật (mail gateway/
CASB/audit log file share...) với ≥N mẫu có nhãn đúng mỗi loại — chưa xác định N,
cần Chủ sở hữu sản phẩm + Đầu mối dữ liệu log/telemetry chốt cùng lúc với việc
log đó thực sự tồn tại.

**Người phê duyệt danh sách source_type/ingestion_channel:** ___________________  Ngày: _______

---

## 3. Ngân sách phễu mục tiêu — ✅ ĐÃ CHỐT

| Mức | Baseline | Ngân sách chốt |
|---|---|---|
| PUBLIC | 70% | **70%** (giữ baseline) |
| INTERNAL | 20% | **20%** (giữ baseline) |
| CONFIDENTIAL | 5% | **5%** (giữ baseline) |
| SECRET | 5% | **5%** (giữ baseline) |

Giữ nguyên baseline 70/20/5/5 — chưa có lý do dữ liệu để điều chỉnh ở thời điểm
chốt phạm vi. Ngân sách này là mục tiêu phân bố đầu ra sau hiệu chỉnh, KHÔNG
phải phân bố dữ liệu huấn luyện. Thay đổi ngân sách = quyết định sản phẩm,
không phải quyết định kỹ thuật — mọi điều chỉnh sau này (kể cả ở Pha 7.3 khi
chọn threshold t1/t2/t3) phải quay lại xin phê duyệt mục này.

**Người có quyền phê duyệt thay đổi ngân sách:** Chủ sở hữu sản phẩm DLP
Tên: ___________________  Ngày: _______

---

## 4. Threshold sơ bộ — ⏳ CHƯA CHỐT CHÍNH THỨC (2 vướng mắc kỹ thuật mới phát hiện)

| Tham số | Ý nghĩa | Giá trị sơ bộ | Ghi chú |
|---|---|---|---|
| `threshold_error` (`chunk_error_ratio`) | Tỉ lệ chunk lỗi trích xuất / tổng chunk; vượt ngưỡng ⇒ coi file trích xuất không đáng tin, hạ trọng số tín hiệu | **0.30** (khởi điểm — CHƯA THỂ KIỂM CHỨNG, xem 4.1) | Field CHƯA có — engine cần đếm chunk lỗi và phát ra |
| `threshold_min_length` (`file_effective_length`) | Số ký tự văn bản hữu ích sau khi bỏ khoảng trắng/khung/nhiễu; dưới ngưỡng ⇒ không đủ căn cứ, đẩy về prior | **200 ký tự** (khởi điểm — kiểm chứng sơ bộ OK, có 1 rủi ro cần vá, xem 4.2) | Field CHƯA có — engine cần tính và phát ra |

> Hành động engine kèm theo: bổ sung 2 trường này vào `ScanResponse` (và struct
> `ScanOutput`) trước khi thu dữ liệu Pha 2, nếu không sẽ thiếu biến hồi quy.

### 4.1 `threshold_error` — vướng mắc kiến trúc, chưa thể tính "tỷ lệ"

Đã kiểm tra trực tiếp `internal/extractor/pdf.go:34-42` (`ExtractPDF`): hiện
extraction là **all-or-nothing theo TỪNG FILE**, không theo chunk — 1 trang PDF
lỗi (`safePageContent` trả lỗi) khiến hàm `return nil, wrapErr(...)` ngay lập
tức, **hủy toàn bộ file kể cả các trang đọc được bình thường**. Xác nhận qua
`rawdata/` (25.543 file): 10 file lỗi hoàn toàn (`zlib: invalid checksum`),
không có file nào "lỗi một phần".

→ **Khái niệm `chunk_error_ratio` (0.0–1.0) hiện KHÔNG có gì để tính** — chỉ có
2 trạng thái nhị phân (đọc được 100% / lỗi 100%). Trước khi field này có ý
nghĩa, **`pdf.go` cần sửa để bỏ qua từng trang lỗi riêng lẻ** (đếm lại, tiếp
tục các trang còn lại) thay vì abort toàn file — đây là prerequisite kỹ thuật
ở tầng extractor, KHÔNG chỉ là "thêm instrumentation đếm" như mục 91 dưới đây
đang mô tả. Giá trị `0.30` giữ làm placeholder nhưng **không thể coi là đã
kiểm chứng** cho tới khi sửa xong `pdf.go`.

### 4.2 `threshold_min_length` — kiểm chứng bằng dữ liệu thật, phát hiện 1 rủi ro

Đối chiếu với file ngắn nhất thật trong 3 folder `finance_banking__{confidential,
internal,top_secret}` (800 mẫu/folder):

| Folder | File ngắn nhất | Loại | Độ dài extract thật |
|---|---|---|---|
| confidential | `fin_conf_00338` | chat nội bộ tra cứu tài khoản (có tên/CCCD/ngày sinh KH) | ~600 byte |
| internal | `fin_int_00694` | quy trình phê duyệt khoản vay | ~660 byte |
| top_secret | `fin_top_00172` | **tin nhắn chứa mã OTP** (`has_auth_secret=true`, ngắn nhất toàn bộ 2.400 mẫu) | ~598 byte |

Cả 3 đều an toàn trên 200 ký tự — **không có mẫu nào trong corpus hiện tại bị
lọt nhầm vào nhánh "quá ngắn"**.

**Xác nhận thêm trên toàn corpus** (25.533 file, đo trực tiếp bằng extractor
thật, không lấy từ `length_tokens` trong metadata): phân vị 1% (p1) của TOÀN
BỘ file — kể cả riêng nhóm PUBLIC — đã là **744 ký tự**, cao hơn nhiều lần so
với threshold 200. Nói cách khác: `threshold_min_length = 200` gần như KHÔNG
BAO GIỜ kích hoạt trên corpus synthetic hiện có (mọi file, kể cả 1% ngắn nhất,
đều dài hơn ngưỡng ~3.7 lần) — càng củng cố nhận định ở trên: **corpus hiện tại
không đại diện cho case "văn bản ngắn nhưng nhạy cảm" (OTP SMS, mã xác thực rời
rạc...)** vì mọi mẫu đều được LLM sinh dưới dạng văn bản đầy đủ ngữ cảnh
(email/biểu mẫu/báo cáo), không có mẫu nào mô phỏng tin nhắn ngắn thật. Rủi ro
nêu ở mục 4.2 vẫn cần được vá trong thiết kế — dữ liệu hiện tại chỉ không đủ
để PHÁT HIỆN rủi ro này, không có nghĩa là rủi ro không tồn tại.

⚠️ **Rủi ro cấu trúc (chưa xảy ra trong corpus, nhưng sẽ xảy ra trong production
thật):** file OTP ngắn nhất ở trên dài ~600 byte CHỈ VÌ đây là email đầy đủ
tiêu đề/chào hỏi/chữ ký (văn bản LLM sinh có xu hướng boilerplate hoá). **1 tin
nhắn SMS OTP thật** ("Ma OTP giao dich: 642913. KHONG chia se voi ai") có thể
chỉ **40-60 ký tự** — thấp hơn nhiều so với 200. Theo thiết kế mục 4.3 gốc
(`file_effective_length < threshold ⇒ FileConfidence_B = high_default`), 1 tin
nhắn OTP thật ngắn sẽ **bị gán mặc định độ tin cậy cao là Public** — sai hoàn
toàn, vì đây đúng là nhóm "luôn SECRET không gate" theo `quy-tac-viet-rule-dlp.md`
mục C (mã xác thực, lộ 1 lần là đủ gây hại, không cần lặp lại/corroboration).

**Đề xuất vá thiết kế mục 4.3 trước khi triển khai** (không phải vấn đề chọn số,
là vấn đề logic thiếu 1 nhánh rẽ): nếu file (dù ngắn hơn `threshold_min_length`)
có match từ nhóm rule "luôn SECRET không gate" (`credentials_001`, `otp_auth_001`,
`cvv_001`, HIV/tâm thần trong `health_001`...) → **bỏ qua nhánh `high_default`
theo độ dài**, xử lý như Nhánh A (match-based) bình thường. Nếu không, threshold
độ dài sẽ ghi đè lên đúng nhóm rủi ro cao nhất mà ruleset đang cố ý bảo vệ.

**Người phê duyệt threshold (sau khi 2 vướng mắc trên được xử lý):** ___________________  Ngày: _______

---

## 5. Công cụ fit logistic regression — ✅ ĐÃ CHỐT

**Chốt:** Notebook Python + `statsmodels` (`Logit` / `GLM` binomial).

Lý do: mục 7.2 yêu cầu kiểm định ý nghĩa thống kê từng βᵢ (p-value / Wald test),
`statsmodels` cho bảng summary đầy đủ (coef, std err, z, P>|z|, CI). `scikit-learn`
chỉ dùng để cross-check độ chính xác/AUC, không thay thế cho kiểm định hệ số.

Môi trường: `python>=3.10`, `statsmodels`, `pandas`, `numpy`, `scikit-learn`
(đối chiếu), `matplotlib` (chẩn đoán). Notebook lưu trong `scripts/notebooks/`.

---

## Definition of Done — checklist ký xác nhận

- [x] **Rule set version** — commit `4c697c7` khóa, đã đối chiếu enum level với code thật, không đổi cấu trúc `FinalLevel`/`RuleMatch.Level` trong session vừa qua. Còn thiếu: tạo & push tag `ruleset-freeze-2026-09`.
- [ ] **Danh sách `source_type`/`ingestion_channel` cuối cùng** — CHƯA CHỐT được, vì hiện không có dữ liệu ingestion thật (xác nhận qua 2.400 mẫu `_metadata.jsonl`: 100% synthetic). Quyết định tạm: dùng 1 nhóm "unified" duy nhất cho Pha 2, danh sách 6 loại giữ làm khung mở rộng khi có log thật (mục 2.2).
- [x] **Ngân sách phễu** — giữ baseline 70/20/5/5, người phê duyệt thay đổi = Chủ sở hữu sản phẩm DLP.
- [ ] **`threshold_error`/`threshold_min_length`** — có giá trị khởi điểm (0.30 / 200 ký tự) nhưng CHƯA CHỐT chính thức vì 2 vướng mắc mới phát hiện: (1) `chunk_error_ratio` không tính được với kiến trúc `pdf.go` hiện tại (all-or-nothing theo file, cần sửa extractor trước — mục 4.1); (2) thiết kế mục 4.3 thiếu nhánh loại trừ cho nhóm rule "luôn SECRET không gate" (OTP/credentials/CVV...) — file ngắn thuộc nhóm này không được phép rơi vào `high_default` (mục 4.2).
- [ ] Thống nhất engine sẽ phát `chunk_error_ratio` + `file_effective_length` trước Pha 2 — phụ thuộc mục thresold ở trên được xử lý xong.
- [x] **Công cụ fit** = statsmodels notebook (`Logit`/`GLM` binomial), đã thống nhất.

### Vấn đề xuyên suốt cần xử lý trước khi bắt đầu code Pha 2 (không thuộc riêng mục nào)

- Đổi tên field `source_type` → `ingestion_channel` trong tài liệu thiết kế File Confidence gốc, để không đụng field `source_type` (public/synthetic) đã có sẵn trong `rawdata/_metadata.jsonl` (mục 2.0).

| Vai trò | Tên | Chữ ký | Ngày |
|---|---|---|---|
| Chủ sở hữu sản phẩm DLP | | | |
| Chủ nhiệm ruleset | | | |
| Đầu mối dữ liệu log/telemetry | | | |
| Engine team | | | |
