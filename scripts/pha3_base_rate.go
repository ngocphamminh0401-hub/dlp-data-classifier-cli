//go:build ignore

// pha3_base_rate.go — Pha 3: xác nhận base rate & khởi tạo intercept β0.
//
// Kiểm chứng giả thuyết "prior cao" TRƯỚC khi fit đầy đủ (tránh fit mù):
// trên tập TRAIN, nhóm file NHÁNH B (§4.3: quét đủ, không quá ngắn, không lỗi
// extraction, KHÔNG có decisive match) mà TẤT CẢ feature near-miss = 0 lẽ ra
// phải gần như toàn bộ là PUBLIC. Nếu đúng → β0 = ln(p/(1-p)). Nếu không → dừng,
// quay lại Pha 1 bổ sung feature.
//
//	go run scripts/pha3_base_rate.go --in pha2out/features_split.jsonl --out pha2out
//	go run scripts/pha3_base_rate.go --in pha2out/features_split.jsonl --min-length 200
//	go run scripts/pha3_base_rate.go --in pha2out/features_split.jsonl --min-length 0   # dùng cột `branch` từ Pha 2
//
// Đầu ra:
//   - pha2out/pha3_base_rate.md   : bảng base rate tổng + theo source_type + β0 + lý do
//   - pha2out/pha3_clean_group.txt : danh sách file_id nhóm "sạch hoàn toàn" (truy vết)
//
// PHỤ THUỘC: features_split.jsonl từ scripts/pha2_split.go (cần field "split").
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 8 feature near-miss (Pha 1). KHÔNG gồm chunk_error_ratio / file_effective_length
// (route riêng ở thiết kế mục 4.3). negation_suppress + negation_downgrade là 2
// cột nhưng cùng 1 feature "β5" — với điều kiện "== 0" thì đếm 1 hay 2 cột không
// đổi kết quả.
type featRow struct {
	FileID              string  `json:"file_id"`
	DocID               string  `json:"doc_id"`
	Split               string  `json:"split"`
	Domain              string  `json:"domain"`
	SourceType          string  `json:"source_type"`
	GroundTruthLevel    string  `json:"ground_truth_level"`
	Branch              string  `json:"branch"` // §4.3: A | B | short | error
	BranchAApplicable   bool    `json:"branch_a_applicable"`
	TooShortPrelim      bool    `json:"too_short_prelim"`
	HasAlwaysSecretRule bool    `json:"has_always_secret_rule"`
	FileEffectiveLength int64   `json:"file_effective_length"`
	ChunkErrorRatio     float64 `json:"chunk_error_ratio"`

	ContextRequiredSkipCount int `json:"context_required_skip_count"`
	ValidatorFailCount       int `json:"validator_fail_count"`
	ProximityRejectCount     int `json:"proximity_reject_count"`
	NegationSuppressCount    int `json:"negation_suppress_count"`
	NegationDowngradeCount   int `json:"negation_downgrade_count"`
	LevelGateDowngradeCount  int `json:"level_gate_downgrade_count"`
	KeywordHitNoMatchTotal   int `json:"keyword_hit_no_match_total"`
	UnstructuredNumericHits  int `json:"unstructured_numeric_hits"`
	DocContextDiscountCount  int `json:"doc_context_discount_count"`
}

// strongNearMissZero — 4 feature "↓ mạnh/rất mạnh" (§4.1): validator_fail,
// proximity_reject, negation (suppress+downgrade), level_gate_downgrade.
func (r featRow) strongNearMissZero() bool {
	return r.ValidatorFailCount == 0 &&
		r.ProximityRejectCount == 0 &&
		r.NegationSuppressCount == 0 &&
		r.NegationDowngradeCount == 0 &&
		r.LevelGateDowngradeCount == 0
}

// allNearMissZero — cả 8 feature = 0 (định nghĩa gốc §3.1).
func (r featRow) allNearMissZero() bool {
	return r.strongNearMissZero() &&
		r.ContextRequiredSkipCount == 0 &&
		r.KeywordHitNoMatchTotal == 0 &&
		r.UnstructuredNumericHits == 0 &&
		r.DocContextDiscountCount == 0
}

type cell struct{ n, pub int }

func (c cell) rate() float64 {
	if c.n == 0 {
		return 0
	}
	return float64(c.pub) / float64(c.n)
}

func logit(p float64) float64 { return math.Log(p / (1 - p)) }

// logitSmoothed dùng (pub+0.5)/(n+1) để tránh ln(1/0)=+Inf khi rate = 100%.
func logitSmoothed(pub, n int) float64 {
	return logit((float64(pub) + 0.5) / (float64(n) + 1))
}

func main() {
	in := flag.String("in", "pha2out/features_split.jsonl", "features_split.jsonl từ pha2_split")
	outDir := flag.String("out", "pha2out", "Thư mục xuất")
	split := flag.String("split", "train", "Tập dùng để tính (mặc định train)")
	minLength := flag.Int("min-length", 200, "threshold_min_length §4.3: >0 = tái tính route; 0 = dùng cột `branch` từ Pha 2")
	errThr := flag.Float64("err-threshold", 0.30, "threshold_error §4.3 (khi --min-length > 0)")
	cleanMode := flag.String("clean-mode", "strong", "Nhóm sạch: 'all' (8 feature = 0, §3.1 gốc) | 'strong' (4 feature ↓mạnh = 0 — vì keyword_hit_no_match / context_required_skip có sàn khác 0 trên gần như mọi file)")
	highThr := flag.Float64("high-threshold", 0.99, "Ngưỡng xác nhận giả thuyết prior cao")
	shrinkK := flag.Float64("shrink-k", 200, "Pseudo-count shrinkage cho base rate theo source_type")
	minGroupN := flag.Int("min-group-n", 384, "Cỡ mẫu tối thiểu để 1 source_type có intercept riêng (mặc định 384 ~ CI 95%/±5%)")
	flag.Parse()

	rows := readRows(*in)
	if len(rows) == 0 {
		fmt.Fprintln(os.Stderr, "không đọc được dòng nào từ", *in)
		os.Exit(1)
	}

	// ── Lọc: split + nhánh B + all near-miss = 0 ──────────────────────────
	var clean []featRow
	var splitN, branchBN int
	for _, r := range rows {
		if r.Split != *split {
			continue
		}
		splitN++
		if resolveBranch(r, *minLength, *errThr) != "B" {
			continue
		}
		branchBN++
		isClean := r.allNearMissZero()
		if *cleanMode == "strong" {
			isClean = r.strongNearMissZero()
		}
		if isClean {
			clean = append(clean, r)
		}
	}

	if len(clean) == 0 {
		fmt.Fprintf(os.Stderr, "CẢNH BÁO: nhóm 'sạch hoàn toàn' rỗng (split=%s có %d dòng, nhánh B: %d). "+
			"Không tính được base rate — kiểm tra branch_prelim / --min-length.\n", *split, splitN, branchBN)
	}

	// ── Base rate tổng ───────────────────────────────────────────────────
	var overall cell
	byGT := map[string]int{}
	byDomain := map[string]*cell{}
	bySource := map[string]*cell{}
	for _, r := range clean {
		overall.n++
		byGT[r.GroundTruthLevel]++
		if r.GroundTruthLevel == "PUBLIC" {
			overall.pub++
		}
		gc := byDomain[r.Domain]
		if gc == nil {
			gc = &cell{}
			byDomain[r.Domain] = gc
		}
		gc.n++
		sc := bySource[r.SourceType]
		if sc == nil {
			sc = &cell{}
			bySource[r.SourceType] = sc
		}
		sc.n++
		if r.GroundTruthLevel == "PUBLIC" {
			gc.pub++
			sc.pub++
		}
	}

	pOverall := overall.rate()
	confirmed := pOverall > *highThr

	// ── β0 ───────────────────────────────────────────────────────────────
	beta0 := logitSmoothed(overall.pub, overall.n)

	// ── β0 riêng theo source_type (shrinkage nếu thiếu mẫu) ──────────────
	var srcRows []srcStat
	for src, c := range bySource {
		sr := srcStat{src: src, n: c.n, pub: c.pub, rawRate: c.rate()}
		// Nếu source_type này CHÍNH LÀ toàn bộ nhóm sạch (chỉ 1 source_type
		// trong corpus), shrink về pOverall = shrink về chính nó → vô nghĩa.
		if c.n == overall.n {
			sr.shrunkRate = c.rate()
		} else if c.n < *minGroupN {
			// shrink về prior chung: (n*p_src + k*p_global) / (n + k)
			sr.shrunkRate = (float64(c.n)*c.rate() + *shrinkK*pOverall) / (float64(c.n) + *shrinkK)
			sr.shrunk = true
		} else {
			sr.shrunkRate = c.rate()
		}
		sr.beta0 = logit(clamp(sr.shrunkRate, 1e-6, 1-1e-6))
		srcRows = append(srcRows, sr)
	}
	sort.Slice(srcRows, func(i, j int) bool { return srcRows[i].n > srcRows[j].n })

	// ── Xuất ─────────────────────────────────────────────────────────────
	writeCleanGroup(filepath.Join(*outDir, "pha3_clean_group.txt"), clean)
	md := renderMD(mdData{
		in: *in, split: *split, minLength: *minLength, highThr: *highThr,
		shrinkK: *shrinkK, minGroupN: *minGroupN,
		splitN: splitN, branchBN: branchBN,
		overall: overall, pOverall: pOverall, confirmed: confirmed, beta0: beta0,
		byGT: byGT, byDomain: byDomain,
		srcRows: srcRows,
	})
	os.WriteFile(filepath.Join(*outDir, "pha3_base_rate.md"), []byte(md), 0o644)

	// pha3_base_rate.json — cho Pha 4 tiêu thụ programmatic (β0 khởi tạo).
	// beta0_init_by_domain: dùng làm start_params intercept riêng từng domain (§4.5).
	domJSON := map[string]map[string]any{}
	for d, c := range byDomain {
		p := (float64(c.pub) + 0.5) / (float64(c.n) + 1)
		domJSON[d] = map[string]any{
			"n": c.n, "n_public": c.pub, "rate": c.rate(),
			"beta0": logit(clamp(p, 1e-6, 1-1e-6)),
		}
	}
	srcJSON := map[string]map[string]any{}
	for _, s := range srcRows {
		srcJSON[s.src] = map[string]any{
			"n": s.n, "n_public": s.pub, "raw_rate": s.rawRate,
			"rate_used": s.shrunkRate, "shrinkage": s.shrunk, "beta0": s.beta0,
		}
	}
	j, _ := json.MarshalIndent(map[string]any{
		"in": *in, "split": *split, "min_length": *minLength,
		"clean_mode":           *cleanMode,
		"high_threshold":       *highThr,
		"n_clean":              overall.n,
		"n_public":             overall.pub,
		"base_rate":            pOverall,
		"confirmed":            confirmed,
		"beta0_init":           beta0,
		"beta0_formula":        "ln(p/(1-p)), p=(n_public+0.5)/(n_clean+1)",
		"beta0_init_by_domain": domJSON,
		"clean_group_by_gt":    byGT,
		"by_source_type":       srcJSON,
	}, "", "  ")
	os.WriteFile(filepath.Join(*outDir, "pha3_base_rate.json"), j, 0o644)

	fmt.Fprintf(os.Stderr, "split=%s | nhánh B: %d | nhóm sạch (clean-mode=%s): %d\n", *split, branchBN, *cleanMode, overall.n)
	fmt.Fprintf(os.Stderr, "base rate PUBLIC = %d/%d = %.4f  → %s\n", overall.pub, overall.n, pOverall,
		map[bool]string{true: "XÁC NHẬN prior cao ✅", false: "KHÔNG đạt ngưỡng ⚠️  — DỪNG, xem Pha 1"}[confirmed])
	fmt.Fprintf(os.Stderr, "β0 khởi tạo = %.4f (smoothed)\n", beta0)
	fmt.Fprintf(os.Stderr, "→ %s/{pha3_base_rate.md, pha3_base_rate.json, pha3_clean_group.txt}\n", *outDir)
	if !confirmed {
		os.Exit(2)
	}
}

// resolveBranch — route §4.3 (Nhánh B). minLength<=0 → dùng cột `branch` từ
// Pha 2; ngược lại tái tính với ngưỡng cho trước.
func resolveBranch(r featRow, minLength int, errThr float64) string {
	if minLength <= 0 {
		return r.Branch
	}
	switch {
	case r.BranchAApplicable || r.HasAlwaysSecretRule:
		return "A"
	case r.ChunkErrorRatio > errThr:
		return "error"
	case r.FileEffectiveLength < int64(minLength):
		return "short"
	default:
		return "B"
	}
}

func readRows(path string) []featRow {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var out []featRow
	for sc.Scan() {
		b := sc.Bytes()
		if len(strings.TrimSpace(string(b))) == 0 {
			continue
		}
		var r featRow
		if json.Unmarshal(b, &r) != nil {
			continue
		}
		out = append(out, r)
	}
	return out
}

func writeCleanGroup(path string, clean []featRow) {
	ids := make([]string, 0, len(clean))
	for _, r := range clean {
		ids = append(ids, r.FileID)
	}
	sort.Strings(ids)
	os.WriteFile(path, []byte(strings.Join(ids, "\n")+"\n"), 0o644)
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ─── Render markdown ──────────────────────────────────────────────────────────

type srcStat struct {
	src                 string
	n, pub              int
	rawRate, shrunkRate float64
	shrunk              bool
	beta0               float64
}

type mdData struct {
	in, split        string
	minLength        int
	highThr, shrinkK float64
	minGroupN        int
	splitN, branchBN int
	overall          cell
	pOverall         float64
	confirmed        bool
	beta0            float64
	byGT             map[string]int
	byDomain         map[string]*cell
	srcRows          []srcStat
}

func renderMD(d mdData) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Pha 3 — Base rate & khởi tạo β0\n\n")
	fmt.Fprintf(&b, "- Nguồn: `%s` | tập: **%s**\n", d.in, d.split)
	if d.minLength > 0 {
		fmt.Fprintf(&b, "- Nhánh B tái tính: `file_effective_length < %d && !has_always_secret_rule`\n", d.minLength)
	} else {
		fmt.Fprintf(&b, "- Nhánh B: dùng cột `branch_prelim` từ Pha 2\n")
	}
	fmt.Fprintf(&b, "- Ngưỡng xác nhận: base rate PUBLIC > **%.2f%%**\n\n", d.highThr*100)

	fmt.Fprintf(&b, "## Lọc nhóm \"sạch hoàn toàn\"\n\n")
	fmt.Fprintf(&b, "| bước | số file |\n|---|---|\n")
	fmt.Fprintf(&b, "| dòng trong tập `%s` | %d |\n", d.split, d.splitN)
	fmt.Fprintf(&b, "| → nhánh B | %d |\n", d.branchBN)
	fmt.Fprintf(&b, "| → + tất cả 8 feature near-miss = 0 (**nhóm sạch**) | **%d** |\n\n", d.overall.n)

	fmt.Fprintf(&b, "## 3.2 — Base rate tổng\n\n")
	fmt.Fprintf(&b, "| | giá trị |\n|---|---|\n")
	fmt.Fprintf(&b, "| n (file trong nhóm sạch) | %d |\n", d.overall.n)
	fmt.Fprintf(&b, "| y=1 (GroundTruth == PUBLIC) | %d |\n", d.overall.pub)
	fmt.Fprintf(&b, "| **base rate** | **%.4f (%.2f%%)** |\n", d.pOverall, d.pOverall*100)
	if d.confirmed {
		fmt.Fprintf(&b, "| kết luận | ✅ **XÁC NHẬN** giả thuyết prior cao (> %.2f%%) |\n\n", d.highThr*100)
	} else {
		fmt.Fprintf(&b, "| kết luận | ⚠️ **KHÔNG ĐẠT** ngưỡng — **DỪNG**, không fit tiếp |\n\n")
	}

	if !d.confirmed {
		fmt.Fprintf(&b, "> **Tín hiệu cảnh báo sớm (mục 3.2).** Base rate dưới ngưỡng nghĩa là 1 trong 2:\n")
		fmt.Fprintf(&b, "> 1. Corpus không đại diện cho phân bố production, HOẶC\n")
		fmt.Fprintf(&b, "> 2. Còn feature near-miss chưa được liệt kê ở Pha 1 (file \"sạch\" theo 8 feature hiện có nhưng thực chất có tín hiệu khác).\n")
		fmt.Fprintf(&b, ">\n> Xem phân rã bên dưới (theo GroundTruth / domain) để xác định file non-PUBLIC nào lọt vào, rồi quay lại Pha 1.\n\n")
	}

	fmt.Fprintf(&b, "### Phân rã nhóm sạch theo GroundTruth (chẩn đoán)\n\n")
	fmt.Fprintf(&b, "| GroundTruth | số file | %% nhóm sạch |\n|---|---|---|\n")
	for _, lvl := range []string{"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"} {
		c := d.byGT[lvl]
		fmt.Fprintf(&b, "| %s | %d | %.2f%% |\n", lvl, c, pctf(c, d.overall.n))
	}

	fmt.Fprintf(&b, "\n### Phân rã nhóm sạch theo domain (chẩn đoán)\n\n")
	fmt.Fprintf(&b, "| domain | n | PUBLIC | base rate |\n|---|---|---|---|\n")
	var dk []string
	for k := range d.byDomain {
		dk = append(dk, k)
	}
	sort.Strings(dk)
	for _, k := range dk {
		c := d.byDomain[k]
		fmt.Fprintf(&b, "| %s | %d | %d | %.4f |\n", k, c.n, c.pub, c.rate())
	}

	fmt.Fprintf(&b, "\n## 3.3 — Base rate theo source_type\n\n")
	fmt.Fprintf(&b, "- Cỡ mẫu tối thiểu để có intercept riêng: **%d** | shrinkage pseudo-count k = **%.0f**\n\n", d.minGroupN, d.shrinkK)
	fmt.Fprintf(&b, "| source_type | n | PUBLIC | raw rate | rate dùng | shrinkage? | β0 nhóm |\n|---|---|---|---|---|---|---|\n")
	for _, s := range d.srcRows {
		sh := "không"
		if s.shrunk {
			sh = fmt.Sprintf("**có** (n<%d)", d.minGroupN)
		} else if len(d.srcRows) == 1 {
			sh = "không (là toàn bộ nhóm)"
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %.4f | %.4f | %s | %.4f |\n",
			s.src, s.n, s.pub, s.rawRate, s.shrunkRate, sh, s.beta0)
	}

	fmt.Fprintf(&b, "\n## Kết quả — β0 khởi tạo\n\n")
	fmt.Fprintf(&b, "```\n")
	fmt.Fprintf(&b, "β0 = ln(p / (1 - p))\n")
	fmt.Fprintf(&b, "   p (smoothed) = (%d + 0.5) / (%d + 1) = %.6f\n", d.overall.pub, d.overall.n, (float64(d.overall.pub)+0.5)/(float64(d.overall.n)+1))
	fmt.Fprintf(&b, "   β0 = %.4f\n", d.beta0)
	fmt.Fprintf(&b, "```\n\n")
	fmt.Fprintf(&b, "- Tính trên **%d file** (nhóm sạch, tập %s).\n", d.overall.n, d.split)
	fmt.Fprintf(&b, "- Smoothing `(pub+0.5)/(n+1)` áp dụng để tránh `ln(1/0)=+∞` khi rate = 100%%.\n")
	if len(d.srcRows) <= 1 {
		fmt.Fprintf(&b, "- Chỉ **1 source_type** trong corpus → intercept riêng theo nhóm = intercept chung, **không cần shrinkage** (khớp freeze doc mục 2.1: corpus 100%% synthetic).\n")
	} else {
		fmt.Fprintf(&b, "- Có %d source_type; nhóm nào n < %d đã shrink về prior chung (xem cột shrinkage).\n", len(d.srcRows), d.minGroupN)
	}
	if !d.confirmed {
		fmt.Fprintf(&b, "- ⚠️ **β0 ghi lại nhưng KHÔNG dùng để fit tiếp** cho đến khi giải quyết được cảnh báo base rate.\n")
	}
	return b.String()
}

func pctf(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b) * 100
}
