//go:build ignore

// pha2_collect.go — Pha 2: thu thập feature telemetry + ground truth trên corpus
// có nhãn (rawdata/<domain>__<level>/*.{docx,pdf}).
//
// Chạy engine ĐÃ GẮN INSTRUMENTATION (Pha 1) trên toàn bộ corpus, join telemetry
// với _metadata.jsonl và nhãn thư mục, xuất 1 dòng / file vật lý.
//
//	go run scripts/pha2_collect.go --root rawdata --out pha2out
//	go run scripts/pha2_collect.go --root rawdata --out pha2out --limit 200   # smoke test
//	go run scripts/pha2_collect.go --root rawdata --workers 8
//
// Đầu ra (trong --out):
//   - features.jsonl  : đầy đủ (kể cả map lồng nhau) — nguồn chuẩn
//   - features.csv    : phẳng cho statsmodels/pandas (map → chuỗi JSON, bỏ notes)
//   - collect_report.md : thống kê số file, status, phân bố nhãn/nhánh, mismatch
//
// LƯU Ý FREEZE (tailieu/chot-pham-vi-ky-thuat-prior-pha2.md mục 1): commit Pha 1
// có chạm internal/engine/ nhưng CHỈ thêm counter, không đổi classification
// (xác nhận: TestTelemetryClassificationUnchanged). Đây là ngoại lệ được phép —
// Pha 2 bắt buộc dùng engine đã instrument. Mọi commit SAU đó chạm rules/ hoặc
// internal/engine|extractor theo cách ĐỔI kết quả → phải scan lại từ đầu.
package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/vnpt/dlp-classifier/internal/scanner"
)

// ─── Nhãn ─────────────────────────────────────────────────────────────────────

// folderLevelToGT map hậu tố thư mục / metadata.label → tên level của engine
// (scanner.Level.String()). "top_secret" và "RESTRICTED" là CÙNG mức 3 — xem
// freeze doc mục 1 (lưu ý tên gọi 2 tầng).
var folderLevelToGT = map[string]string{
	"public":       "PUBLIC",
	"internal":     "INTERNAL",
	"confidential": "CONFIDENTIAL",
	"top_secret":   "RESTRICTED",
}

// alwaysSecretNoGate — nhóm rule "lộ 1 lần là đủ hại, không cần corroboration"
// (quy-tac-viet-rule-dlp.md mục C; freeze doc mục 4.2). File ngắn thuộc nhóm này
// KHÔNG được rơi vào Nhánh B (high_default). cvv_001 có level_gate trong YAML
// nhưng freeze doc 4.2 vẫn liệt kê — giữ theo ý định thiết kế, không theo config.
var alwaysSecretNoGate = map[string]bool{
	"credit_card_001":         true,
	"cvv_001":                 true,
	"otp_auth_001":            true,
	"credentials_001":         true,
	"fraud_investigation_001": true,
}

// ─── Metadata ─────────────────────────────────────────────────────────────────

type meta struct {
	ID                    string   `json:"id"`
	Domain                string   `json:"domain"`
	Label                 string   `json:"label"`
	SubType               string   `json:"sub_type"`
	Style                 string   `json:"style"`
	SourceType            string   `json:"source_type"`
	Language              string   `json:"language"`
	LengthTokens          int      `json:"length_tokens"`
	ContainsPII           bool     `json:"contains_pii"`
	SpecialCategorySignal []string `json:"special_category_signals"`
	Identifiability       string   `json:"identifiability"`
	ScaleHint             string   `json:"scale_hint"`
	HasAuthSecret         bool     `json:"has_auth_secret"`
	IsBorderline          bool     `json:"is_borderline"`
	Notes                 string   `json:"notes"`
}

// matchLite là 1 match rút gọn cho dump (đủ để tính FileConfidence nhánh A).
type matchLite struct {
	RuleID     string  `json:"rule_id"`
	Level      int     `json:"level"` // 0..3, đã qua escalation/negation/level_gate
	Confidence float64 `json:"confidence"`
	Validated  bool    `json:"validated"`
}

// matchDumpCap giới hạn số match dump/file — tránh JSONL phình với file nhiều
// match (sao kê hàng nghìn dòng). decisive_* vẫn tính trên TOÀN BỘ match.
const matchDumpCap = 40

type entry struct {
	absPath     string
	docID       string // = metadata id (duy nhất toàn corpus)
	format      string // docx | pdf
	domain      string
	folderLevel string // public|internal|confidential|top_secret
	domainLevel string // "<domain>__<level>" — khóa phân tầng
	m           *meta  // nil nếu không tìm thấy trong _metadata.jsonl
}

// ─── Row xuất ─────────────────────────────────────────────────────────────────

type row struct {
	FileID      string `json:"file_id"` // "<domain>__<level>/<docID>.<format>"
	DocID       string `json:"doc_id"`  // khóa gom split (docx + pdf cùng doc_id)
	Format      string `json:"format"`
	Domain      string `json:"domain"`
	DomainLevel string `json:"domain_level"`
	SourceType  string `json:"source_type"`

	GroundTruthLevel string `json:"ground_truth_level"`
	GTFromMetaLabel  string `json:"gt_from_meta_label"`
	GTConsistent     bool   `json:"gt_consistent"` // folder-level == metadata.label

	PredictedLevel string `json:"predicted_level"` // engine FinalLevel
	Status         string `json:"status"`
	ScanError      string `json:"scan_error,omitempty"`
	ScanDurationMs int64  `json:"scan_duration_ms"`

	// ── Route §4.3 — A | B | short | error (threshold sơ bộ, tái tính được) ──
	Branch              string `json:"branch"`           // A=match-based · B=công thức 4.2 · short=high_default · error=re-extract
	TooShortPrelim      bool   `json:"too_short_prelim"` // file_effective_length < threshold_min_length
	HasAlwaysSecretRule bool   `json:"has_always_secret_rule"`
	// BranchPrelim: giữ tương thích — TRƯỚC ĐÂY = "B" khi tooShort (định nghĩa
	// SAI, xem §4.3). Dùng cột `branch` mới.
	BranchPrelim string `json:"branch_prelim"`

	// ── Feature telemetry (superset — Pha 4 chọn 9 feature mục 4.1) ──────────
	ContextRequiredSkipCount      int            `json:"context_required_skip_count"`
	ValidatorFailCount            int            `json:"validator_fail_count"`
	ProximityRejectCount          int            `json:"proximity_reject_count"`
	NegationSuppressCount         int            `json:"negation_suppress_count"`
	NegationDowngradeCount        int            `json:"negation_downgrade_count"`
	LevelGateDowngradeCount       int            `json:"level_gate_downgrade_count"`
	KeywordHitNoMatchTotal        int            `json:"keyword_hit_no_match_total"`
	KeywordHitNoMatchPrimaryRules int            `json:"keyword_hit_no_match_primary_rules"` // β1 §4.1 (rule có primary hit, 0 match)
	KeywordHitNoMatchRules        map[string]int `json:"keyword_hit_no_match_rules,omitempty"`
	ChunkCount                    int            `json:"chunk_count"`
	ChunkErrorCount               int            `json:"chunk_error_count"`
	ChunkErrorRatio               float64        `json:"chunk_error_ratio"`
	TotalBytes                    int64          `json:"total_bytes"`
	FileEffectiveLength           int64          `json:"file_effective_length"` // proxy = total_bytes (xem ghi chú)
	UnstructuredNumericHits       int            `json:"unstructured_numeric_hits"`
	UnstructuredNumericDensity    float64        `json:"unstructured_numeric_density"` // hits / (effLen/1000) — β8 §4.1
	DocContextDiscountCount       int            `json:"doc_context_discount_count"`

	// ── Pha 8: near-miss under-classification (Nhánh A) ────────────────────
	EscalationNearMissScore       float64        `json:"escalation_near_miss_score"`
	CompoundNearMissScore         float64        `json:"compound_near_miss_score"`
	ValidatorFailInContextCount   int            `json:"validator_fail_in_context_count"`
	HrSensitiveLexiconNoRuleCount int            `json:"hr_sensitive_lexicon_no_rule_count"`

	// ── Lối B (2026-09-14): near-miss cho Nhánh B — xem ke-hoach-tin-hieu-under-
	// classification-nhanh-A.md mục kết luận. compound_near_threshold TÁI DÙNG
	// CompoundNearMissScore ở trên (không có cột riêng).
	AlwaysSecretLexiconHitNoRuleCount int     `json:"always_secret_lexicon_hit_no_rule"`
	IdentifierVolumeNearGateScore     float64 `json:"identifier_volume_near_gate"`

	// ── Match (để tái tính nhánh / FileConfidence nhánh A) ─────────────────
	MatchCount       int            `json:"match_count"`
	MatchedRuleIDs   []string       `json:"matched_rule_ids,omitempty"`
	MatchedRuleCount map[string]int `json:"matched_rule_count,omitempty"`
	Matches          []matchLite    `json:"matches,omitempty"` // cap matchDumpCap

	// ── Nhánh A — decisive match (Level == FinalLevel), xem spec Nhánh A ────
	BranchAApplicable    bool     `json:"branch_a_applicable"` // final_level > PUBLIC && có decisive match
	DecisiveRuleIDs      []string `json:"decisive_rule_ids,omitempty"`
	DecisiveBaseScore    float64  `json:"decisive_base_score"`     // min(confidence) trên decisive
	DecisiveDistinctRule int      `json:"decisive_distinct_rules"` // f(): số rule khác nhau
	DecisiveHasValidator bool     `json:"decisive_has_validator"`  // f(): có validator pass không

	// ── Metadata phụ (rẻ, có thể tương quan) ───────────────────────────────
	SubType         string   `json:"sub_type,omitempty"`
	Style           string   `json:"style,omitempty"`
	LengthTokens    int      `json:"length_tokens"`
	ContainsPII     bool     `json:"contains_pii"`
	HasAuthSecret   bool     `json:"has_auth_secret"`
	SpecialSignals  []string `json:"special_category_signals,omitempty"`
	Identifiability string   `json:"identifiability,omitempty"`
	ScaleHint       string   `json:"scale_hint,omitempty"`
	IsBorderline    bool     `json:"is_borderline"`
	Notes           string   `json:"notes,omitempty"` // chỉ trong JSONL
}

func main() {
	root := flag.String("root", "rawdata", "Thư mục gốc chứa các folder <domain>__<level>")
	outDir := flag.String("out", "pha2out", "Thư mục xuất")
	workers := flag.Int("workers", 0, "Worker count (0 = numCPU, tối đa 8)")
	minLength := flag.Int("min-length", 200, "threshold_min_length sơ bộ — route 'short' (§4.3, freeze doc mục 4)")
	errThreshold := flag.Float64("err-threshold", 0.30, "threshold_error — chunk_error_ratio vượt ngưỡng → route 'error' (§4.3)")
	limit := flag.Int("limit", 0, "Chỉ xử lý N file đầu (0 = tất cả) — dùng smoke test")
	flag.Parse()

	if *workers <= 0 {
		*workers = runtime.NumCPU()
		if *workers > 8 {
			*workers = 8
		}
	}

	entries, warns, err := collectEntries(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "collect:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Corpus: %d file vật lý (docx+pdf), %d file KHÔNG có metadata (join theo nhãn thư mục)\n", len(entries), warns)
	if *limit > 0 && *limit < len(entries) {
		entries = entries[:*limit]
		fmt.Fprintf(os.Stderr, "--limit: chỉ xử lý %d file đầu\n", len(entries))
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "mkdir out:", err)
		os.Exit(1)
	}

	cfg := scanner.DefaultConfig()
	cfg.RulesDir = "./rules"
	cfg.MaxWorkers = *workers
	sc := scanner.New(cfg)

	paths := make(chan string, len(entries))
	byPath := make(map[string]entry, len(entries))
	for _, e := range entries {
		paths <- e.absPath
		byPath[e.absPath] = e
	}
	close(paths)
	sc.ScanPaths(context.Background(), paths)

	jf, err := os.Create(filepath.Join(*outDir, "features.jsonl"))
	must(err)
	defer jf.Close()
	jw := bufio.NewWriterSize(jf, 1<<20)
	defer jw.Flush()
	jenc := json.NewEncoder(jw)
	jenc.SetEscapeHTML(false)

	cf, err := os.Create(filepath.Join(*outDir, "features.csv"))
	must(err)
	defer cf.Close()
	cw := csv.NewWriter(cf)
	defer cw.Flush()
	cw.Write(csvHeader())

	var (
		done      int
		statusCnt = map[string]int{}
		branchCnt = map[string]int{}
		gtCnt     = map[string]int{}
		inconsist int
		chunkErrN int
		predVsGT  = map[string]int{} // "GT>PRED" / "GT<PRED" / "GT=PRED"
	)

	for r := range sc.Results() {
		e, ok := byPath[r.Path]
		if !ok {
			continue
		}
		rw := buildRow(e, r, *minLength, *errThreshold)

		must(jenc.Encode(&rw))
		cw.Write(csvRow(&rw))

		done++
		statusCnt[rw.Status]++
		branchCnt[rw.Branch]++
		gtCnt[rw.GroundTruthLevel]++
		if !rw.GTConsistent {
			inconsist++
		}
		if rw.ChunkErrorCount > 0 {
			chunkErrN++
		}
		predVsGT[cmpLevel(rw.GroundTruthLevel, rw.PredictedLevel)]++

		if done%2000 == 0 {
			fmt.Fprintf(os.Stderr, "  ... %d/%d\n", done, len(entries))
		}
	}
	jw.Flush()
	cw.Flush()

	writeReport(filepath.Join(*outDir, "collect_report.md"), reportData{
		root: *root, total: done, warns: warns, minLength: *minLength, errThreshold: *errThreshold,
		statusCnt: statusCnt, branchCnt: branchCnt, gtCnt: gtCnt,
		inconsist: inconsist, chunkErrN: chunkErrN, predVsGT: predVsGT,
	})
	fmt.Fprintf(os.Stderr, "Xong: %d dòng → %s/{features.jsonl,features.csv,collect_report.md}\n", done, *outDir)
	if inconsist > 0 {
		fmt.Fprintf(os.Stderr, "CẢNH BÁO: %d file có folder-level != metadata.label — xem report\n", inconsist)
	}
}

// ─── Thu thập ─────────────────────────────────────────────────────────────────

func collectEntries(root string) ([]entry, int, error) {
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil, 0, err
	}
	var entries []entry
	warns := 0
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		name := d.Name()
		parts := strings.SplitN(name, "__", 2)
		if len(parts) != 2 {
			continue
		}
		domain, level := parts[0], parts[1]
		if _, ok := folderLevelToGT[level]; !ok {
			continue
		}
		dirPath := filepath.Join(root, name)

		metaByID := loadMeta(filepath.Join(dirPath, "_metadata.jsonl"))

		fis, err := os.ReadDir(dirPath)
		if err != nil {
			return nil, warns, err
		}
		for _, fi := range fis {
			if fi.IsDir() {
				continue
			}
			fn := fi.Name()
			ext := strings.ToLower(filepath.Ext(fn))
			if ext != ".docx" && ext != ".pdf" {
				continue
			}
			docID := strings.TrimSuffix(fn, filepath.Ext(fn))
			m := metaByID[docID]
			if m == nil {
				warns++
			}
			entries = append(entries, entry{
				absPath:     filepath.Join(dirPath, fn),
				docID:       docID,
				format:      strings.TrimPrefix(ext, "."),
				domain:      domain,
				folderLevel: level,
				domainLevel: name,
				m:           m,
			})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].absPath < entries[j].absPath })
	return entries, warns, nil
}

func loadMeta(path string) map[string]*meta {
	out := map[string]*meta{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m meta
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		mm := m
		out[m.ID] = &mm
	}
	return out
}

// ─── Build row ────────────────────────────────────────────────────────────────

func buildRow(e entry, r scanner.ScanResult, minLength int, errThreshold float64) row {
	t := r.Telemetry

	matchCount := map[string]int{}
	for _, m := range r.Matches {
		matchCount[m.RuleID]++
	}
	ruleIDs := make([]string, 0, len(matchCount))
	hasAlwaysSecret := false
	for id := range matchCount {
		ruleIDs = append(ruleIDs, id)
		if alwaysSecretNoGate[id] {
			hasAlwaysSecret = true
		}
	}
	// health_001 pattern HIV/tâm thần: không đọc được Level từng match từ
	// ScanResult → xấp xỉ bằng "có match health_001 VÀ file bị chấm RESTRICTED".
	if matchCount["health_001"] > 0 && r.LevelName == "RESTRICTED" {
		hasAlwaysSecret = true
	}
	sort.Strings(ruleIDs)

	kwNoMatchTotal := 0
	for _, v := range t.KeywordHitNoMatchRules {
		kwNoMatchTotal += v
	}

	// ── decisive match: Level == FinalLevel(file) (spec Nhánh A) ──────────
	finalIdx := int(r.Level)
	var mdump []matchLite
	decisiveRules := map[string]struct{}{}
	decisiveBase := 2.0 // > 1 để min hoạt động; hạ về 0 nếu không có decisive
	decisiveHasValidator := false
	for _, m := range r.Matches {
		if len(mdump) < matchDumpCap {
			mdump = append(mdump, matchLite{RuleID: m.RuleID, Level: m.Level, Confidence: m.Confidence, Validated: m.Validated})
		}
		if m.Level == finalIdx {
			decisiveRules[m.RuleID] = struct{}{}
			if m.Confidence < decisiveBase {
				decisiveBase = m.Confidence
			}
			if m.Validated {
				decisiveHasValidator = true
			}
		}
	}
	decisiveIDs := make([]string, 0, len(decisiveRules))
	for id := range decisiveRules {
		decisiveIDs = append(decisiveIDs, id)
	}
	sort.Strings(decisiveIDs)
	branchAApplicable := finalIdx > 0 && len(decisiveIDs) > 0
	if !branchAApplicable {
		decisiveBase = 0
	}

	effLen := t.TotalBytes // proxy — engine chưa phát "ký tự hữu ích sau khi bỏ nhiễu"
	tooShort := effLen < int64(minLength)

	// ── Route §4.3 (Nhánh B) — KHÔNG trộn "chưa quét được" với "quét rồi, ít
	// bằng chứng". Thứ tự: A (có decisive / always-secret) → error → short → B.
	//   A     : có bằng chứng dương tính → Match-based confidence
	//   error : chunk_error_ratio > threshold_error → re-extract/manual (ngoài phễu)
	//   short : file_effective_length < threshold_min_length → high_default
	//   B     : quét đủ, không decisive → công thức 4.2 (logistic near-miss)
	branch := "B"
	switch {
	case branchAApplicable || hasAlwaysSecret:
		branch = "A"
	case t.ChunkErrorRatio() > errThreshold:
		branch = "error"
	case tooShort:
		branch = "short"
	}

	gt := folderLevelToGT[e.folderLevel]
	gtMeta := ""
	consistent := true
	if e.m != nil {
		gtMeta = folderLevelToGT[e.m.Label]
		consistent = gtMeta == gt
	}

	rw := row{
		FileID:      e.domainLevel + "/" + e.docID + "." + e.format,
		DocID:       e.docID,
		Format:      e.format,
		Domain:      e.domain,
		DomainLevel: e.domainLevel,

		GroundTruthLevel: gt,
		GTFromMetaLabel:  gtMeta,
		GTConsistent:     consistent,

		PredictedLevel: r.LevelName,
		Status:         r.StatusCode.String(),
		ScanError:      r.Error,
		ScanDurationMs: r.Duration.Milliseconds(),

		Branch:              branch,
		BranchPrelim:        branchPrelimLegacy(tooShort, hasAlwaysSecret),
		TooShortPrelim:      tooShort,
		HasAlwaysSecretRule: hasAlwaysSecret,

		ContextRequiredSkipCount:      t.ContextRequiredSkipCount,
		ValidatorFailCount:            t.ValidatorFailCount,
		ProximityRejectCount:          t.ProximityRejectCount,
		NegationSuppressCount:         t.NegationSuppressCount,
		NegationDowngradeCount:        t.NegationDowngradeCount,
		LevelGateDowngradeCount:       t.LevelGateDowngradeCount,
		KeywordHitNoMatchTotal:        kwNoMatchTotal,
		KeywordHitNoMatchPrimaryRules: t.KeywordHitNoMatchPrimaryRuleCount,
		KeywordHitNoMatchRules:        t.KeywordHitNoMatchRules,
		ChunkCount:                    t.ChunkCount,
		ChunkErrorCount:               t.ChunkErrorCount,
		ChunkErrorRatio:               t.ChunkErrorRatio(),
		TotalBytes:                    t.TotalBytes,
		FileEffectiveLength:           effLen,
		UnstructuredNumericHits:       t.UnstructuredNumericHits,
		UnstructuredNumericDensity:    numDensity(t.UnstructuredNumericHits, effLen),
		DocContextDiscountCount:       t.DocContextDiscountCount,
		EscalationNearMissScore:       t.EscalationNearMissScore,
		CompoundNearMissScore:         t.CompoundNearMissScore,
		ValidatorFailInContextCount:   t.ValidatorFailInContextCount,
		HrSensitiveLexiconNoRuleCount: t.HrSensitiveLexiconNoRuleCount,

		AlwaysSecretLexiconHitNoRuleCount: t.AlwaysSecretLexiconHitNoRuleCount,
		IdentifierVolumeNearGateScore:     t.IdentifierVolumeNearGateScore,

		MatchCount:       len(r.Matches),
		MatchedRuleIDs:   ruleIDs,
		MatchedRuleCount: matchCount,
		Matches:          mdump,

		BranchAApplicable:    branchAApplicable,
		DecisiveRuleIDs:      decisiveIDs,
		DecisiveBaseScore:    decisiveBase,
		DecisiveDistinctRule: len(decisiveIDs),
		DecisiveHasValidator: decisiveHasValidator,
	}
	if e.m != nil {
		rw.SourceType = e.m.SourceType
		rw.SubType = e.m.SubType
		rw.Style = e.m.Style
		rw.LengthTokens = e.m.LengthTokens
		rw.ContainsPII = e.m.ContainsPII
		rw.HasAuthSecret = e.m.HasAuthSecret
		rw.SpecialSignals = e.m.SpecialCategorySignal
		rw.Identifiability = e.m.Identifiability
		rw.ScaleHint = e.m.ScaleHint
		rw.IsBorderline = e.m.IsBorderline
		rw.Notes = e.m.Notes
	}
	return rw
}

// numDensity = số chuỗi 8–19 chữ số "trần" trên mỗi 1000 ký tự nội dung hữu ích
// (β8 §4.1 dùng MẬT ĐỘ, không phải count thô — file dài tự nhiên có nhiều số hơn).
// branchPrelimLegacy tái tạo cột `branch_prelim` cũ (định nghĩa SAI theo §4.3 —
// giữ cho script cũ không vỡ).
func branchPrelimLegacy(tooShort, hasAlwaysSecret bool) string {
	if tooShort && !hasAlwaysSecret {
		return "B"
	}
	return "A"
}

func numDensity(hits int, effLen int64) float64 {
	if effLen <= 0 {
		return 0
	}
	return float64(hits) / (float64(effLen) / 1000.0)
}

func cmpLevel(gt, pred string) string {
	li := map[string]int{"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}
	g, p := li[gt], li[pred]
	switch {
	case g == p:
		return "GT=PRED"
	case g > p:
		return "GT>PRED (under-classify)"
	default:
		return "GT<PRED (over-classify)"
	}
}

// ─── CSV ──────────────────────────────────────────────────────────────────────

func csvHeader() []string {
	return []string{
		"file_id", "doc_id", "format", "domain", "domain_level", "source_type",
		"ground_truth_level", "gt_from_meta_label", "gt_consistent",
		"predicted_level", "status", "scan_error", "scan_duration_ms",
		"branch", "branch_prelim", "too_short_prelim", "has_always_secret_rule",
		"context_required_skip_count", "validator_fail_count", "proximity_reject_count",
		"negation_suppress_count", "negation_downgrade_count", "level_gate_downgrade_count",
		"keyword_hit_no_match_total", "keyword_hit_no_match_primary_rules", "keyword_hit_no_match_rules_json",
		"chunk_count", "chunk_error_count", "chunk_error_ratio",
		"total_bytes", "file_effective_length", "unstructured_numeric_hits",
		"unstructured_numeric_density", "doc_context_discount_count",
		"match_count", "matched_rule_ids_json", "matched_rule_count_json",
		"branch_a_applicable", "decisive_rule_ids_json", "decisive_base_score",
		"decisive_distinct_rules", "decisive_has_validator",
		"sub_type", "style", "length_tokens", "contains_pii", "has_auth_secret",
		"special_category_signals_json", "identifiability", "scale_hint", "is_borderline",
	}
}

func csvRow(r *row) []string {
	return []string{
		r.FileID, r.DocID, r.Format, r.Domain, r.DomainLevel, r.SourceType,
		r.GroundTruthLevel, r.GTFromMetaLabel, b(r.GTConsistent),
		r.PredictedLevel, r.Status, r.ScanError, itoa64(r.ScanDurationMs),
		r.Branch, r.BranchPrelim, b(r.TooShortPrelim), b(r.HasAlwaysSecretRule),
		itoa(r.ContextRequiredSkipCount), itoa(r.ValidatorFailCount), itoa(r.ProximityRejectCount),
		itoa(r.NegationSuppressCount), itoa(r.NegationDowngradeCount), itoa(r.LevelGateDowngradeCount),
		itoa(r.KeywordHitNoMatchTotal), itoa(r.KeywordHitNoMatchPrimaryRules), jstr(r.KeywordHitNoMatchRules),
		itoa(r.ChunkCount), itoa(r.ChunkErrorCount), strconv.FormatFloat(r.ChunkErrorRatio, 'f', 4, 64),
		itoa64(r.TotalBytes), itoa64(r.FileEffectiveLength), itoa(r.UnstructuredNumericHits),
		strconv.FormatFloat(r.UnstructuredNumericDensity, 'f', 4, 64), itoa(r.DocContextDiscountCount),
		itoa(r.MatchCount), jstr(r.MatchedRuleIDs), jstr(r.MatchedRuleCount),
		b(r.BranchAApplicable), jstr(r.DecisiveRuleIDs), strconv.FormatFloat(r.DecisiveBaseScore, 'f', 4, 64),
		itoa(r.DecisiveDistinctRule), b(r.DecisiveHasValidator),
		r.SubType, r.Style, itoa(r.LengthTokens), b(r.ContainsPII), b(r.HasAuthSecret),
		jstr(r.SpecialSignals), r.Identifiability, r.ScaleHint, b(r.IsBorderline),
	}
}

// ─── Report ───────────────────────────────────────────────────────────────────

type reportData struct {
	root                 string
	total, warns         int
	minLength            int
	errThreshold         float64
	statusCnt, branchCnt map[string]int
	gtCnt, predVsGT      map[string]int
	inconsist, chunkErrN int
}

func writeReport(path string, d reportData) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Pha 2 — Collect report\n\n")
	fmt.Fprintf(&b, "- root: `%s`\n- Tổng file vật lý (docx+pdf): **%d**\n", d.root, d.total)
	fmt.Fprintf(&b, "- Cảnh báo join metadata (không tìm thấy id): %d\n", d.warns)
	fmt.Fprintf(&b, "- route §4.3 sơ bộ: `threshold_min_length`=%d byte, `threshold_error`=%.2f\n", d.minLength, d.errThreshold)
	fmt.Fprintf(&b, "- folder-level != metadata.label: **%d**\n", d.inconsist)
	fmt.Fprintf(&b, "- file có ≥1 chunk lỗi: %d\n\n", d.chunkErrN)

	writeKV(&b, "## Status", d.statusCnt)
	writeKV(&b, "## Ground truth (nhãn thư mục)", d.gtCnt)
	writeKV(&b, "## Route §4.3 (A / B / short / error)", d.branchCnt)
	writeKV(&b, "## Engine dự đoán vs ground truth", d.predVsGT)

	fmt.Fprintf(&b, "\n## Ghi chú\n")
	fmt.Fprintf(&b, "- `file_effective_length` hiện = `total_bytes` (proxy). Engine chưa phát \"ký tự hữu ích sau khi bỏ khoảng trắng/khung/nhiễu\" (freeze doc mục 4.2). Pha sau cân nhắc bổ sung.\n")
	fmt.Fprintf(&b, "- `branch` (§4.3): A (branch_a_applicable | always-secret) → error (chunk_error_ratio > %.2f) → short (effLen < %d) → B. Mọi ingredient xuất riêng (`branch_a_applicable`, `chunk_error_ratio`, `file_effective_length`, `has_always_secret_rule`) để tái tính khi threshold chốt.\n", d.errThreshold, d.minLength)
	fmt.Fprintf(&b, "- `branch_prelim` (CŨ, định nghĩa SAI) giữ lại chỉ để script cũ không vỡ — dùng `branch`.\n")
	fmt.Fprintf(&b, "- `has_always_secret_rule` gồm: credit_card_001, cvv_001, otp_auth_001, credentials_001, fraud_investigation_001, và (health_001 khi file bị chấm RESTRICTED).\n")
	fmt.Fprintf(&b, "- 9 feature chính thức (mục 4.1) chưa có bảng — file này xuất SUPERSET, Pha 4 chọn cột.\n")

	os.WriteFile(path, []byte(b.String()), 0o644)
}

func writeKV(b *strings.Builder, title string, m map[string]int) {
	fmt.Fprintf(b, "\n%s\n\n| khóa | số file |\n|---|---|\n", title)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "| %s | %d |\n", k, m[k])
	}
}

// ─── helpers ──────────────────────────────────────────────────────────────────

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}
func itoa(i int) string     { return strconv.Itoa(i) }
func itoa64(i int64) string { return strconv.FormatInt(i, 10) }
func b(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
func jstr(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(data)
}
