//go:build ignore

// pha2_split.go — Pha 2.3: tách train / validation / hold-out theo doc_id.
//
//	go run scripts/pha2_split.go --in pha2out/features.jsonl --out pha2out
//	go run scripts/pha2_split.go --in pha2out/features.jsonl --out pha2out --train 70 --val 15
//
// Nguyên tắc:
//   - Gom theo doc_id: .docx và .pdf CÙNG doc_id luôn cùng 1 tập (no leakage).
//   - Deterministic: bucket = fnv1a(doc_id) % 100 → tái lập được, không cần seed.
//   - forcedTrain: các doc_id được tham chiếu TRỰC TIẾP trong internal/engine,
//     internal/extractor, rules/ (exception thủ công trong shouldSkipPostFilter
//     v.v.) BỊ ÉP vào train — để validation/hold-out KHÔNG chứa file mà rule đã
//     được tinh chỉnh dựa trên chính nó (freeze doc / thiết kế mục 8: "Feature
//     leakage theo corpus test"). Nếu bỏ qua, ECE/threshold ở Pha 5 lạc quan giả.
//
// Đầu ra (trong --out):
//   - features_split.jsonl : như features.jsonl + thêm field "split"
//   - splits/train.txt, validation.txt, holdout.txt : danh sách doc_id
//   - split_report.md : ma trận split × (domain__level), % lệch, số forcedTrain
//
// Danh sách forcedTrain sinh từ:
//
//	grep -rhoE '(fin|health|hr|ins)_(conf|int|pub|top)_[0-9]{5}' \
//	  internal/engine/ internal/extractor/ rules/ | sort -u
//
// Chạy lại lệnh trên nếu rules/engine thay đổi để cập nhật hằng số bên dưới.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var forcedTrain = map[string]bool{
	"fin_conf_00009": true, "fin_conf_00026": true, "fin_int_00029": true,
	"fin_int_00036": true, "fin_int_00044": true, "fin_int_00047": true,
	"fin_int_00092": true, "fin_int_00298": true, "fin_pub_00008": true,
	"fin_top_00007": true, "fin_top_00014": true, "fin_top_00676": true,
	"health_conf_00004": true, "health_conf_00009": true, "health_conf_00076": true,
	"health_conf_00093": true, "health_conf_00106": true, "health_conf_00206": true,
	"health_int_00001": true, "health_int_00006": true, "health_int_00007": true,
	"health_int_00028": true, "health_int_00030": true, "health_int_00063": true,
	"health_int_00071": true, "health_int_00156": true, "health_int_00429": true,
	"health_int_00530": true, "health_int_00572": true, "health_int_00611": true,
	"health_int_00616": true, "health_int_00635": true, "health_int_00640": true,
	"health_int_00645": true, "health_int_00660": true, "health_int_00682": true,
	"health_int_00702": true, "health_int_00704": true, "health_int_00748": true,
	"health_int_00751": true, "health_int_00763": true, "health_int_00765": true,
	"health_pub_00008": true, "health_pub_00128": true,
	"hr_conf_00021": true, "hr_conf_00054": true, "hr_conf_00201": true,
	"hr_conf_00589": true, "hr_int_00001": true, "hr_int_00005": true,
	"hr_int_00008": true, "hr_int_00075": true, "hr_int_00107": true,
	"hr_int_00121": true, "hr_int_00315": true, "hr_pub_00003": true,
	"hr_top_00001": true, "hr_top_00004": true, "hr_top_00017": true,
	"ins_int_00027": true, "ins_int_00152": true, "ins_int_00286": true,
	"ins_top_00252": true,
}

type minRow struct {
	DocID       string `json:"doc_id"`
	DomainLevel string `json:"domain_level"`
}

func main() {
	in := flag.String("in", "pha2out/features.jsonl", "features.jsonl từ pha2_collect")
	outDir := flag.String("out", "pha2out", "Thư mục xuất")
	trainPct := flag.Int("train", 70, "% train")
	valPct := flag.Int("val", 15, "% validation (hold-out = phần còn lại)")
	flag.Parse()

	if *trainPct+*valPct >= 100 || *trainPct <= 0 || *valPct <= 0 {
		fmt.Fprintln(os.Stderr, "train + val phải trong (0,100) và < 100")
		os.Exit(1)
	}

	// ── 1. doc_id → domain_level (đọc 1 lượt) ──────────────────────────────
	docLevel := map[string]string{}
	scanJSONL(*in, func(line []byte) {
		var m minRow
		if json.Unmarshal(line, &m) == nil && m.DocID != "" {
			docLevel[m.DocID] = m.DomainLevel
		}
	})
	if len(docLevel) == 0 {
		fmt.Fprintln(os.Stderr, "không đọc được doc_id nào từ", *in)
		os.Exit(1)
	}

	// ── 2. gán split cho từng doc_id ──────────────────────────────────────
	split := make(map[string]string, len(docLevel))
	forcedSeen := map[string]int{} // domain_level → số forcedTrain
	for id, dl := range docLevel {
		if forcedTrain[id] {
			split[id] = "train"
			forcedSeen[dl]++
			continue
		}
		switch bkt := bucket(id); {
		case bkt < *trainPct:
			split[id] = "train"
		case bkt < *trainPct+*valPct:
			split[id] = "validation"
		default:
			split[id] = "holdout"
		}
	}

	// ── 3. features_split.jsonl (rejoin theo doc_id, giữ nguyên dòng gốc) ──
	if err := os.MkdirAll(filepath.Join(*outDir, "splits"), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sf, err := os.Create(filepath.Join(*outDir, "features_split.jsonl"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sw := bufio.NewWriterSize(sf, 1<<20)
	rowsPerSplit := map[string]int{}
	scanJSONL(*in, func(line []byte) {
		var m minRow
		json.Unmarshal(line, &m)
		s := split[m.DocID]
		// chèn "split":"..." vào cuối object (trước '}')
		trimmed := strings.TrimRight(string(line), " \r\n")
		if !strings.HasSuffix(trimmed, "}") {
			return
		}
		out := trimmed[:len(trimmed)-1] + `,"split":"` + s + `"}`
		sw.WriteString(out)
		sw.WriteByte('\n')
		rowsPerSplit[s]++
	})
	sw.Flush()
	sf.Close()

	// ── 4. splits/*.txt ──────────────────────────────────────────────────
	bySplit := map[string][]string{}
	for id, s := range split {
		bySplit[s] = append(bySplit[s], id)
	}
	for _, s := range []string{"train", "validation", "holdout"} {
		ids := bySplit[s]
		sort.Strings(ids)
		name := s + ".txt"
		if s == "validation" {
			name = "validation.txt"
		}
		os.WriteFile(filepath.Join(*outDir, "splits", name), []byte(strings.Join(ids, "\n")+"\n"), 0o644)
	}

	// ── 5. report ────────────────────────────────────────────────────────
	writeSplitReport(filepath.Join(*outDir, "split_report.md"), docLevel, split, forcedSeen, rowsPerSplit, *trainPct, *valPct)

	fmt.Fprintf(os.Stderr, "doc_id: %d | train=%d validation=%d holdout=%d | forcedTrain khớp corpus=%d\n",
		len(docLevel), countSplit(split, "train"), countSplit(split, "validation"), countSplit(split, "holdout"), sumMap(forcedSeen))
	fmt.Fprintf(os.Stderr, "→ %s/{features_split.jsonl, splits/, split_report.md}\n", *outDir)
}

func bucket(docID string) int {
	h := fnv.New32a()
	h.Write([]byte(docID))
	return int(h.Sum32() % 100)
}

func scanJSONL(path string, fn func([]byte)) {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		b := sc.Bytes()
		if len(strings.TrimSpace(string(b))) == 0 {
			continue
		}
		cp := make([]byte, len(b))
		copy(cp, b)
		fn(cp)
	}
}

func countSplit(m map[string]string, want string) int {
	n := 0
	for _, v := range m {
		if v == want {
			n++
		}
	}
	return n
}
func sumMap(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

func writeSplitReport(path string, docLevel, split map[string]string, forcedSeen, rowsPerSplit map[string]int, trainPct, valPct int) {
	// group → split → count (doc_id)
	groups := map[string]map[string]int{}
	groupTotal := map[string]int{}
	for id, dl := range docLevel {
		if groups[dl] == nil {
			groups[dl] = map[string]int{}
		}
		groups[dl][split[id]]++
		groupTotal[dl]++
	}
	var gkeys []string
	for g := range groups {
		gkeys = append(gkeys, g)
	}
	sort.Strings(gkeys)

	var b strings.Builder
	fmt.Fprintf(&b, "# Pha 2.3 — Split report\n\n")
	fmt.Fprintf(&b, "- Tỷ lệ mục tiêu: train %d%% / validation %d%% / holdout %d%%\n", trainPct, valPct, 100-trainPct-valPct)
	fmt.Fprintf(&b, "- Đơn vị tách: **doc_id** (docx+pdf cùng doc_id → cùng tập). Hash: `fnv1a(doc_id) %% 100`.\n")
	fmt.Fprintf(&b, "- Tổng doc_id: **%d** | dòng features_split.jsonl: train=%d validation=%d holdout=%d\n\n",
		len(docLevel), rowsPerSplit["train"], rowsPerSplit["validation"], rowsPerSplit["holdout"])

	fmt.Fprintf(&b, "## Tổng theo split (doc_id)\n\n| split | doc_id | %% |\n|---|---|---|\n")
	tot := len(docLevel)
	for _, s := range []string{"train", "validation", "holdout"} {
		c := countSplit(split, s)
		fmt.Fprintf(&b, "| %s | %d | %.1f%% |\n", s, c, pct(c, tot))
	}

	fmt.Fprintf(&b, "\n## Ma trận split × domain__level (doc_id — kiểm tra lệch nhóm)\n\n")
	fmt.Fprintf(&b, "| domain__level | total | train | val | holdout | train%% | val%% | holdout%% | forcedTrain |\n")
	fmt.Fprintf(&b, "|---|---|---|---|---|---|---|---|---|\n")
	var flags []string
	for _, g := range gkeys {
		r := groups[g]
		t := groupTotal[g]
		trp, vap, hop := pct(r["train"], t), pct(r["validation"], t), pct(r["holdout"], t)
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %.1f%% | %.1f%% | %.1f%% | %d |\n",
			g, t, r["train"], r["validation"], r["holdout"], trp, vap, hop, forcedSeen[g])
		// cảnh báo lệch: val hoặc holdout lệch quá ±6 điểm % so với mục tiêu
		if abs(vap-float64(valPct)) > 6 || abs(hop-float64(100-trainPct-valPct)) > 6 {
			flags = append(flags, g)
		}
	}

	fmt.Fprintf(&b, "\n## forcedTrain (exception thủ công ép vào train)\n\n")
	fmt.Fprintf(&b, "- Tổng doc_id trong danh sách: %d | khớp corpus: %d\n", len(forcedTrain), sumMap(forcedSeen))
	fmt.Fprintf(&b, "- Lý do: file được tham chiếu trực tiếp trong `internal/engine`/`rules` (rule tinh chỉnh dựa trên chính nó) — giữ khỏi validation/holdout để số đo cuối không lạc quan giả (thiết kế mục 8).\n")

	fmt.Fprintf(&b, "\n## Cảnh báo lệch nhóm\n\n")
	if len(flags) == 0 {
		fmt.Fprintf(&b, "Không có nhóm nào lệch > 6 điểm %% so với tỷ lệ mục tiêu. ✅\n")
	} else {
		fmt.Fprintf(&b, "Các nhóm lệch > 6 điểm %% (do hash + forcedTrain dồn cục bộ): %s\n", strings.Join(flags, ", "))
		fmt.Fprintf(&b, "\n> Với ~800 doc_id/nhóm, dao động này nằm trong biên độ ngẫu nhiên chấp nhận được cho fit/threshold. Nếu cần chặt hơn: chuyển sang hash phân tầng trong từng nhóm.\n")
	}

	os.WriteFile(path, []byte(b.String()), 0o644)
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b) * 100
}
func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}
