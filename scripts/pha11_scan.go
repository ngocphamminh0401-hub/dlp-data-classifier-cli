//go:build ignore

// pha11_scan — chạy engine (regexing) cho danh sách file, emit đủ dữ liệu để
// tính FileConfidence (matches + telemetry + level).
// Input : arg1 = .txt, mỗi dòng 1 file_id tương đối trong rawdata/
// Output: stdout JSONL {file_id, level_code, level, matches[], telemetry{}}
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vnpt/dlp-classifier/internal/scanner"
)

func main() {
	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()

	var paths []string
	id2rel := map[string]string{}
	sc0 := bufio.NewScanner(f)
	sc0.Buffer(make([]byte, 1<<20), 1<<20)
	for sc0.Scan() {
		rel := strings.TrimSpace(sc0.Text())
		if rel == "" {
			continue
		}
		abs, _ := filepath.Abs(filepath.Join("rawdata", filepath.FromSlash(rel)))
		paths = append(paths, abs)
		id2rel[abs] = rel
	}

	cfg := scanner.DefaultConfig()
	cfg.MaxWorkers = runtime.NumCPU()
	if cfg.MaxWorkers > 8 {
		cfg.MaxWorkers = 8
	}
	cfg.TelemetryLogPath = "" // không ghi file riêng

	sc := scanner.New(cfg)
	ch := make(chan string, len(paths))
	for _, p := range paths {
		ch <- p
	}
	close(ch)
	sc.ScanPaths(context.Background(), ch)

	enc := json.NewEncoder(os.Stdout)
	for r := range sc.Results() {
		abs, _ := filepath.Abs(r.Path)
		rec := map[string]any{
			"file_id":    id2rel[abs],
			"level_code": int(r.Level),
			"level":      r.LevelName,
			"matches":    r.Matches,
			"telemetry":  r.Telemetry,
		}
		if r.Error != "" {
			rec["error"] = r.Error
		}
		_ = enc.Encode(rec)
	}
}
