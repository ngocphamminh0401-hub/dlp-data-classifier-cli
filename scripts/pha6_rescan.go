//go:build ignore

// pha6_rescan — quét lại (lớp regexing) cho danh sách file, in predicted_level.
// Input : arg1 = .txt, mỗi dòng 1 file_id tương đối trong rawdata/
// Output: stdout JSONL {"file_id":..., "level":..., "error":...}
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
		rec := map[string]any{"file_id": id2rel[abs], "level": r.LevelName}
		if r.Error != "" {
			rec["error"] = r.Error
		}
		_ = enc.Encode(rec)
	}
}
