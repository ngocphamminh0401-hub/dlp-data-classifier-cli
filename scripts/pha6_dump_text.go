//go:build ignore

// pha6_dump_text — trích văn bản cho danh sách file (phục vụ Tier-3 LLM offline).
// Input : arg1 = file .txt, mỗi dòng 1 file_id tương đối trong rawdata/
// Output : stdout JSONL {"file_id":..., "ok":bool, "text":..., "err":...}
package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/vnpt/dlp-classifier/internal/extractor"
)

func main() {
	root := "rawdata"
	listPath := os.Args[1]
	f, err := os.Open(listPath)
	if err != nil {
		panic(err)
	}
	defer f.Close()

	enc := json.NewEncoder(os.Stdout)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		id := strings.TrimSpace(sc.Text())
		if id == "" {
			continue
		}
		rec := map[string]any{"file_id": id}
		b, err := extractor.Extract(filepath.Join(root, filepath.FromSlash(id)))
		if err != nil {
			rec["ok"] = false
			rec["err"] = err.Error()
		} else {
			rec["ok"] = true
			rec["text"] = string(b)
		}
		_ = enc.Encode(rec)
	}
}
