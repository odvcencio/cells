package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIDoctorPackVerifyOCIAndBench(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "README.md"), []byte("cells"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errB bytes.Buffer
	if code := run([]string{"doctor", "--dir", tmp, "--json"}, &out, &errB); code != 0 {
		t.Fatalf("doctor code=%d stderr=%s", code, errB.String())
	}
	var caps map[string]any
	if err := json.Unmarshal(out.Bytes(), &caps); err != nil || caps["backend"] == "" {
		t.Fatalf("doctor json=%q err=%v", out.String(), err)
	}

	out.Reset()
	errB.Reset()
	cellPath := filepath.Join(tmp, "demo.cell")
	if code := run([]string{"pack", "--name", "demo", src, cellPath}, &out, &errB); code != 0 {
		t.Fatalf("pack code=%d stderr=%s", code, errB.String())
	}

	out.Reset()
	if code := run([]string{"verify", "--json", cellPath}, &out, &errB); code != 0 || !strings.Contains(out.String(), `"verified": true`) {
		t.Fatalf("verify code=%d out=%q err=%s", code, out.String(), errB.String())
	}

	layout := filepath.Join(tmp, "layout")
	out.Reset()
	if code := run([]string{"oci", "export", cellPath, layout}, &out, &errB); code != 0 {
		t.Fatalf("oci export code=%d err=%s", code, errB.String())
	}
	out.Reset()
	if code := run([]string{"bench", "--dir", tmp, "--iterations", "2", "--json"}, &out, &errB); code != 0 {
		t.Fatalf("bench code=%d err=%s", code, errB.String())
	}
	out.Reset()
	if code := run([]string{"bench", "--dir", tmp, "--compare", "--iterations", "2", "--parallel", "4", "--json"}, &out, &errB); code != 0 || !strings.Contains(out.String(), `"backends"`) {
		t.Fatalf("bench compare code=%d out=%q err=%s", code, out.String(), errB.String())
	}
}
