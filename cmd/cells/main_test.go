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

func TestCLIBenchAndRunUseRequestedWorkDir(t *testing.T) {
	cwdTmp := t.TempDir()
	benchDir := t.TempDir()
	missingDir := filepath.Join(t.TempDir(), "missing")
	t.Chdir(cwdTmp)

	var out, errB bytes.Buffer
	if code := run([]string{"bench", "--dir", benchDir, "--iterations", "1", "--parallel", "1", "--json"}, &out, &errB); code != 0 {
		t.Fatalf("bench code=%d stderr=%s", code, errB.String())
	}
	if _, err := os.Stat(filepath.Join(cwdTmp, ".cells")); !os.IsNotExist(err) {
		t.Fatalf("bench created .cells in cwd %q (stat err=%v)", cwdTmp, err)
	}

	out.Reset()
	errB.Reset()
	if code := run([]string{"run", "--dir", missingDir, "--", "true"}, &out, &errB); code == 0 || !strings.Contains(errB.String(), "cannot access run directory") {
		t.Fatalf("run missing directory code=%d stderr=%q, want clear error", code, errB.String())
	}
	if _, err := os.Stat(filepath.Join(cwdTmp, ".cells")); !os.IsNotExist(err) {
		t.Fatalf("run created .cells in cwd %q (stat err=%v)", cwdTmp, err)
	}
}

func TestCLITrailingValueFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"doctor dir", []string{"doctor", "--dir"}, "requires a value"},
		{"doctor backend", []string{"doctor", "--backend"}, "requires a value"},
		{"backends dir", []string{"backends", "--dir"}, "requires a value"},
		{"pack name", []string{"pack", "--name"}, "requires a value"},
		{"pack kind", []string{"pack", "--kind"}, "requires a value"},
		{"pack profile", []string{"pack", "--profile"}, "requires a value"},
		{"pack goos", []string{"pack", "--goos"}, "requires a value"},
		{"pack goarch", []string{"pack", "--goarch"}, "requires a value"},
		{"pack abi", []string{"pack", "--abi"}, "requires a value"},
		{"verify base", []string{"verify", "--base"}, "requires a value"},
		{"run dir", []string{"run", "--dir"}, "requires a value"},
		{"run state-dir", []string{"run", "--state-dir"}, "requires a value"},
		{"run cache-dir", []string{"run", "--cache-dir"}, "requires a value"},
		{"doctor state-dir", []string{"doctor", "--state-dir"}, "requires a value"},
		{"doctor cache-dir", []string{"doctor", "--cache-dir"}, "requires a value"},
		{"backends state-dir", []string{"backends", "--state-dir"}, "requires a value"},
		{"backends cache-dir", []string{"backends", "--cache-dir"}, "requires a value"},
		{"bench state-dir", []string{"bench", "--state-dir"}, "requires a value"},
		{"bench cache-dir", []string{"bench", "--cache-dir"}, "requires a value"},
		{"run backend", []string{"run", "--backend"}, "requires a value"},
		{"run image", []string{"run", "--image"}, "requires a value"},
		{"run network", []string{"run", "--network"}, "requires a value"},
		{"run tier", []string{"run", "--tier"}, "requires a value"},
		{"bench dir", []string{"bench", "--dir"}, "requires a value"},
		{"bench backend", []string{"bench", "--backend"}, "requires a value"},
		{"bench tier", []string{"bench", "--tier"}, "requires a value"},
		{"bench iterations", []string{"bench", "--iterations"}, "requires a value"},
		{"bench parallel", []string{"bench", "--parallel"}, "requires a value"},
		{"run tier invalid", []string{"run", "--tier", "abc", "--", "true"}, "invalid --tier"},
		{"bench tier invalid", []string{"bench", "--tier", "abc"}, "invalid --tier"},
		{"bench tier range", []string{"bench", "--tier", "9"}, "invalid --tier"},
		{"bench iterations invalid", []string{"bench", "--iterations", "abc"}, "invalid --iterations"},
		{"bench iterations zero", []string{"bench", "--iterations", "0"}, "invalid --iterations"},
		{"bench parallel invalid", []string{"bench", "--parallel", "xyz"}, "invalid --parallel"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errB bytes.Buffer
			code := run(tc.args, &out, &errB)
			if code == 0 {
				t.Fatalf("args=%v code=0, want error (out=%q err=%q)", tc.args, out.String(), errB.String())
			}
			if !strings.Contains(errB.String(), tc.want) {
				t.Fatalf("args=%v stderr=%q, want substring %q", tc.args, errB.String(), tc.want)
			}
		})
	}
}

func TestCLIUnknownFlagsInspectVerify(t *testing.T) {
	cases := [][]string{
		{"inspect", "--bogus", "x.cell"},
		{"inspect", "--json", "--bogus", "x.cell"},
		{"verify", "--bogus", "x.cell"},
		{"verify", "--json", "--bogus"},
	}
	for _, args := range cases {
		var out, errB bytes.Buffer
		if code := run(args, &out, &errB); code == 0 {
			t.Fatalf("args=%v code=0, want error (out=%q err=%q)", args, out.String(), errB.String())
		} else if !strings.Contains(errB.String(), "unknown flag") {
			t.Fatalf("args=%v stderr=%q, want unknown flag error", args, errB.String())
		}
	}
}

func TestCLIRunChildExitCodePropagation(t *testing.T) {
	tmp := t.TempDir()
	var out, errB bytes.Buffer
	code := run([]string{"run", "--dir", tmp, "--", "exit 42"}, &out, &errB)
	if code != 42 {
		t.Fatalf("exit code=%d, want 42 (out=%q err=%q)", code, out.String(), errB.String())
	}
}

func TestCLIRunJSONCapturesChildOutput(t *testing.T) {
	tmp := t.TempDir()
	type runJSON struct {
		Exit struct {
			Code int `json:"code"`
		} `json:"exit"`
		Stdout string `json:"stdout"`
		Stderr string `json:"stderr"`
	}
	var out, errB bytes.Buffer
	code := run([]string{"run", "--dir", tmp, "--json", "--", "printf 'hello-from-child'; printf 'child-stderr' >&2"}, &out, &errB)
	if code != 0 {
		t.Fatalf("code=%d, want 0 (out=%q err=%q)", code, out.String(), errB.String())
	}
	var doc runJSON
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("stdout is not pure JSON: %v out=%q err=%q", err, out.String(), errB.String())
	}
	if doc.Exit.Code != 0 || !strings.Contains(doc.Stdout, "hello-from-child") || !strings.Contains(doc.Stderr, "child-stderr") {
		t.Fatalf("json doc=%+v out=%q err=%q", doc, out.String(), errB.String())
	}
	if errB.Len() != 0 {
		t.Fatalf("stderr=%q, want empty in --json mode", errB.String())
	}

	out.Reset()
	errB.Reset()
	code = run([]string{"run", "--dir", tmp, "--json", "--", "printf 'bye'; exit 42"}, &out, &errB)
	if code != 42 {
		t.Fatalf("json exit code=%d, want 42 (out=%q err=%q)", code, out.String(), errB.String())
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("stdout is not pure JSON on child failure: %v out=%q err=%q", err, out.String(), errB.String())
	}
	if doc.Exit.Code != 42 || !strings.Contains(doc.Stdout, "bye") {
		t.Fatalf("json doc=%+v out=%q err=%q", doc, out.String(), errB.String())
	}
}

func TestCLIMultiTenantAndTrustBoundaryOutput(t *testing.T) {
	tmp := t.TempDir()
	var out, errB bytes.Buffer

	if code := run([]string{"doctor", "--dir", tmp, "--json"}, &out, &errB); code != 0 {
		t.Fatalf("doctor --json failed: code=%d stderr=%s", code, errB.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("doctor json: %v", err)
	}
	if _, ok := doc["trust_boundary"]; !ok {
		t.Fatalf("expected trust_boundary in doctor json: %v", doc)
	}
	if _, ok := doc["multi_tenant_safe"]; !ok {
		t.Fatalf("expected multi_tenant_safe in doctor json: %v", doc)
	}

	out.Reset()
	errB.Reset()
	if code := run([]string{"backends", "--dir", tmp, "--json"}, &out, &errB); code != 0 {
		t.Fatalf("backends --json failed: code=%d stderr=%s", code, errB.String())
	}
	if !strings.Contains(out.String(), `"trust_boundary"`) {
		t.Fatalf("expected trust_boundary in backends json: %s", out.String())
	}

	out.Reset()
	errB.Reset()
	if code := run([]string{"run", "--dir", tmp, "--multi-tenant", "--tier", "1", "--", "true"}, &out, &errB); code == 0 {
		t.Fatal("expected conflicting --multi-tenant --tier 1 to fail")
	}

	out.Reset()
	errB.Reset()
	if code := run([]string{"run", "--dir", tmp, "--multi-tenant", "--", "true"}, &out, &errB); code == 0 {
		t.Skip("host has a ready Tier-2 hardware VM configured")
	} else if !strings.Contains(errB.String(), "fail closed") && !strings.Contains(errB.String(), "exceeds") {
		t.Fatalf("expected fail-closed Tier-2 error message, got stderr=%q", errB.String())
	}
}

func TestCLIPackBaseABIWhiteoutMaterializeAndStack(t *testing.T) {
	tmp := t.TempDir()
	baseSrc := filepath.Join(tmp, "base-src")
	if err := os.MkdirAll(baseSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseSrc, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseSrc, "drop.txt"), []byte("drop"), 0o644); err != nil {
		t.Fatal(err)
	}

	baseCell := filepath.Join(tmp, "base.cell")
	var out, errB bytes.Buffer
	if code := run([]string{"pack", "--name", "base", baseSrc, baseCell}, &out, &errB); code != 0 {
		t.Fatalf("pack base failed: %s", errB.String())
	}

	matDir := filepath.Join(tmp, "mat")
	if code := run([]string{"materialize", baseCell, matDir}, &out, &errB); code != 0 {
		t.Fatalf("materialize failed: %s", errB.String())
	}
	if got, err := os.ReadFile(filepath.Join(matDir, "keep.txt")); err != nil || string(got) != "keep" {
		t.Fatalf("materialized keep.txt = %q, err=%v", string(got), err)
	}

	deltaSrc := filepath.Join(tmp, "delta-src")
	if err := os.MkdirAll(deltaSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deltaSrc, "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	deltaPack := filepath.Join(tmp, "delta.cellpack")
	baseHash := strings.Repeat("00", 32)
	// Read actual BaseABIHash from inspect --json.
	out.Reset()
	errB.Reset()
	if code := run([]string{"inspect", "--json", baseCell}, &out, &errB); code != 0 {
		t.Fatalf("inspect base failed: %s", errB.String())
	}
	var inspected struct {
		BaseABIHash string `json:"base_abi_hash"`
	}
	if err := json.Unmarshal(out.Bytes(), &inspected); err == nil && inspected.BaseABIHash != "" {
		baseHash = inspected.BaseABIHash
	}

	out.Reset()
	errB.Reset()
	if code := run([]string{
		"pack", "--name", "delta", "--kind", "cellpack",
		"--base-abi", baseHash, "--whiteout", "drop.txt",
		deltaSrc, deltaPack,
	}, &out, &errB); code != 0 {
		t.Fatalf("pack delta failed: %s", errB.String())
	}

	stackDir := filepath.Join(tmp, "stacked")
	if code := run([]string{"stack", baseCell, "--pack", deltaPack, stackDir}, &out, &errB); code != 0 {
		t.Fatalf("stack failed: %s", errB.String())
	}
	if _, err := os.Stat(filepath.Join(stackDir, "drop.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected drop.txt to be removed by whiteout, err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(stackDir, "new.txt")); err != nil || string(got) != "new" {
		t.Fatalf("stacked new.txt = %q, err=%v", string(got), err)
	}
}

func TestCLIRunCreatesNoDotCellsInWorkspace(t *testing.T) {
	ws := t.TempDir()
	cacheBase := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheBase)
	t.Setenv("CELLS_STATE_DIR", "")
	t.Setenv("CELLS_CACHE_DIR", "")
	var out, errB bytes.Buffer
	if code := run([]string{"run", "--dir", ws, "--", "echo ok"}, &out, &errB); code != 0 {
		t.Fatalf("run failed: code=%d stderr=%s", code, errB.String())
	}
	if _, err := os.Stat(filepath.Join(ws, ".cells")); !os.IsNotExist(err) {
		t.Fatalf("run created .cells inside workspace %q (stat err=%v)", ws, err)
	}
}
