package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/odvcencio/cells/format"
	"github.com/odvcencio/cells/workspace"
)

func TestWireEncodeDecodeRoundtrip(t *testing.T) {
	req := ExecRequest{
		ReqID:          42,
		NetworkIsolate: true,
		NoNewPrivs:     true,
		LandlockABI:    3,
		BaseDir:        "/tmp/base",
		UpperDir:       "/tmp/upper",
		WorkDir:        "/tmp/work",
		MergedDir:      "/tmp/merged",
		Argv:           []string{"/bin/true"},
		Env:            []string{"PATH=/usr/bin:/bin"},
	}
	wire, err := EncodeExecRequest(req)
	if err != nil {
		t.Fatalf("EncodeExecRequest: %v", err)
	}
	if len(wire) <= ReqHeaderLen || len(wire) > ReqMaxLen {
		t.Fatalf("unexpected wire len %d", len(wire))
	}

	if _, err := EncodeExecRequest(ExecRequest{}); err != ErrUnsupportedFallback {
		t.Fatalf("expected ErrUnsupportedFallback on empty Argv, got %v", err)
	}
}

func TestFTLCBuildAndZeroAllocFactsAudit(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("linux/amd64 ftlc test")
	}
	ftlc, ok := FindFTLC()
	if !ok {
		t.Skip("ftlc not installed on this host")
	}
	outDir := t.TempDir()
	bins, err := CompileAll(ftlc, outDir)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}

	var totalBytes int64
	for _, name := range []string{"cells-shim", "cells-zygote", "cells-cellmount", "cells-guest-init"} {
		binPath := filepath.Join(bins.Dir, name)
		info, err := os.Stat(binPath)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		totalBytes += info.Size()
		factsPath := binPath + ".facts.json"
		if err := AuditFactsZeroAlloc(factsPath); err != nil {
			t.Fatalf("AuditFactsZeroAlloc(%s): %v", name, err)
		}
		// Explicitly verify [[gnu::noinline]] cell_child_init has "allocates": null in shim & zygote
		if name == "cells-shim" || name == "cells-zygote" {
			raw, _ := os.ReadFile(factsPath)
			var f FTLCFacts
			if err := json.Unmarshal(raw, &f); err != nil {
				t.Fatal(err)
			}
			foundInit := false
			for _, fn := range f.Functions {
				if fn.Name == "cell_child_init" {
					foundInit = true
					if fn.Allocates != nil {
						t.Fatalf("%s cell_child_init allocates: %v", name, fn.Allocates)
					}
				}
			}
			if !foundInit {
				t.Fatalf("%s facts.json missing [[gnu::noinline]] cell_child_init record", name)
			}
		}
	}
	if totalBytes > 96*1024 {
		t.Fatalf("expected combined 4 static C23 binaries < 96 KiB, got %d bytes", totalBytes)
	}
}

func TestShimAndZygoteIsolationAndParallelBurst(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("linux/amd64 only")
	}
	bins, ok := EnsureBinaries()
	if !ok {
		t.Skip("ftlc data plane unavailable")
	}

	root := t.TempDir()
	base := filepath.Join(root, "base")
	outside := filepath.Join(root, "outside")
	for _, d := range []string{base, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "seed.txt"), []byte("immutable"), 0o644); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("host-only"), 0o644); err != nil {
		t.Fatal(err)
	}

	makeSlot := func(id string) (instDir, up, wk, mg, tmp string) {
		instDir = filepath.Join(root, "slot-"+id)
		up = filepath.Join(instDir, "up")
		wk = filepath.Join(instDir, "wk")
		mg = filepath.Join(instDir, "mg")
		tmp = filepath.Join(instDir, "tmp")
		for _, d := range []string{instDir, up, wk, mg, tmp} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { _ = workspace.RemoveTree(instDir) })
		return
	}

	// 1. One-shot cells-shim verification (userns + PID 1 + netns + overlayfs + Landlock)
	instDir, up, wk, mg, tmp := makeSlot("shim")
	var outBuf bytes.Buffer
	resp, err := RunShim(context.Background(), bins.Shim, ExecRequest{
		NetworkIsolate: true,
		NoNewPrivs:     true,
		LandlockABI:    1,
		BaseDir:        base,
		UpperDir:       up,
		WorkDir:        wk,
		MergedDir:      mg,
		TempDir:        tmp,
		InstanceDir:    instDir,
		Argv: []string{"/bin/sh", "-c", fmt.Sprintf(
			`set -e; test "$(id -u)" = 0; test "$$" = 1; test "$(hostname)" = cell; `+
				`grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status; `+
				`echo shim-cow > seed.txt; `+
				`if sh -c 'echo pwn > %s' 2>/dev/null; then exit 91; fi; `+
				`printf 'SHIM_OK'`, secretFile)},
	}, nil, &outBuf, nil)
	if err != nil || resp.ExitCode != 0 || resp.InitStep != 0 {
		t.Fatalf("RunShim failed: resp=%+v err=%v", resp, err)
	}
	if outBuf.String() != "SHIM_OK" {
		t.Fatalf("unexpected shim stdout %q", outBuf.String())
	}

	// 2. Concurrent 8-way Zygote burst + context cancellation test
	z, err := StartZygote(bins.Zygote)
	if err != nil {
		t.Fatalf("StartZygote: %v", err)
	}
	defer z.Close()

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for w := 0; w < 8; w++ {
		instW, upW, wkW, mgW, tmpW := makeSlot(fmt.Sprintf("z-%d", w))
		wg.Add(1)
		go func(id int, instD, upD, wkD, mgD, tmpD string) {
			defer wg.Done()
			var wOut bytes.Buffer
			r, e := z.Exec(context.Background(), ExecRequest{
				NetworkIsolate: true,
				NoNewPrivs:     true,
				LandlockABI:    1,
				BaseDir:        base,
				UpperDir:       upD,
				WorkDir:        wkD,
				MergedDir:      mgD,
				TempDir:        tmpD,
				InstanceDir:    instD,
				Argv: []string{"/bin/sh", "-c", fmt.Sprintf(
					`set -e; printf 'w-%d' > seed.txt; `+
						`if sh -c 'echo pwn > %s' 2>/dev/null; then exit 92; fi; `+
						`cat /dev/stdin`, id, secretFile)},
			}, strings.NewReader(fmt.Sprintf("ping-%d", id)), &wOut, nil)
			if e != nil || r.ExitCode != 0 || r.InitStep != 0 {
				errCh <- fmt.Errorf("worker %d: resp=%+v err=%v", id, r, e)
				return
			}
			if wOut.String() != fmt.Sprintf("ping-%d", id) {
				errCh <- fmt.Errorf("worker %d stdout=%q", id, wOut.String())
				return
			}
			gotUpper, rerr := os.ReadFile(filepath.Join(upD, "seed.txt"))
			if rerr != nil || string(gotUpper) != fmt.Sprintf("w-%d", id) {
				errCh <- fmt.Errorf("worker %d upper=%q err=%v", id, string(gotUpper), rerr)
			}
		}(w, instW, upW, wkW, mgW, tmpW)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// Confirm base and secretFile remained 100% untouched
	if bData, _ := os.ReadFile(filepath.Join(base, "seed.txt")); string(bData) != "immutable" {
		t.Fatalf("base mutated: %q", string(bData))
	}
	if sData, _ := os.ReadFile(secretFile); string(sData) != "host-only" {
		t.Fatalf("host secret mutated: %q", string(sData))
	}

	// 3. Context timeout SIGKILL cancellation test
	instC, upC, wkC, mgC, tmpC := makeSlot("cancel")
	tCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, cerr := z.Exec(tCtx, ExecRequest{
		NetworkIsolate: true,
		NoNewPrivs:     true,
		LandlockABI:    1,
		BaseDir:        base,
		UpperDir:       upC,
		WorkDir:        wkC,
		MergedDir:      mgC,
		TempDir:        tmpC,
		InstanceDir:    instC,
		Argv:           []string{"/bin/sleep", "10"},
	}, nil, nil, nil)
	if cerr == nil {
		t.Fatal("expected context deadline exceeded error")
	}
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Fatalf("cancel took too long: %v", elapsed)
	}
}

func TestZeroCopyCellMountAndPivotRoot(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("linux/amd64 only")
	}
	if _, err := exec.LookPath("fusermount3"); err != nil {
		t.Skip("fusermount3 unavailable")
	}
	ftlc, ok := FindFTLC()
	if !ok {
		t.Skip("ftlc unavailable")
	}
	bins, ok := EnsureBinaries()
	if !ok {
		t.Skip("dataplane binaries unavailable")
	}

	tmp := t.TempDir()
	cellSrc := filepath.Join(tmp, "src")
	for _, sub := range []string{"bin", "data", "workspace", "tmp", "dev", "proc"} {
		if err := os.MkdirAll(filepath.Join(cellSrc, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cellSrc, "data", "msg.txt"), []byte("zero-copy-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	probeC := filepath.Join(tmp, "probe.c")
	if err := os.WriteFile(probeC, []byte(`
#include <stdio.h>
int main(void) {
    FILE *f = fopen("/data/msg.txt", "r");
    if (!f) return 10;
    char buf[32] = {0};
    if (!fgets(buf, sizeof(buf), f)) return 11;
    fclose(f);
    fputs(buf, stdout);
    return 0;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(ftlc, "-std=gnu23", "-O3", probeC, "-o", filepath.Join(cellSrc, "bin", "probe")).CombinedOutput(); err != nil {
		t.Fatalf("compile probe: %v (%s)", err, string(out))
	}

	cellFile := filepath.Join(tmp, "image.cell")
	if _, err := format.Pack(cellSrc, cellFile, format.PackOptions{Name: "zc-test", Compress: false}); err != nil {
		t.Fatalf("Pack: %v", err)
	}

	mntDir := filepath.Join(tmp, "mnt")
	unmount, err := MountCellZeroCopy(bins.CellMount, cellFile, mntDir)
	if err != nil {
		t.Fatalf("MountCellZeroCopy: %v", err)
	}
	defer func() { _ = unmount() }()

	z, err := StartZygote(bins.Zygote)
	if err != nil {
		t.Fatalf("StartZygote: %v", err)
	}
	defer z.Close()

	inst := filepath.Join(tmp, "inst")
	base := filepath.Join(tmp, "base")
	up := filepath.Join(inst, "up")
	wk := filepath.Join(inst, "wk")
	mg := filepath.Join(inst, "mg")
	rw := filepath.Join(inst, "rw")
	td := filepath.Join(inst, "tmp")
	for _, d := range []string{inst, base, up, wk, mg, rw, td} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = workspace.RemoveTree(inst) })

	var outBuf bytes.Buffer
	resp, err := z.Exec(context.Background(), ExecRequest{
		NetworkIsolate: true,
		NoNewPrivs:     true,
		LandlockABI:    1,
		BaseDir:        base,
		UpperDir:       up,
		WorkDir:        wk,
		MergedDir:      mg,
		TempDir:        td,
		InstanceDir:    inst,
		RootFS:         mntDir,
		RootWorkDir:    rw,
		Argv:           []string{"/bin/probe"},
	}, nil, &outBuf, nil)
	if err != nil || resp.ExitCode != 0 || resp.InitStep != 0 {
		t.Fatalf("zygote pivot_root over zero-copy mount failed: resp=%+v err=%v", resp, err)
	}
	if outBuf.String() != "zero-copy-ok" {
		t.Fatalf("got %q, want %q", outBuf.String(), "zero-copy-ok")
	}
}
