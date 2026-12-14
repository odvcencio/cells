package cells

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestRuntimeProbeIsolationPatchAndRollback(t *testing.T) {
	ws := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	cacheDir := filepath.Join(t.TempDir(), "cache")

	if err := os.WriteFile(filepath.Join(ws, "existing.txt"), []byte("host-original"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "delete_me.txt"), []byte("gone"), 0o644); err != nil {
		t.Fatal(err)
	}

	rt, err := New(WithWorkDir(ws), WithStateDir(stateDir), WithCacheDir(cacheDir), WithZygoteWarmup(2))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	caps, err := rt.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if runtime.GOOS == "linux" {
		if caps.Backend != "linux-ns" || !caps.OverlayFS || caps.MaxTier < uint8(TierHardened) {
			t.Fatalf("unexpected Linux caps = %+v", caps)
		}
	}

	// TierDedicatedVM must fail closed when host only supports <= TierHardened.
	if uint8(TierDedicatedVM) > caps.MaxTier {
		if _, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierDedicatedVM}); err == nil {
			t.Fatal("expected Resolve to fail closed when TierDedicatedVM exceeds MaxTier")
		}
	}

	minTier := TierWorkspace
	if caps.MaxTier >= uint8(TierHardened) {
		minTier = TierHardened
	}
	resolved, err := rt.Resolve(context.Background(), Spec{
		MinimumTier: minTier,
		Network:     NetworkPolicy{Mode: "none"},
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	inst, err := rt.Instantiate(context.Background(), resolved, "")
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}

	var outBuf, errBuf bytes.Buffer
	exit, err := inst.Exec(context.Background(), Command{
		Command: "printf 'step1' > new_file.txt && printf 'mutated' > existing.txt && rm delete_me.txt",
	}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err != nil || exit.Code != 0 {
		t.Fatalf("Exec 1 failed: code=%d err=%v stderr=%s", exit.Code, err, errBuf.String())
	}

	// Sequential Exec sees previous delta inside the same instance.
	outBuf.Reset()
	exit2, err := inst.Exec(context.Background(), Command{
		Command: "cat new_file.txt",
	}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err != nil || exit2.Code != 0 || outBuf.String() != "step1" {
		t.Fatalf("Exec 2 = (%d, %q, %v), want step1", exit2.Code, outBuf.String(), err)
	}

	// Host workspace MUST remain 100% untouched!
	if got, _ := os.ReadFile(filepath.Join(ws, "existing.txt")); string(got) != "host-original" {
		t.Fatalf("host existing.txt was mutated: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(ws, "delete_me.txt")); err != nil {
		t.Fatalf("host delete_me.txt should still exist before ApplyPatch: %v", err)
	}

	patch, err := inst.Diff(context.Background(), "")
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(patch.Changes) != 3 {
		t.Fatalf("Diff changes = %+v, want 3 (create/modify/delete)", patch.Changes)
	}

	// Promote changes via ApplyPatch, then verify Destroy cleans everything (including 0000 overlay workdir).
	if _, err := inst.ApplyPatch(context.Background(), ws); err != nil {
		t.Fatalf("ApplyPatch: %v", err)
	}
	if err := inst.Destroy(context.Background()); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(ws, "existing.txt")); string(got) != "mutated" {
		t.Fatalf("after ApplyPatch existing.txt = %q, want mutated", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(ws, "new_file.txt")); string(got) != "step1" {
		t.Fatalf("after ApplyPatch new_file.txt = %q, want step1", string(got))
	}
	if _, err := os.Stat(filepath.Join(ws, "delete_me.txt")); !os.IsNotExist(err) {
		t.Fatalf("after ApplyPatch delete_me.txt still exists")
	}
}

func TestParallelCellsNeverInterfereAndGoTestRunsInsideCell(t *testing.T) {
	ws := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	cacheDir := filepath.Join(t.TempDir(), "cache")

	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/celltest\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "math_test.go"), []byte("package celltest\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "shared.txt"), []byte("base"), 0o644); err != nil {
		t.Fatal(err)
	}

	rt, err := New(WithWorkDir(ws), WithStateDir(stateDir), WithCacheDir(cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	caps, err := rt.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	minTier := TierWorkspace
	if caps.MaxTier >= uint8(TierHardened) {
		minTier = TierHardened
	}
	resolved, err := rt.Resolve(context.Background(), Spec{
		MinimumTier: minTier,
		Network:     NetworkPolicy{Mode: "none"},
		Caches:      []CacheMount{{Name: "gocache", Mode: CacheShared}},
	})
	if err != nil {
		t.Fatal(err)
	}

	const nWorkers = 8
	var wg sync.WaitGroup
	errs := make(chan error, nWorkers)
	for i := 0; i < nWorkers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			inst, err := rt.Instantiate(context.Background(), resolved, "")
			if err != nil {
				errs <- err
				return
			}
			defer inst.Destroy(context.Background())

			var out, errB bytes.Buffer
			cmdStr := fmt.Sprintf("printf 'worker-%d' > shared.txt", id)
			if id == 0 {
				cmdStr += " && go test ./..."
			}
			exit, err := inst.Exec(context.Background(), Command{Command: cmdStr}, Streams{Stdout: &out, Stderr: &errB})
			if err != nil || exit.Code != 0 {
				errs <- fmt.Errorf("worker %d: code=%d err=%v out=%s err=%s", id, exit.Code, err, out.String(), errB.String())
				return
			}
			patch, err := inst.Diff(context.Background(), "")
			if err != nil {
				errs <- err
				return
			}
			if len(patch.Changes) != 1 || patch.Changes[0].Path != "shared.txt" {
				errs <- fmt.Errorf("worker %d: unexpected patch %+v", id, patch.Changes)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(filepath.Join(ws, "shared.txt")); string(got) != "base" {
		t.Fatalf("host shared.txt mutated after 8 parallel workers: %q", string(got))
	}
}

func TestInstanceBranchAndReadWriteFile(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "keep.txt"), []byte("base"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "drop.txt"), []byte("remove"), 0o644); err != nil {
		t.Fatal(err)
	}

	rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	caps, err := rt.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tier := TierWorkspace
	if caps.MaxTier >= uint8(TierHardened) {
		tier = TierHardened
	}
	resolved, err := rt.Resolve(context.Background(), Spec{MinimumTier: tier})
	if err != nil {
		t.Fatal(err)
	}

	parent, err := rt.Instantiate(context.Background(), resolved, "")
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Destroy(context.Background())

	if err := parent.WriteFile("parent.txt", []byte("from-parent"), 0o644); err != nil {
		t.Fatalf("parent.WriteFile: %v", err)
	}
	if got, err := parent.ReadFile("keep.txt"); err != nil || string(got) != "base" {
		t.Fatalf("parent.ReadFile(keep.txt) = (%q, %v), want base", string(got), err)
	}
	if _, err := parent.Exec(context.Background(), Command{Command: "rm -f drop.txt"}, Streams{}); err != nil {
		t.Fatalf("parent rm drop.txt: %v", err)
	}
	if _, err := parent.ReadFile("drop.txt"); !os.IsNotExist(err) {
		t.Fatalf("expected drop.txt to report not-exist after delete, got %v", err)
	}

	b1, err := parent.Branch(context.Background())
	if err != nil {
		t.Fatalf("Branch 1: %v", err)
	}
	defer b1.Destroy(context.Background())

	b2, err := parent.Branch(context.Background())
	if err != nil {
		t.Fatalf("Branch 2: %v", err)
	}
	defer b2.Destroy(context.Background())

	if got, err := b1.ReadFile("parent.txt"); err != nil || string(got) != "from-parent" {
		t.Fatalf("b1.ReadFile(parent.txt) = (%q, %v)", string(got), err)
	}
	if _, err := b1.ReadFile("drop.txt"); !os.IsNotExist(err) {
		t.Fatalf("expected drop.txt to stay deleted in b1, got err=%v", err)
	}

	if err := b1.WriteFile("branch.txt", []byte("b1-only"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := b2.WriteFile("branch.txt", []byte("b2-only"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Restore drop.txt inside b2 to test whiteout clearing on WriteFile.
	if err := b2.WriteFile("drop.txt", []byte("revived"), 0o644); err != nil {
		t.Fatal(err)
	}

	gotB1, _ := b1.ReadFile("branch.txt")
	gotB2, _ := b2.ReadFile("branch.txt")
	if string(gotB1) != "b1-only" || string(gotB2) != "b2-only" {
		t.Fatalf("branch isolation broken: b1=%q b2=%q", string(gotB1), string(gotB2))
	}
	if _, err := parent.ReadFile("branch.txt"); !os.IsNotExist(err) {
		t.Fatalf("parent saw child branch file: %v", err)
	}
	if gotRevived, err := b2.ReadFile("drop.txt"); err != nil || string(gotRevived) != "revived" {
		t.Fatalf("b2.ReadFile(drop.txt) = (%q, %v), want revived", string(gotRevived), err)
	}

	if _, err := b1.ApplyPatch(context.Background(), ws); err != nil {
		t.Fatalf("b1.ApplyPatch: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(ws, "branch.txt")); string(got) != "b1-only" {
		t.Fatalf("promoted branch.txt = %q, want b1-only", string(got))
	}
	if _, err := os.Stat(filepath.Join(ws, "drop.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected host drop.txt to be deleted by b1.ApplyPatch")
	}
}
