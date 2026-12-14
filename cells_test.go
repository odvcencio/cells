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
