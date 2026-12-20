package cells

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
		if caps.Backend != "linux-ns" || !caps.OverlayFS {
			t.Fatalf("unexpected Linux caps = %+v", caps)
		}
		if caps.LandlockABI >= 1 {
			if caps.MaxTier < uint8(TierHardened) {
				t.Fatalf("Linux caps should support TierHardened with Landlock ABI >= 1: %+v", caps)
			}
		} else if caps.MaxTier >= uint8(TierHardened) {
			t.Fatalf("Linux caps advertise TierHardened without Landlock ABI >= 1: %+v", caps)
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

func TestSafeSegTraversalAndCollisionResistance(t *testing.T) {
	base := filepath.Join(string(filepath.Separator), "cache", "mounts")
	for _, in := range []string{".", "..", "...", "../evil", "../../etc/passwd", "/etc/passwd", `a\b`, "a/b", ""} {
		seg := safeSeg(in)
		if seg == "" || seg == "." || seg == ".." {
			t.Fatalf("safeSeg(%q) = %q, want a non-traversal segment", in, seg)
		}
		if strings.Contains(seg, "/") || strings.Contains(seg, "\\") {
			t.Fatalf("safeSeg(%q) = %q contains a path separator", in, seg)
		}
		joined := filepath.Join(base, seg)
		rel, err := filepath.Rel(base, joined)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Fatalf("safeSeg(%q)=%q escapes mounts root: joined=%q rel=%q err=%v", in, seg, joined, rel, err)
		}
	}

	// Distinct inputs whose sanitized forms would previously collide must differ.
	pairs := [][2]string{
		{"a/b", "a_b"},
		{"a:b", "a_b"},
		{"a b", "a_b"},
		{"a?b", "a_b"},
		{".", ".."},
		{"", "default"},
		{"../x", ".._x"},
		{"foo/bar", "foo_bar"},
	}
	for _, p := range pairs {
		if safeSeg(p[0]) == safeSeg(p[1]) {
			t.Fatalf("safeSeg collision: safeSeg(%q) == safeSeg(%q) == %q", p[0], p[1], safeSeg(p[0]))
		}
	}
	if safeSeg("a/b") == "a_b" || !strings.HasPrefix(safeSeg("a/b"), "a_b-") {
		t.Fatalf("safeSeg(%q) = %q, want sanitized name with hash suffix", "a/b", safeSeg("a/b"))
	}
	if safeSeg("gocache") != "gocache" || safeSeg("default") != "default" {
		t.Fatalf("safeSeg must preserve already-safe names: gocache=%q default=%q", safeSeg("gocache"), safeSeg("default"))
	}
	if safeSeg("a/b") != safeSeg("a/b") {
		t.Fatalf("safeSeg must be deterministic")
	}

	// A resolved host cache path built from hostile namespace/name stays strictly under <cacheDir>/mounts.
	mountsRoot := filepath.Join(t.TempDir(), "mounts")
	for _, name := range []string{"..", "../../evil", "/etc/passwd", "a/b", ".", ""} {
		hostCache := filepath.Join(mountsRoot, safeSeg(".."), safeSeg(name))
		rel, err := filepath.Rel(mountsRoot, hostCache)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Fatalf("cache path for name %q = %q escapes %q (rel=%q err=%v)", name, hostCache, mountsRoot, rel, err)
		}
	}
}

func TestTierHardenedFailsClosedWhenUnsupported(t *testing.T) {
	ws := t.TempDir()
	// host-cow only supports TierWorkspace, so TierHardened must fail closed.
	rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")), WithBackend("host-cow"))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	caps, err := rt.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if caps.MaxTier >= uint8(TierHardened) {
		t.Skipf("host-cow unexpectedly supports TierHardened: %+v", caps)
	}
	if _, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierHardened}); err == nil {
		t.Fatal("expected Resolve to fail closed for TierHardened when unsupported (host-cow)")
	}
	if _, err := (hostCoWBackend{}).PrepareInstance(context.Background(), t.TempDir(), ws, TierHardened); err == nil {
		t.Fatal("expected PrepareInstance to fail closed for TierHardened on host-cow")
	}

	// On Linux without Landlock ABI >= 1, linux-ns must not advertise TierHardened.
	if runtime.GOOS == "linux" {
		rt2, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")))
		if err != nil {
			t.Fatalf("New linux runtime: %v", err)
		}
		defer rt2.Close()
		caps2, err := rt2.Probe(context.Background())
		if err != nil {
			t.Fatalf("Probe linux: %v", err)
		}
		if caps2.Backend == "linux-ns" && caps2.LandlockABI < 1 {
			if caps2.MaxTier >= uint8(TierHardened) {
				t.Fatalf("linux-ns advertises TierHardened without Landlock ABI >= 1: %+v", caps2)
			}
			if _, err := rt2.Resolve(context.Background(), Spec{MinimumTier: TierHardened}); err == nil {
				t.Fatal("expected Resolve to fail closed for TierHardened without Landlock on linux-ns")
			}
		}
	}
}

func TestRuntimeValidationCloseDirTraversalAndOpaqueRead(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sub", "old.txt"), []byte("old-base"), 0o644); err != nil {
		t.Fatal(err)
	}

	rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}

	// Unsupported network mode and secrets fail closed.
	for _, tc := range []struct {
		name string
		spec Spec
	}{
		{name: "unknown network mode", spec: Spec{Network: NetworkPolicy{Mode: "allowlist"}}},
		{name: "bogus network mode", spec: Spec{Network: NetworkPolicy{Mode: "bridge"}}},
		{name: "unsupported secrets", spec: Spec{Secrets: []SecretRef{{Name: "API_KEY"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := rt.Resolve(context.Background(), tc.spec); err == nil {
				t.Fatalf("expected Resolve(%+v) to fail closed", tc.spec)
			}
		})
	}

	res, err := rt.Resolve(context.Background(), Spec{Network: NetworkPolicy{Mode: "none"}})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	inst, err := rt.Instantiate(context.Background(), res, "")
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	defer inst.Destroy(context.Background())

	// Exec rejects relative traversal and outside absolute directories.
	outside := t.TempDir()
	for _, badDir := range []string{"..", "../outside", filepath.Join("..", "x"), outside} {
		if _, err := inst.Exec(context.Background(), Command{Command: "true", Dir: badDir}, Streams{}); err == nil {
			t.Fatalf("expected Exec(Dir=%q) to fail closed", badDir)
		}
	}

	// Replacing a directory inside overlay keeps base children hidden via opaque dir,
	// while files written inside that new upper dir remain readable.
	if inst.UsesOverlay() {
		var errB bytes.Buffer
		ex, err := inst.Exec(context.Background(), Command{
			Command: "rm -rf sub && mkdir sub && printf 'fresh' > sub/new.txt",
		}, Streams{Stderr: &errB})
		if err != nil || ex.Code != 0 {
			t.Fatalf("opaque replace exec failed: code=%d err=%v stderr=%s", ex.Code, err, errB.String())
		}
		if _, err := inst.ReadFile("sub/old.txt"); !os.IsNotExist(err) {
			t.Fatalf("expected sub/old.txt hidden behind opaque dir, got err=%v", err)
		}
		if got, err := inst.ReadFile("sub/new.txt"); err != nil || string(got) != "fresh" {
			t.Fatalf("ReadFile(sub/new.txt) = (%q, %v), want fresh", string(got), err)
		}
	}

	// Closing Runtime prevents further Instantiate and ZygotePool.Acquire calls.
	if err := rt.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := rt.Instantiate(context.Background(), res, ""); err == nil {
		t.Fatal("expected Instantiate to fail closed after Close")
	}
}

func TestRuntimeTier2RoutingAndHonestFailClosed(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	kernel := filepath.Join(tmp, "vmlinux")
	rootfs := filepath.Join(tmp, "rootfs.ext4")
	bin := filepath.Join(tmp, "cloud-hypervisor")
	for _, p := range []string{kernel, rootfs, bin} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	drv := &stubVMDriver{exit: Exit{Code: 0}}
	kvm := NewKVMBackendForTest(
		VMConfig{Hypervisor: "cloud-hypervisor", BinaryPath: bin, KernelPath: kernel, RootFSPath: rootfs},
		"linux",
		func() bool { return true },
		func(string) (string, error) { return bin, nil },
		nil,
		drv,
	)

	rt, err := New(
		WithWorkDir(ws),
		WithStateDir(filepath.Join(tmp, "state")),
		WithCacheDir(filepath.Join(tmp, "cache")),
		WithExtraBackend(kvm),
	)
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	// Without explicit backend, TierDedicatedVM routes automatically to the ready Tier-2 backend.
	res, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierDedicatedVM})
	if err != nil {
		t.Fatalf("Resolve TierDedicatedVM: %v", err)
	}
	if res.BackendName != "linux-kvm" {
		t.Fatalf("Resolved.BackendName = %q, want linux-kvm", res.BackendName)
	}
	inst, err := rt.Instantiate(context.Background(), res, "")
	if err != nil {
		t.Fatalf("Instantiate TierDedicatedVM: %v", err)
	}
	defer inst.Destroy(context.Background())

	caps := inst.Effective()
	if !caps.MultiTenantSafe || caps.TrustBoundary != TrustHardwareVM || caps.MaxTier != uint8(TierDedicatedVM) {
		t.Fatalf("expected hardware-vm MultiTenantSafe caps, got %+v", caps)
	}
	ex, err := inst.Exec(context.Background(), Command{Command: "uname -r"}, Streams{})
	if err != nil || ex.Code != 0 {
		t.Fatalf("Tier-2 Exec failed: ex=%+v err=%v", ex, err)
	}
	if drv.lastSpec.Command.Command != "uname -r" {
		t.Fatalf("expected driver to receive command, got %+v", drv.lastSpec.Command)
	}

	// Lower tier still uses fast local backend, not linux-kvm.
	localRes, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierWorkspace})
	if err != nil {
		t.Fatalf("Resolve TierWorkspace: %v", err)
	}
	if localRes.BackendName == "linux-kvm" {
		t.Fatalf("TierWorkspace unexpectedly routed to linux-kvm: %+v", localRes)
	}
}

func TestDefaultStateAndCacheOutsideWorkspace(t *testing.T) {
	ws := t.TempDir()
	cacheBase := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheBase)
	t.Setenv("CELLS_STATE_DIR", "")
	t.Setenv("CELLS_CACHE_DIR", "")

	if err := os.WriteFile(filepath.Join(ws, "hello.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	rt, err := New(WithWorkDir(ws))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	if _, err := os.Stat(filepath.Join(ws, ".cells")); !os.IsNotExist(err) {
		t.Fatalf("expected no %s/.cells directory, stat err=%v", ws, err)
	}

	res, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierWorkspace, Network: NetworkPolicy{Mode: "none"}})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	inst, err := rt.Instantiate(context.Background(), res, "")
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	defer inst.Destroy(context.Background())

	var outBuf, errBuf bytes.Buffer
	exit, err := inst.Exec(context.Background(), Command{
		Command: `printf 'TMP=%s\n' "$TMPDIR"; find . -name '.cells'`,
	}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err != nil || exit.Code != 0 {
		t.Fatalf("Exec failed: code=%d err=%v stderr=%s", exit.Code, err, errBuf.String())
	}
	out := outBuf.String()
	if strings.Contains(out, ".cells") && strings.Contains(out, ws) {
		t.Fatalf("TMPDIR or workspace leaked .cells inside %s: %q", ws, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(line, "TMP=") {
			tmpVal := strings.TrimPrefix(line, "TMP=")
			if isPathWithin(tmpVal, ws) {
				t.Fatalf("TMPDIR %q is inside workspace %q", tmpVal, ws)
			}
		} else if strings.Contains(line, ".cells") {
			t.Fatalf("find . inside cell saw .cells entry: %q", line)
		}
	}
}

func TestSkipTreeDigestSkipsHash(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	res, err := rt.Resolve(context.Background(), Spec{
		MinimumTier:    TierWorkspace,
		Network:        NetworkPolicy{Mode: "none"},
		SkipTreeDigest: true,
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if res.RootTree != "" {
		t.Fatalf("expected empty RootTree when SkipTreeDigest=true, got %q", res.RootTree)
	}
	inst, err := rt.Instantiate(context.Background(), res, "")
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	defer inst.Destroy(context.Background())

	var outBuf, errBuf bytes.Buffer
	exit, err := inst.Exec(context.Background(), Command{Command: "cat a.txt"}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err != nil || exit.Code != 0 || outBuf.String() != "payload" {
		t.Fatalf("Exec failed: code=%d err=%v out=%q err=%q", exit.Code, err, outBuf.String(), errBuf.String())
	}
}
