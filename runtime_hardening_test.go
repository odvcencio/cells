package cells

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestInstanceFileMethodsRejectSymlinkEscapes(t *testing.T) {
	root := t.TempDir()
	upper := filepath.Join(root, "upper")
	base := filepath.Join(root, "base")
	outside := filepath.Join(root, "outside")
	for _, dir := range []string{upper, base, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil { t.Fatal(err) }
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("secret"), 0o600); err != nil { t.Fatal(err) }
	inst := &Instance{slot: ZygoteSlot{UpperDir: upper}, baseDir: base, usesOverlay: true}
	if err := os.WriteFile(filepath.Join(upper, "ok"), []byte("ok"), 0o600); err != nil { t.Fatal(err) }
	if got, err := inst.ReadFile("ok"); err != nil || string(got) != "ok" { t.Fatalf("normal upper read: %q, %v", got, err) }
	if err := inst.WriteFile("normal/file", []byte("written"), 0o600); err != nil { t.Fatalf("normal write: %v", err) }
	if got, err := os.ReadFile(filepath.Join(upper, "normal", "file")); err != nil || string(got) != "written" { t.Fatalf("normal write contents: %q, %v", got, err) }

	for _, tc := range []struct{name, root, nameInRoot string}{
		{"upper read", upper, "escape"}, {"base read", base, "escape"},
	} {
		link := filepath.Join(tc.root, tc.nameInRoot)
		if err := os.Symlink(filepath.Join(outside, "secret"), link); err != nil { t.Fatal(err) }
		if tc.name == "base read" {
			if _, err := inst.ReadFile("escape"); err == nil { t.Errorf("%s unexpectedly succeeded", tc.name) }
		} else {
			if _, err := inst.ReadFile("escape"); err == nil { t.Errorf("%s unexpectedly succeeded", tc.name) }
		}
		if err := os.Remove(link); err != nil { t.Fatal(err) }
		if tc.root == upper { inst.usesOverlay = false }
	}
	// Force a base lookup after confirming an upper symlink is not present.
	inst.usesOverlay = true
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(base, "base-escape")); err != nil { t.Fatal(err) }
	if _, err := inst.ReadFile("base-escape"); err == nil { t.Fatal("base symlink read unexpectedly succeeded") }

	for _, target := range []string{outside, filepath.Join(outside, "missing") } {
		name := "live"
		if strings.HasSuffix(target, "missing") { name = "dangling" }
		if err := os.Symlink(target, filepath.Join(upper, name)); err != nil { t.Fatal(err) }
		if err := inst.WriteFile(name, []byte("nope"), 0o600); err == nil { t.Errorf("write through %s symlink unexpectedly succeeded", name) }
	}
	if err := os.Symlink(outside, filepath.Join(upper, "parent")); err != nil { t.Fatal(err) }
	if err := inst.WriteFile("parent/new", []byte("nope"), 0o600); err == nil { t.Fatal("write through ancestor symlink unexpectedly succeeded") }
}

func TestRuntime_CloseInstantiateAndZygoteRace(t *testing.T) {
	for iter := 0; iter < 10; iter++ {
		ws := t.TempDir()
		rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithZygoteWarmup(0))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := rt.Resolve(context.Background(), Spec{Workspace: "."})
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			inst, ierr := rt.Instantiate(context.Background(), res, "")
			if ierr == nil && inst != nil {
				_ = inst.Destroy(context.Background())
			}
		}()
		go func() {
			defer wg.Done()
			_ = rt.Close()
		}()
		wg.Wait()

		if inst, ierr := rt.Instantiate(context.Background(), res, ""); ierr == nil && inst != nil {
			_ = inst.Destroy(context.Background())
			t.Fatalf("expected Instantiate after Close to fail")
		}
	}
}

func TestRuntime_ExplicitDedicatedVMRequiresGuestKernelAndDedicatedGuest(t *testing.T) {
	b := &stubTier2Backend{
		name: "partial-vm",
		caps: Capabilities{
			Backend:         "partial-vm",
			MaxTier:         uint8(TierDedicatedVM),
			MultiTenantSafe: true,
			GuestKernel:     false,
			DedicatedGuest:  false,
		},
	}
	rt := &Runtime{
		workDir: t.TempDir(),
		backend: b,
		allBack: []Backend{b},
	}
	if _, _, err := rt.backendForSpec(context.Background(), Spec{MinimumTier: TierDedicatedVM}, "partial-vm"); err == nil {
		t.Fatalf("expected explicit Tier-2 selection without GuestKernel/DedicatedGuest to fail closed")
	}
}

type stubTier2Backend struct {
	name string
	caps Capabilities
}

func (s *stubTier2Backend) Name() string                         { return s.name }
func (s *stubTier2Backend) Probe(context.Context) (Capabilities, error) { return s.caps, nil }
func (s *stubTier2Backend) PrepareInstance(context.Context, string, string, Tier) (bool, error) {
	return false, nil
}
func (s *stubTier2Backend) Execute(context.Context, backendExecRequest) (Exit, error) {
	return Exit{}, nil
}

var _ Backend = (*stubTier2Backend)(nil)

func TestZygotePool_AcquireAfterCloseCleansUp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zygote")
	p, err := NewZygotePool(dir, 2)
	if err != nil {
		t.Fatalf("NewZygotePool: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := p.Acquire(); err == nil {
		t.Fatalf("expected Acquire after Close to fail")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no leaked slot directories after Close, got %d", len(entries))
	}
}
