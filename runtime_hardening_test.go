package cells

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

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
