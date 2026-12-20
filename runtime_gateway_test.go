package cells

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeResolve_NetworkGatewayAndPolicyDigest(t *testing.T) {
	dir := t.TempDir()
	rt, err := New(WithWorkDir(dir), WithStateDir(filepath.Join(dir, "state")), WithCacheDir(filepath.Join(dir, "cache")), WithZygoteWarmup(0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })

	// Allowlist without gateway mode must fail closed.
	if _, err := rt.Resolve(context.Background(), Spec{
		Workspace: dir,
		Network:   NetworkPolicy{Mode: "none", Allowlist: []string{"api.github.com"}},
	}); err == nil {
		t.Fatal("expected Resolve to reject Allowlist when Mode != gateway")
	}

	// Gateway mode without allowlist or socket must fail closed.
	if _, err := rt.Resolve(context.Background(), Spec{
		Workspace: dir,
		Network:   NetworkPolicy{Mode: "gateway"},
	}); err == nil {
		t.Fatal("expected Resolve to reject empty gateway policy")
	}

	// Valid gateway mode succeeds and binds RootTree into PolicyDigest.
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	r1, err := rt.Resolve(context.Background(), Spec{
		Workspace: dir,
		Network:   NetworkPolicy{Mode: "gateway", Allowlist: []string{"api.github.com"}},
	})
	if err != nil {
		t.Fatalf("Resolve gateway failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	r2, err := rt.Resolve(context.Background(), Spec{
		Workspace: dir,
		Network:   NetworkPolicy{Mode: "gateway", Allowlist: []string{"api.github.com"}},
	})
	if err != nil {
		t.Fatalf("Resolve gateway v2 failed: %v", err)
	}
	if r1.PolicyDigest == r2.PolicyDigest {
		t.Fatal("expected PolicyDigest to change when RootTree changes")
	}
}
