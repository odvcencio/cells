//go:build linux

package cells

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxLandlockConfinement(t *testing.T) {
	ws := t.TempDir()
	outsideDir := t.TempDir()
	escapePath := filepath.Join(outsideDir, "escape.txt")

	rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	caps, err := rt.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if caps.LandlockABI < 1 || caps.MaxTier < uint8(TierHardened) {
		t.Skipf("Landlock ABI or TierHardened unavailable on this kernel: %+v", caps)
	}

	resolved, err := rt.Resolve(context.Background(), Spec{
		MinimumTier: TierHardened,
		Network:     NetworkPolicy{Mode: "none"},
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	inst, err := rt.Instantiate(context.Background(), resolved, "")
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	defer inst.Destroy(context.Background())

	// 1. Writing inside workspace and /dev/null must succeed.
	var outBuf, errBuf bytes.Buffer
	exit, err := inst.Exec(context.Background(), Command{
		Command: "printf 'inside' > inside.txt && printf 'discarded' > /dev/null",
	}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err != nil || exit.Code != 0 {
		t.Fatalf("inside write failed: code=%d err=%v stderr=%s", exit.Code, err, errBuf.String())
	}

	// 2. Writing outside workspace must fail with EACCES/EPERM even though it is a host /tmp dir owned by UID.
	outBuf.Reset()
	errBuf.Reset()
	exit2, err := inst.Exec(context.Background(), Command{
		Command: "printf 'pwned' > " + escapePath,
	}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err == nil && exit2.Code == 0 {
		t.Fatalf("expected Landlock to deny write to %s, but command succeeded", escapePath)
	}
	if _, serr := os.Stat(escapePath); !os.IsNotExist(serr) {
		t.Fatalf("outside escape file %s was created despite Landlock", escapePath)
	}
	if !strings.Contains(strings.ToLower(errBuf.String()), "permission denied") &&
		!strings.Contains(strings.ToLower(errBuf.String()), "operation not permitted") &&
		!strings.Contains(strings.ToLower(errBuf.String()), "cannot create") {
		t.Logf("stderr on blocked outside write (code=%d): %s", exit2.Code, errBuf.String())
	}
}
