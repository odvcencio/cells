//go:build linux

package cells

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	if err != nil {
		t.Fatalf("outside write Exec returned error %v (want nil with non-zero exit code), code=%d stderr=%s", err, exit2.Code, errBuf.String())
	}
	if exit2.Code == 0 {
		t.Fatalf("expected Landlock to deny write to %s, but command exited 0 (stderr=%s)", escapePath, errBuf.String())
	}
	if _, serr := os.Stat(escapePath); !os.IsNotExist(serr) {
		t.Fatalf("outside escape file %s was created despite Landlock", escapePath)
	}
	stderrLower := strings.ToLower(errBuf.String())
	if !strings.Contains(stderrLower, "permission denied") && !strings.Contains(stderrLower, "operation not permitted") {
		t.Fatalf("expected stderr containing %q or %q on blocked outside write, got code=%d stderr=%q", "permission denied", "operation not permitted", exit2.Code, errBuf.String())
	}
}

func TestLandlockPathRuleSymlinkPolicy(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	// With a bad ruleset descriptor, reaching add_rule proves the symlink was
	// opened and followed; O_NOFOLLOW would instead fail at open with ELOOP.
	err := addLandlockPathRule(-1, link, landlockFSReadDir, landlockFSReadFile, false, false)
	if !errors.Is(err, syscall.EBADF) {
		t.Fatalf("RO symlink should follow target and reach add_rule (EBADF), got %v", err)
	}

	err = addLandlockPathRule(-1, link, landlockFSReadDir, landlockFSReadFile, true, true)
	if err == nil || !strings.Contains(err.Error(), "refusing symlink RW path") {
		t.Fatalf("RW symlink should be rejected, got %v", err)
	}
}

func TestLandlockHandledRightsABI(t *testing.T) {
	tests := []struct {
		name         string
		abi          int
		wantRefer    bool
		wantTruncate bool
	}{
		{name: "ABI 1", abi: 1},
		{name: "ABI 2", abi: 2, wantRefer: true},
		{name: "ABI 3", abi: 3, wantRefer: true, wantTruncate: true},
		{name: "ABI 5", abi: 5, wantRefer: true, wantTruncate: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handled, _, roDir, _ := landlockHandledRights(tt.abi)
			if got := handled&landlockFSRefer != 0; got != tt.wantRefer {
				t.Errorf("handled includes LANDLOCK_ACCESS_FS_REFER = %t, want %t", got, tt.wantRefer)
			}
			if got := handled&landlockFSTruncate != 0; got != tt.wantTruncate {
				t.Errorf("handled includes LANDLOCK_ACCESS_FS_TRUNCATE = %t, want %t", got, tt.wantTruncate)
			}
			if got := handled&landlockFSIOCTLDev != 0; got != (tt.abi >= 5) {
				t.Errorf("handled includes LANDLOCK_ACCESS_FS_IOCTL_DEV = %t, want %t", got, tt.abi >= 5)
			}
			if roDir&landlockFSRefer != 0 {
				t.Errorf("roDir includes LANDLOCK_ACCESS_FS_REFER: %#x", roDir)
			}
		})
	}
}
