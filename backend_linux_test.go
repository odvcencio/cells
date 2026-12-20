//go:build linux

package cells

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLinuxLandlockTestSafeRWRejectsSymlink(t *testing.T) {
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "workspace-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if got, ok := safeLandlockRWPath(link); ok {
		t.Fatalf("safeLandlockRWPath(%q) = %q, true; want rejection", link, got)
	}
}

func TestLinuxLandlockTestSetEnvValue(t *testing.T) {
	original := []string{"A=1", "PATH=/bin", "B=2"}
	got := setEnvValue(original, "PATH", "/usr/bin")
	if len(got) != len(original) || got[1] != "PATH=/usr/bin" {
		t.Fatalf("overwrite: got %#v", got)
	}
	if original[1] != "PATH=/bin" {
		t.Fatalf("setEnvValue mutated input: %#v", original)
	}
	got = setEnvValue(got, "C", "3")
	if len(got) != 4 || got[3] != "C=3" {
		t.Fatalf("append: got %#v", got)
	}
}

func TestLinuxLandlockTestAddRuleRejectsSymlink(t *testing.T) {
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := addLandlockPathRule(-1, link, 0, 0, true); err == nil {
		t.Fatal("expected symlink RW path rejection")
	}
}

func TestLoopbackProbeHelper(t *testing.T) {
	if os.Getenv("CELLS_TEST_LOOPBACK_HELPER") != "1" {
		t.Skip("helper process only")
	}
	// 1. Inside-cell loopback bind + connect must succeed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("inside listen 127.0.0.1:0 failed: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, aerr := ln.Accept()
		if aerr == nil {
			_ = conn.Close()
		}
	}()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("inside dial own loopback %s failed: %v", ln.Addr(), err)
	}
	_ = c.Close()

	// 2. Host loopback listener must NOT be reachable across netns.
	if hostAddr := os.Getenv("CELLS_TEST_HOST_ADDR"); hostAddr != "" {
		if hc, herr := net.DialTimeout("tcp", hostAddr, 1*time.Second); herr == nil {
			_ = hc.Close()
			t.Fatalf("dial host loopback %s unexpectedly succeeded inside netns", hostAddr)
		}
	}

	// 3. External address must NOT be reachable under network=none.
	if ec, eerr := net.DialTimeout("tcp", "192.0.2.1:80", 1*time.Second); eerr == nil {
		_ = ec.Close()
		t.Fatal("dial external 192.0.2.1:80 unexpectedly succeeded under network=none")
	}
}

func TestLinuxNetNSLoopbackUpAndExternalIsolated(t *testing.T) {
	ws := t.TempDir()
	rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	caps, err := rt.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !caps.NetworkIsolation || caps.MaxTier < uint8(TierHardened) {
		t.Skipf("linux-ns netns/TierHardened unavailable: %+v", caps)
	}

	hostLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("host listen: %v", err)
	}
	defer hostLn.Close()
	go func() {
		for {
			conn, aerr := hostLn.Accept()
			if aerr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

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

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	exit, err := inst.Exec(context.Background(), Command{
		Argv: []string{exe, "-test.run=^TestLoopbackProbeHelper$"},
		Env: map[string]string{
			"CELLS_TEST_LOOPBACK_HELPER": "1",
			"CELLS_TEST_HOST_ADDR":       hostLn.Addr().String(),
		},
	}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err != nil || exit.Code != 0 {
		t.Fatalf("loopback isolation probe failed: code=%d err=%v stdout=%s stderr=%s", exit.Code, err, outBuf.String(), errBuf.String())
	}
}

func TestLinuxTier1GoModCacheOverlayPreservesHostRO(t *testing.T) {
	ws := t.TempDir()
	fakeModCache := t.TempDir()
	sentinel := filepath.Join(fakeModCache, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("host-ro"), 0o444); err != nil {
		t.Fatal(err)
	}

	rt, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(t.TempDir(), "state")), WithCacheDir(filepath.Join(t.TempDir(), "cache")))
	if err != nil {
		t.Fatalf("New runtime: %v", err)
	}
	defer rt.Close()

	caps, err := rt.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !caps.OverlayFS || caps.LandlockABI < 1 || caps.MaxTier < uint8(TierHardened) {
		t.Skipf("OverlayFS/Landlock unavailable: %+v", caps)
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

	var outBuf, errBuf bytes.Buffer
	exit, err := inst.Exec(context.Background(), Command{
		Command: `test "$(cat "$GOMODCACHE/sentinel.txt")" = "host-ro" && printf 'overlay-write' > "$GOMODCACHE/new-entry.info.tmp" && test "$(cat "$GOMODCACHE/new-entry.info.tmp")" = "overlay-write" && printf 'OK:%s' "$GOMODCACHE"`,
		Env:     map[string]string{"GOMODCACHE": fakeModCache},
	}, Streams{Stdout: &outBuf, Stderr: &errBuf})
	if err != nil || exit.Code != 0 {
		t.Fatalf("GOMODCACHE overlay exec failed: code=%d err=%v stdout=%q stderr=%q", exit.Code, err, outBuf.String(), errBuf.String())
	}
	if strings.TrimSpace(outBuf.String()) == "OK:"+fakeModCache {
		t.Fatalf("expected cell GOMODCACHE to point at CoW overlay, still pointed at host %s", fakeModCache)
	}
	if _, serr := os.Stat(filepath.Join(fakeModCache, "new-entry.info.tmp")); !os.IsNotExist(serr) {
		t.Fatalf("new-entry.info.tmp leaked into host GOMODCACHE (stat err=%v)", serr)
	}
}
