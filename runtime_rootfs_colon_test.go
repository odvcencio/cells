package cells

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/odvcencio/cells/dataplane"
	"github.com/odvcencio/cells/format"
)

func TestResolveCellImageRootFSPathHasNoColonAndExecutesPivotRoot(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "rootfs-src")
	for _, sub := range []string{"bin", "workspace", "tmp", "dev", "proc"} {
		if err := os.MkdirAll(filepath.Join(src, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "marker.txt"), []byte("sealed-cell"), 0o644); err != nil {
		t.Fatal(err)
	}

	haveStaticBin := false
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		if ftlc, ok := dataplane.FindFTLC(); ok {
			helloC := filepath.Join(tmp, "hello.c")
			code := `
#include <stdio.h>
int main(void) {
    FILE *f = fopen("/marker.txt", "r");
    if (!f) return 10;
    char buf[32] = {0};
    if (!fgets(buf, sizeof(buf), f)) return 11;
    fclose(f);
    FILE *w = fopen("/workspace/out.txt", "w");
    if (!w) return 12;
    fputs("pivot-ok", w);
    fclose(w);
    fputs(buf, stdout);
    return 0;
}
`
			if err := os.WriteFile(helloC, []byte(code), 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(ftlc, "-std=gnu23", "-O3", helloC, "-o", filepath.Join(src, "bin", "hello")).CombinedOutput()
			if err != nil {
				t.Fatalf("ftlc compile hello.c: %v (%s)", err, string(out))
			}
			haveStaticBin = true
		}
	}

	cellPath := filepath.Join(tmp, "base.cell")
	if _, err := format.Pack(src, cellPath, format.PackOptions{Name: "colon-reg-test", Compress: true}); err != nil {
		t.Fatalf("format.Pack: %v", err)
	}

	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	rt, err := New(
		WithWorkDir(ws),
		WithStateDir(filepath.Join(tmp, "state")),
		WithCacheDir(filepath.Join(tmp, "cache")),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rt.Close()

	res, err := rt.Resolve(context.Background(), Spec{
		Image:       cellPath,
		MinimumTier: TierWorkspace,
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !strings.HasPrefix(res.ImageDigest, "sha256:") {
		t.Fatalf("expected sha256: ImageDigest, got %q", res.ImageDigest)
	}
	if strings.Contains(filepath.Base(res.RootFSPath), ":") {
		t.Fatalf("regression: RootFSPath base %q contains ':' (breaks Linux overlayfs lowerdir=)", res.RootFSPath)
	}

	if runtime.GOOS != "linux" || !haveStaticBin {
		return
	}
	caps, err := rt.Probe(context.Background())
	if err != nil || !caps.OverlayFS || caps.MaxTier < uint8(TierHardened) {
		t.Skipf("TierHardened overlayfs unavailable: %+v", caps)
	}

	// Verify Tier-1 pivot_root + Landlock under BOTH C23 dataplane and pure-Go fallback.
	for _, dpOff := range []string{"0", "1"} {
		t.Run("dataplane_off="+dpOff, func(t *testing.T) {
			t.Setenv("CELLS_DATAPLANE_OFF", dpOff)
			subTmp := t.TempDir()
			subRT, err := New(
				WithWorkDir(ws),
				WithStateDir(filepath.Join(subTmp, "st")),
				WithCacheDir(filepath.Join(subTmp, "ca")),
			)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer subRT.Close()

			tier1Res, err := subRT.Resolve(context.Background(), Spec{
				Image:       cellPath,
				MinimumTier: TierHardened,
				Network:     NetworkPolicy{Mode: "none"},
			})
			if err != nil {
				t.Fatalf("Resolve TierHardened: %v", err)
			}
			inst, err := subRT.Instantiate(context.Background(), tier1Res, "")
			if err != nil {
				t.Fatalf("Instantiate: %v", err)
			}
			defer inst.Destroy(context.Background())

			var stdout, stderr bytes.Buffer
			exit, err := inst.Exec(context.Background(), Command{
				Argv: []string{"/bin/hello"},
			}, Streams{Stdout: &stdout, Stderr: &stderr})
			if err != nil || exit.Code != 0 {
				t.Fatalf("pivot_root exec failed (dpOff=%s): code=%d err=%v stdout=%q stderr=%q",
					dpOff, exit.Code, err, stdout.String(), stderr.String())
			}
			if stdout.String() != "sealed-cell" {
				t.Fatalf("stdout = %q, want %q", stdout.String(), "sealed-cell")
			}
			gotCoW, err := inst.ReadFile("out.txt")
			if err != nil || string(gotCoW) != "pivot-ok" {
				t.Fatalf("CoW out.txt = %q, err=%v", string(gotCoW), err)
			}
		})
	}
}

func TestLinuxOverlayHandlesColonInWorkspaceDirAndModesParity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws:colon")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "orig.txt"), []byte("host-orig"), 0o644); err != nil {
		t.Fatal(err)
	}

	probeRT, err := New(WithWorkDir(ws), WithStateDir(filepath.Join(tmp, "pst")), WithCacheDir(filepath.Join(tmp, "pca")))
	if err != nil {
		t.Fatal(err)
	}
	caps, _ := probeRT.Probe(context.Background())
	_ = probeRT.Close()
	if !caps.OverlayFS || caps.MaxTier < uint8(TierHardened) {
		t.Skipf("TierHardened overlayfs unavailable: %+v", caps)
	}

	for _, mode := range []struct {
		name  string
		dpOff string
		dpMod string
	}{
		{"zygote", "0", "zygote"},
		{"shim", "0", "shim"},
		{"go-fallback", "1", ""},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Setenv("CELLS_DATAPLANE_OFF", mode.dpOff)
			t.Setenv("CELLS_DATAPLANE_MODE", mode.dpMod)

			mTmp := t.TempDir()
			rt, err := New(
				WithWorkDir(ws),
				WithStateDir(filepath.Join(mTmp, "st")),
				WithCacheDir(filepath.Join(mTmp, "ca")),
			)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Close()

			res, err := rt.Resolve(context.Background(), Spec{
				MinimumTier: TierHardened,
				Network:     NetworkPolicy{Mode: "none"},
			})
			if err != nil {
				t.Fatal(err)
			}
			inst, err := rt.Instantiate(context.Background(), res, "")
			if err != nil {
				t.Fatal(err)
			}
			defer inst.Destroy(context.Background())

			var out bytes.Buffer
			exit, err := inst.Exec(context.Background(), Command{
				Command: `test "$(cat orig.txt)" = "host-orig" && printf 'delta-%s' "` + mode.name + `" > orig.txt && printf 'OK'`,
			}, Streams{Stdout: &out})
			if err != nil || exit.Code != 0 || out.String() != "OK" {
				t.Fatalf("mode %s failed: code=%d err=%v out=%q", mode.name, exit.Code, err, out.String())
			}

			// Verify non-zero exit code propagation without spurious Go error
			nzExit, nzErr := inst.Exec(context.Background(), Command{
				Command: "exit 37",
			}, Streams{})
			if nzErr != nil || nzExit.Code != 37 {
				t.Fatalf("mode %s exit 37: got code=%d err=%v", mode.name, nzExit.Code, nzErr)
			}

			// Verify timeout cancellation returns context error promptly
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
			defer cancel()
			_, tErr := inst.Exec(ctx, Command{Argv: []string{"/bin/sleep", "5"}}, Streams{})
			if tErr == nil {
				t.Fatalf("mode %s expected timeout error", mode.name)
			}
		})
	}

	if hostOrig, _ := os.ReadFile(filepath.Join(ws, "orig.txt")); string(hostOrig) != "host-orig" {
		t.Fatalf("host workspace mutated: %q", string(hostOrig))
	}
}
