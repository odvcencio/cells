package eusociacell

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/odvcencio/cells"
	eusocia "github.com/odvcencio/eusocia"
	"github.com/odvcencio/eusocia/compile"
	_ "github.com/odvcencio/eusocia/dialect/core"
	"github.com/odvcencio/eusocia/target/local"
)

func TestEusociaCellExecutionEndToEnd(t *testing.T) {
	ws := t.TempDir()
	histDir := filepath.Join(t.TempDir(), "history")
	stateDir := filepath.Join(t.TempDir(), "state")
	cacheDir := filepath.Join(t.TempDir(), "cache")

	if err := os.WriteFile(filepath.Join(ws, "host.txt"), []byte("keep-host"), 0o644); err != nil {
		t.Fatal(err)
	}

	adapter, err := New(cells.WithWorkDir(ws), cells.WithStateDir(stateDir), cells.WithCacheDir(cacheDir))
	if err != nil {
		t.Fatalf("New adapter: %v", err)
	}
	defer adapter.Close()

	iso := "workspace"
	if runtime.GOOS == "linux" {
		iso = "hardened"
	}
	src := `
pipeline "cellsmoke" {
  cell "sandbox" {
    isolation = "` + iso + `"
    network = "none"
    command = "printf cell-wrote > host.txt && printf new > extra.txt"
  }
}
`
	ir, diags, err := compile.Source("cell.eus", []byte(src), compile.Options{TargetName: local.TargetID})
	if err != nil || eusocia.HasErrors(diags) {
		t.Fatalf("compile failed: %v %+v", err, diags)
	}
	plan, ldiags := local.NewTarget().Lower(ir, eusocia.LowerOptions{})
	if eusocia.HasErrors(ldiags) {
		t.Fatalf("lower failed: %+v", ldiags)
	}

	exec := local.NewExecutor(local.LocalOptions{PipelineID: "cellsmoke"})
	receipt, err := exec.Execute(context.Background(), plan, eusocia.Runtime{
		WorkDir:    ws,
		HistoryDir: histDir,
		Cells:      adapter,
		Env:        os.Getenv,
	})
	if err != nil || !receipt.Succeeded {
		t.Fatalf("Execute: receipt=%+v err=%v", receipt, err)
	}
	if got, _ := os.ReadFile(filepath.Join(ws, "host.txt")); string(got) != "keep-host" {
		t.Fatalf("host.txt was mutated through cell: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(ws, "extra.txt")); !os.IsNotExist(err) {
		t.Fatalf("extra.txt leaked onto host workspace")
	}
}

func TestBridgeForwardsCachesOnResolveAndInstantiate(t *testing.T) {
	ws := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	cacheDir := filepath.Join(t.TempDir(), "cache")
	if err := os.WriteFile(filepath.Join(ws, "hello.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	adapter, err := New(cells.WithWorkDir(ws), cells.WithStateDir(stateDir), cells.WithCacheDir(cacheDir))
	if err != nil {
		t.Fatalf("New adapter: %v", err)
	}
	defer adapter.Close()

	cacheMount := eusocia.CellCacheMount{
		Name:      "gomod",
		Target:    ".cache/gomod",
		Namespace: "testns",
		Mode:      eusocia.CellCacheMode(cells.CachePrivate),
	}
	spec := eusocia.CellSpec{
		Workspace: ws,
		Network:   eusocia.CellNetworkPolicy{Mode: "none"},
		Caches:    []eusocia.CellCacheMount{cacheMount},
	}

	resolved, err := adapter.Resolve(context.Background(), spec)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(resolved.Spec.Caches) != 1 {
		t.Fatalf("Resolve dropped caches: got %+v, want 1 cache %+v", resolved.Spec.Caches, cacheMount)
	}
	if got := resolved.Spec.Caches[0]; got != cacheMount {
		t.Fatalf("Resolve cache mismatch: got %+v, want %+v", got, cacheMount)
	}

	inst, err := adapter.Instantiate(context.Background(), resolved, "")
	if err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	defer inst.Destroy(context.Background())

	// cells.Runtime.Instantiate creates <cacheDir>/mounts/<ns>/<name> only
	// from Resolved.Spec.Caches, so its presence proves Instantiate forwarded
	// resolved.Spec.Caches into cells.Spec.Caches instead of dropping them.
	mountDir := filepath.Join(cacheDir, "mounts", "testns", "gomod")
	fi, err := os.Stat(mountDir)
	if err != nil || !fi.IsDir() {
		t.Fatalf("cache mount dir %s not created after Instantiate: fi=%v err=%v", mountDir, fi, err)
	}
}
