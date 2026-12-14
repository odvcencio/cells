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
