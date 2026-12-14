package cells

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/odvcencio/cells/format"
	"github.com/odvcencio/cells/oci"
)

func BenchmarkCellInstantiateExec(b *testing.B) {
	ws := b.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "main.txt"), []byte("hello"), 0o644); err != nil {
		b.Fatal(err)
	}
	rt, err := New(WithWorkDir(ws), WithStateDir(b.TempDir()), WithCacheDir(b.TempDir()), WithZygoteWarmup(8))
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Close()
	resolved, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierWorkspace})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		inst, err := rt.Instantiate(context.Background(), resolved, "")
		if err != nil {
			b.Fatal(err)
		}
		exit, err := inst.Exec(context.Background(), Command{Command: "true"}, Streams{})
		if err != nil {
			if derr := inst.Destroy(context.Background()); derr != nil {
				b.Error(derr)
			}
			b.Fatal(err)
		}
		if exit.Code != 0 {
			if derr := inst.Destroy(context.Background()); derr != nil {
				b.Error(derr)
			}
			b.Fatalf("exec exit code = %d", exit.Code)
		}
		if err := inst.Destroy(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCellBranch(b *testing.B) {
	ws := b.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "base.txt"), []byte("base"), 0o644); err != nil {
		b.Fatal(err)
	}
	rt, err := New(WithWorkDir(ws), WithStateDir(b.TempDir()), WithCacheDir(b.TempDir()), WithZygoteWarmup(8))
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Close()
	resolved, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierWorkspace})
	if err != nil {
		b.Fatal(err)
	}
	parent, err := rt.Instantiate(context.Background(), resolved, "")
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := parent.Destroy(context.Background()); err != nil {
			b.Error(err)
		}
	}()
	if err := parent.WriteFile("delta.txt", bytes.Repeat([]byte("x"), 4096), 0o644); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		child, err := parent.Branch(context.Background())
		if err != nil {
			b.Fatal(err)
		}
		if err := child.Destroy(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCellParallel8(b *testing.B) {
	ws := b.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "shared.txt"), []byte("base"), 0o644); err != nil {
		b.Fatal(err)
	}
	rt, err := New(WithWorkDir(ws), WithStateDir(b.TempDir()), WithCacheDir(b.TempDir()), WithZygoteWarmup(8))
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Close()
	resolved, err := rt.Resolve(context.Background(), Spec{MinimumTier: TierWorkspace})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				inst, ierr := rt.Instantiate(context.Background(), resolved, "")
				if ierr != nil {
					b.Error(ierr)
					return
				}
				exit, eerr := inst.Exec(context.Background(), Command{Command: fmt.Sprintf("printf '%d' > shared.txt", id)}, Streams{})
				if eerr != nil {
					b.Error(eerr)
				} else if exit.Code != 0 {
					b.Errorf("exec exit code = %d", exit.Code)
				}
				if derr := inst.Destroy(context.Background()); derr != nil {
					b.Error(derr)
				}
			}(w)
		}
		wg.Wait()
	}
}

func BenchmarkPackMaterialize_CellVsOCI(b *testing.B) {
	src := b.TempDir()
	for i := 0; i < 8; i++ {
		if err := os.WriteFile(filepath.Join(src, fmt.Sprintf("f%d.txt", i)), bytes.Repeat([]byte("cells-bench-"), 128), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	cellPath := filepath.Join(b.TempDir(), "bench.cell")
	if _, err := format.Pack(src, cellPath, format.PackOptions{Name: "bench", Compress: true}); err != nil {
		b.Fatal(err)
	}
	ociDir := filepath.Join(b.TempDir(), "oci")
	if _, err := oci.ExportLayout(cellPath, ociDir); err != nil {
		b.Fatal(err)
	}

	b.Run("CellMaterialize", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			dst := filepath.Join(b.TempDir(), "mat")
			if err := format.Materialize(cellPath, dst); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("OCIImportAndMaterialize", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			outCell := filepath.Join(b.TempDir(), "imp.cell")
			if _, err := oci.ImportLayout(ociDir, outCell); err != nil {
				b.Fatal(err)
			}
			if err := format.Materialize(outCell, filepath.Join(b.TempDir(), "mat")); err != nil {
				b.Fatal(err)
			}
		}
	})
}
