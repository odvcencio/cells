package cells

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/odvcencio/cells/dataplane"
	"github.com/odvcencio/cells/workspace"
)

// ZygoteSlot holds a pre-staged disposable directory tuple for rapid Cell instantiation.
type ZygoteSlot struct {
	ID        string
	RootDir   string
	UpperDir  string
	WorkDir   string
	MergedDir string
	TempDir   string
}

// ZygotePool pre-allocates staging directories to trim instantiation latency
// during parallel verification bursts.
type ZygotePool struct {
	baseDir string
	maxWarm int
	seq     atomic.Uint64

	mu     sync.Mutex
	warm   []ZygoteSlot
	closed bool
}

// NewZygotePool creates a pool rooted under baseDir holding up to maxWarm ready slots.
func NewZygotePool(baseDir string, maxWarm int) (*ZygotePool, error) {
	if maxWarm < 0 {
		maxWarm = 0
	}
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, fmt.Errorf("cells: create zygote pool %s: %w", baseDir, err)
	}
	return &ZygotePool{
		baseDir: baseDir,
		maxWarm: maxWarm,
	}, nil
}

// Acquire returns a clean staging slot, creating one synchronously if none are warmed.
func (p *ZygotePool) Acquire() (ZygoteSlot, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ZygoteSlot{}, fmt.Errorf("cells: zygote pool is closed")
	}
	if len(p.warm) > 0 {
		last := len(p.warm) - 1
		slot := p.warm[last]
		p.warm = p.warm[:last]
		p.mu.Unlock()
		return slot, nil
	}
	p.mu.Unlock()
	slot, err := p.newSlot()
	if err != nil {
		return ZygoteSlot{}, err
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		_ = workspace.RemoveTree(slot.RootDir)
		return ZygoteSlot{}, fmt.Errorf("cells: zygote pool is closed")
	}
	return slot, nil
}

// Warmup pre-populates up to maxWarm staging slots on disk and warms the native
// C23 data-plane binaries when available on the host.
func (p *ZygotePool) Warmup(n int) error {
	if n > 0 {
		_, _ = dataplane.EnsureBinaries()
	}
	if n > p.maxWarm {
		n = p.maxWarm
	}
	for i := 0; i < n; i++ {
		slot, err := p.newSlot()
		if err != nil {
			return err
		}
		p.mu.Lock()
		if p.closed || len(p.warm) >= p.maxWarm {
			p.mu.Unlock()
			_ = workspace.RemoveTree(slot.RootDir)
			continue
		}
		p.warm = append(p.warm, slot)
		p.mu.Unlock()
	}
	return nil
}

// DataplaneActive reports whether the freestanding C23 `ftlc` data plane is
// active for rapid namespace instantiation on this host.
func (p *ZygotePool) DataplaneActive() bool {
	return dataplane.Supported()
}

// Close removes all unused pre-warmed slots.
func (p *ZygotePool) Close() error {
	p.mu.Lock()
	p.closed = true
	slots := p.warm
	p.warm = nil
	p.mu.Unlock()
	var firstErr error
	for _, s := range slots {
		if err := workspace.RemoveTree(s.RootDir); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *ZygotePool) newSlot() (ZygoteSlot, error) {
	id := fmt.Sprintf("cell-%d-%06d", os.Getpid(), p.seq.Add(1))
	root := filepath.Join(p.baseDir, id)
	slot := ZygoteSlot{
		ID:        id,
		RootDir:   root,
		UpperDir:  filepath.Join(root, "upper"),
		WorkDir:   filepath.Join(root, "work"),
		MergedDir: filepath.Join(root, "merged"),
		TempDir:   filepath.Join(root, "tmp"),
	}
	for _, d := range []string{slot.RootDir, slot.UpperDir, slot.WorkDir, slot.MergedDir, slot.TempDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			_ = workspace.RemoveTree(root)
			return ZygoteSlot{}, fmt.Errorf("cells: stage slot dir %s: %w", d, err)
		}
	}
	return slot, nil
}
