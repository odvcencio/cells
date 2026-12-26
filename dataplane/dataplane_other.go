//go:build !(linux && amd64)

package dataplane

import (
	"context"
	"fmt"
	"io"
)

// Supported reports false on non-linux/amd64 targets so callers use the native OS backend.
func Supported() bool { return false }

// EnsureBinaries returns (_, false) on non-linux/amd64 targets.
func EnsureBinaries() (Binaries, bool) { return Binaries{}, false }

// Zygote is an inert cross-platform handle on non-linux/amd64 targets.
type Zygote struct{}

func StartZygote(_ string) (*Zygote, error) {
	return nil, fmt.Errorf("dataplane: cells-zygote requires linux/amd64")
}

func (z *Zygote) Alive() bool { return false }

func (z *Zygote) Exec(_ context.Context, _ ExecRequest, _ io.Reader, _, _ io.Writer) (ExecResponse, error) {
	return ExecResponse{ExitCode: 1}, fmt.Errorf("dataplane: cells-zygote requires linux/amd64")
}

func (z *Zygote) Close() error { return nil }

func RunShim(_ context.Context, _ string, _ ExecRequest, _ io.Reader, _, _ io.Writer) (ExecResponse, error) {
	return ExecResponse{ExitCode: 1}, fmt.Errorf("dataplane: cells-shim requires linux/amd64")
}

func MountCellZeroCopy(_, _, _ string) (func() error, error) {
	return nil, fmt.Errorf("dataplane: cells-cellmount requires linux/amd64")
}
