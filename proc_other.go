//go:build !unix

package cells

import "os/exec"

// configureHostProcessGroup is a no-op on platforms without Unix process
// groups; context cancellation falls back to killing the direct child.
func configureHostProcessGroup(cmd *exec.Cmd) {}
