//go:build !(linux && amd64)

package seccomp

// Supported reports whether native seccomp-BPF filter installation is supported on this host.
func Supported() bool { return false }

// Install fails closed with ErrUnsupported on platforms without the x86-64 Linux seccomp-BPF ABI.
func Install(_ Policy) error {
	return ErrUnsupported
}
