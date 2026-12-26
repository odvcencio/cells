//go:build linux && amd64

package seccomp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

const (
	envSeccompChildStage = "_CELLS_SECCOMP_CHILD_STAGE"
	envSeccompChildDir   = "_CELLS_SECCOMP_CHILD_DIR"
)

func TestMain(m *testing.M) {
	if os.Getenv(envSeccompChildStage) == "1" {
		os.Exit(runSeccompChildHelper())
	}
	os.Exit(m.Run())
}

func runSeccompChildHelper() int {
	mntDir := os.Getenv(envSeccompChildDir)
	if mntDir == "" {
		fmt.Fprintln(os.Stderr, "missing child mount dir")
		return 2
	}

	// Verify tmpfs mount and AF_INET socket genuinely succeed inside user+mount+net namespace BEFORE seccomp install.
	_ = syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")
	if err := syscall.Mount("tmpfs", mntDir, "tmpfs", 0, "size=64k"); err != nil {
		fmt.Fprintf(os.Stderr, "pre-seccomp mount failed: %v\n", err)
		return 3
	}
	if err := syscall.Unmount(mntDir, syscall.MNT_DETACH); err != nil {
		fmt.Fprintf(os.Stderr, "pre-seccomp umount failed: %v\n", err)
		return 4
	}
	preSock, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pre-seccomp AF_INET socket failed: %v\n", err)
		return 5
	}
	_ = syscall.Close(preSock)

	// Install hardened post-pivot network=none seccomp-BPF filter across all Go runtime threads.
	if err := Install(DefaultHardenedPolicy(NetNone)); err != nil {
		fmt.Fprintf(os.Stderr, "Install failed: %v\n", err)
		return 6
	}

	expectErrno := func(name string, got error, want syscall.Errno) bool {
		if !errors.Is(got, want) {
			fmt.Fprintf(os.Stderr, "%s: got err=%v, want %v\n", name, got, want)
			return false
		}
		return true
	}
	rawCall := func(nr uintptr, a1, a2, a3 uintptr) error {
		_, _, e := syscall.Syscall(nr, a1, a2, a3)
		if e == 0 {
			return nil
		}
		return e
	}

	if !expectErrno("kexec_load", rawCall(246, 0, 0, 0), syscall.EPERM) {
		return 10
	}
	if !expectErrno("bpf", rawCall(321, 0, 0, 0), syscall.EPERM) {
		return 11
	}
	if !expectErrno("userfaultfd", rawCall(323, 0, 0, 0), syscall.EPERM) {
		return 12
	}
	if !expectErrno("perf_event_open", rawCall(298, 0, 0, ^uintptr(0)), syscall.EPERM) {
		return 13
	}
	if !expectErrno("ptrace", rawCall(101, 0, 0, 0), syscall.EPERM) {
		return 14
	}
	if !expectErrno("mount_post_pivot", syscall.Mount("tmpfs", mntDir, "tmpfs", 0, "size=64k"), syscall.EPERM) {
		return 15
	}
	if !expectErrno("unshare_post_pivot", syscall.Unshare(syscall.CLONE_NEWNS), syscall.EPERM) {
		return 16
	}
	if !expectErrno("open_tree", rawCall(428, ^uintptr(0), 0, 0), syscall.EPERM) {
		return 17
	}
	_, sockRawErr := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if !expectErrno("socket_af_inet_raw", sockRawErr, syscall.EPERM) {
		return 18
	}
	_, sockTCPErr := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if !expectErrno("socket_af_inet_stream", sockTCPErr, syscall.EPERM) {
		return 19
	}
	if !expectErrno("io_uring_setup", rawCall(425, 1, 0, 0), syscall.ENOSYS) {
		return 20
	}

	// Allowed: AF_UNIX capability socket!
	ufd, uerr := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if uerr != nil {
		fmt.Fprintf(os.Stderr, "AF_UNIX socket unexpectedly blocked: %v\n", uerr)
		return 21
	}
	_ = syscall.Close(ufd)

	fmt.Println("CHILD_SECCOMP_ENFORCED_OK")
	return 0
}

func TestGoSeccompInstallInUserNSChild(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	mntDir := t.TempDir()

	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(),
		envSeccompChildStage+"=1",
		envSeccompChildDir+"="+mntDir,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "operation not permitted") && !strings.Contains(string(out), "CHILD_") {
			t.Skipf("unprivileged user namespaces restricted on host: %v (%s)", err, string(out))
		}
		t.Fatalf("child seccomp enforcement failed: %v\noutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "CHILD_SECCOMP_ENFORCED_OK") {
		t.Fatalf("unexpected child output: %s", string(out))
	}
}

func TestFTLCSeccompZeroAllocAndBytecodeParity(t *testing.T) {
	if _, err := FindFTLC(); err != nil {
		t.Skipf("skipping ftlc C23 build check: %v", err)
	}
	rec, err := BuildFTLCVerifier(t.TempDir())
	if err != nil {
		t.Fatalf("BuildFTLCVerifier: %v", err)
	}
	if len(rec.AllocatingFunctions) != 0 {
		t.Fatalf("ftlc --facts reported heap allocations in %v (want 0 allocating functions)", rec.AllocatingFunctions)
	}
	if rec.TotalFunctions == 0 || rec.UserFunctions == 0 {
		t.Fatalf("unexpected empty facts summary: %+v", rec)
	}

	// Verify 100% instruction-level bytecode parity between Go BuildFilterX86_64 and C23 cells_seccomp_build!
	hexOut, err := exec.Command(rec.BinaryPath, "--dump-hex").CombinedOutput()
	if err != nil {
		t.Fatalf("cells_seccomp --dump-hex: %v (%s)", err, string(hexOut))
	}
	goInsns, err := BuildFilterX86_64(DefaultHardenedPolicy(NetNone))
	if err != nil {
		t.Fatalf("BuildFilterX86_64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(hexOut)), "\n")
	if len(lines) != len(goInsns) {
		t.Fatalf("C23 filter len %d != Go filter len %d", len(lines), len(goInsns))
	}
	for i, ins := range goInsns {
		want := fmt.Sprintf("%04x:%02x:%02x:%08x", ins.Code, ins.Jt, ins.Jf, ins.K)
		if lines[i] != want {
			t.Fatalf("insn[%d] mismatch: C23=%s vs Go=%s", i, lines[i], want)
		}
	}

	// Execute full C23 forked userns child enforcement & benchmark suite!
	runOut, err := exec.Command(rec.BinaryPath).CombinedOutput()
	if err != nil {
		t.Fatalf("cells_seccomp run failed: %v\n%s", err, string(runOut))
	}
	s := string(runOut)
	if !strings.Contains(s, "SECCOMP_VERIFY_NONE_OK") || !strings.Contains(s, "blocked=20/20") {
		t.Fatalf("missing SECCOMP_VERIFY_NONE_OK blocked=20/20 in output:\n%s", s)
	}
	if !strings.Contains(s, "SECCOMP_VERIFY_HOST_OK") {
		t.Fatalf("missing SECCOMP_VERIFY_HOST_OK in output:\n%s", s)
	}
}
