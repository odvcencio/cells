//go:build linux && amd64

package dataplane

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

var (
	buildMu    sync.Mutex
	cachedBins Binaries
	cachedKey  string
)

// Supported reports whether the native C23 Linux x86-64 data plane is enabled
// and its static binaries are available (or compilable via `ftlc`).
func Supported() bool {
	_, ok := EnsureBinaries()
	return ok
}

// EnsureBinaries resolves or builds the content-addressed C23 data-plane binaries.
// Setting CELLS_DATAPLANE_OFF=1 disables the C23 data plane dynamically.
func EnsureBinaries() (Binaries, bool) {
	if strings.TrimSpace(os.Getenv("CELLS_DATAPLANE_OFF")) == "1" {
		return Binaries{}, false
	}
	if explicit := strings.TrimSpace(os.Getenv("CELLS_DATAPLANE_DIR")); explicit != "" {
		bins := binariesInDir(explicit)
		if binsValid(bins) {
			return bins, true
		}
	}

	digest := SourceDigest()
	buildMu.Lock()
	defer buildMu.Unlock()
	if cachedKey == digest && binsValid(cachedBins) {
		return cachedBins, true
	}

	baseCache, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(baseCache) == "" {
		baseCache = os.TempDir()
	}
	targetDir := filepath.Join(baseCache, "cells", "dataplane", "v1-"+digest)
	bins := binariesInDir(targetDir)
	if binsValid(bins) {
		cachedKey = digest
		cachedBins = bins
		return bins, true
	}

	ftlc, ok := FindFTLC()
	if !ok {
		return Binaries{}, false
	}
	built, err := CompileAll(ftlc, targetDir)
	if err != nil || !binsValid(built) {
		return Binaries{}, false
	}
	cachedKey = digest
	cachedBins = built
	return built, true
}

func binariesInDir(dir string) Binaries {
	return Binaries{
		Dir:       dir,
		Shim:      filepath.Join(dir, "cells-shim"),
		Zygote:    filepath.Join(dir, "cells-zygote"),
		CellMount: filepath.Join(dir, "cells-cellmount"),
		GuestInit: filepath.Join(dir, "cells-guest-init"),
	}
}

func binsValid(b Binaries) bool {
	return isExecFile(b.Shim) && isExecFile(b.Zygote)
}

// Zygote manages an ephemeral Pdeathsig(SIGKILL)-bound `cells-zygote` child
// over a dedicated AF_UNIX SOCK_SEQPACKET socketpair, multiplexing concurrent
// isolated Cell spawns across goroutines.
type Zygote struct {
	cmd    *exec.Cmd
	sockFD int

	sendMu sync.Mutex
	pendMu sync.Mutex
	pend   map[uint64]chan ExecResponse
	seq    atomic.Uint64

	doneCh   chan struct{}
	closeOne sync.Once
	closeErr error
}

// StartZygote launches an ephemeral `cells-zygote` process bound to the current
// process via PR_SET_PDEATHSIG(SIGKILL) over an AF_UNIX SOCK_SEQPACKET pair.
func StartZygote(zygoteBin string) (*Zygote, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("dataplane: socketpair: %w", err)
	}
	parentFD, childFD := fds[0], fds[1]
	childFile := os.NewFile(uintptr(childFD), "zygote-child-sock")

	cmd := exec.Command(zygoteBin, "--fd", "3")
	cmd.ExtraFiles = []*os.File{childFile} // mapped to fd 3 in child
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		_ = childFile.Close()
		_ = syscall.Close(parentFD)
		return nil, fmt.Errorf("dataplane: start cells-zygote: %w", err)
	}
	_ = childFile.Close()

	z := &Zygote{
		cmd:    cmd,
		sockFD: parentFD,
		pend:   make(map[uint64]chan ExecResponse),
		doneCh: make(chan struct{}),
	}
	go z.readLoop()
	return z, nil
}

func (z *Zygote) readLoop() {
	defer close(z.doneCh)
	var buf [RespWireLen]byte
	for {
		n, _, err := syscall.Recvfrom(z.sockFD, buf[:], 0)
		if errorsIsEINTR(err) {
			continue
		}
		if err != nil || n == 0 {
			break
		}
		resp, derr := DecodeExecResponse(buf[:n])
		if derr != nil {
			continue
		}
		z.pendMu.Lock()
		ch, ok := z.pend[resp.ReqID]
		if ok {
			delete(z.pend, resp.ReqID)
		}
		z.pendMu.Unlock()
		if ok {
			ch <- resp
		}
	}
	z.pendMu.Lock()
	for id, ch := range z.pend {
		delete(z.pend, id)
		close(ch)
	}
	z.pendMu.Unlock()
}

// Alive reports whether the underlying cells-zygote process is still connected.
func (z *Zygote) Alive() bool {
	if z == nil {
		return false
	}
	select {
	case <-z.doneCh:
		return false
	default:
		return true
	}
}

// Exec clones and runs one isolated Cell child via cells-zygote, forwarding
// optional stdio streams via SCM_RIGHTS and honoring ctx cancellation via SIGKILL.
func (z *Zygote) Exec(ctx context.Context, req ExecRequest, stdin io.Reader, stdout, stderr io.Writer) (ExecResponse, error) {
	if err := ctx.Err(); err != nil {
		return ExecResponse{ExitCode: 1}, err
	}
	reqID := z.seq.Add(1)
	req.ReqID = reqID
	req.StdioDevNull = true

	var (
		passFDs   []int
		closeWork []func()
		copyWG    sync.WaitGroup
		mask      uint16
	)
	cleanupPipes := func() {
		for _, fn := range closeWork {
			fn()
		}
	}

	if stdin != nil {
		pr, pw, err := os.Pipe()
		if err != nil {
			return ExecResponse{ExitCode: 1}, err
		}
		mask |= 1
		passFDs = append(passFDs, int(pr.Fd()))
		closeWork = append(closeWork, func() { _ = pr.Close() })
		copyWG.Add(1)
		go func() {
			defer copyWG.Done()
			_, _ = io.Copy(pw, stdin)
			_ = pw.Close()
		}()
	}
	if stdout != nil {
		pr, pw, err := os.Pipe()
		if err != nil {
			cleanupPipes()
			return ExecResponse{ExitCode: 1}, err
		}
		mask |= 2
		passFDs = append(passFDs, int(pw.Fd()))
		closeWork = append(closeWork, func() { _ = pw.Close() })
		copyWG.Add(1)
		go func() {
			defer copyWG.Done()
			_, _ = io.Copy(stdout, pr)
			_ = pr.Close()
		}()
	}
	if stderr != nil {
		pr, pw, err := os.Pipe()
		if err != nil {
			cleanupPipes()
			return ExecResponse{ExitCode: 1}, err
		}
		mask |= 4
		passFDs = append(passFDs, int(pw.Fd()))
		closeWork = append(closeWork, func() { _ = pw.Close() })
		copyWG.Add(1)
		go func() {
			defer copyWG.Done()
			_, _ = io.Copy(stderr, pr)
			_ = pr.Close()
		}()
	}
	req.StdioMask = mask

	wire, err := EncodeExecRequest(req)
	if err != nil {
		cleanupPipes()
		return ExecResponse{ExitCode: 1}, err
	}

	respCh := make(chan ExecResponse, 1)
	z.pendMu.Lock()
	select {
	case <-z.doneCh:
		z.pendMu.Unlock()
		cleanupPipes()
		return ExecResponse{ExitCode: 1}, fmt.Errorf("dataplane: zygote closed")
	default:
		z.pend[reqID] = respCh
	}
	z.pendMu.Unlock()

	var oob []byte
	if len(passFDs) > 0 {
		oob = syscall.UnixRights(passFDs...)
	}
	z.sendMu.Lock()
	var sendErr error
	for {
		_, sendErr = syscall.SendmsgN(z.sockFD, wire, oob, nil, syscall.MSG_NOSIGNAL)
		if !errorsIsEINTR(sendErr) {
			break
		}
	}
	z.sendMu.Unlock()
	// Close child ends in parent immediately so pipe EOF triggers when child exits!
	cleanupPipes()

	if sendErr != nil {
		z.pendMu.Lock()
		delete(z.pend, reqID)
		z.pendMu.Unlock()
		copyWG.Wait()
		return ExecResponse{ExitCode: 1}, fmt.Errorf("dataplane: zygote sendmsg: %w", sendErr)
	}

	var (
		resp ExecResponse
		ok   bool
	)
	select {
	case resp, ok = <-respCh:
		copyWG.Wait()
		if !ok {
			return ExecResponse{ExitCode: 1}, fmt.Errorf("dataplane: zygote connection lost")
		}
		return resp, nil
	case <-ctx.Done():
		cancelPkt := EncodeCancelPacket(reqID)
		z.sendMu.Lock()
		_, _ = syscall.SendmsgN(z.sockFD, cancelPkt, nil, nil, syscall.MSG_NOSIGNAL)
		z.sendMu.Unlock()
		// Wait for zygote to reap the SIGKILLed child namespace cleanly.
		resp, ok = <-respCh
		copyWG.Wait()
		if !ok {
			return ExecResponse{ExitCode: 137, TermSignal: int(syscall.SIGKILL)}, ctx.Err()
		}
		return resp, ctx.Err()
	}
}

// Close shuts down the control socket and reaps the ephemeral cells-zygote child.
func (z *Zygote) Close() error {
	if z == nil {
		return nil
	}
	z.closeOne.Do(func() {
		_ = syscall.Shutdown(z.sockFD, syscall.SHUT_RDWR)
		_ = syscall.Close(z.sockFD)
		<-z.doneCh
		z.closeErr = z.cmd.Wait()
	})
	return z.closeErr
}

// RunShim executes one isolated Cell via the direct one-shot static C23 `cells-shim`.
func RunShim(ctx context.Context, shimBin string, req ExecRequest, stdin io.Reader, stdout, stderr io.Writer) (ExecResponse, error) {
	req.StdioDevNull = false
	wire, err := EncodeExecRequest(req)
	if err != nil {
		return ExecResponse{ExitCode: 1}, err
	}
	reqR, reqW, err := os.Pipe()
	if err != nil {
		return ExecResponse{ExitCode: 1}, err
	}
	rspR, rspW, err := os.Pipe()
	if err != nil {
		_ = reqR.Close()
		_ = reqW.Close()
		return ExecResponse{ExitCode: 1}, err
	}

	if _, werr := reqW.Write(wire); werr != nil {
		_ = reqR.Close()
		_ = reqW.Close()
		_ = rspR.Close()
		_ = rspW.Close()
		return ExecResponse{ExitCode: 1}, werr
	}
	_ = reqW.Close()

	cmd := exec.CommandContext(ctx, shimBin, "--req-fd", "3", "--resp-fd", "4")
	cmd.ExtraFiles = []*os.File{reqR, rspW}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}

	startErr := cmd.Start()
	_ = reqR.Close()
	_ = rspW.Close()
	if startErr != nil {
		_ = rspR.Close()
		return ExecResponse{ExitCode: 1}, startErr
	}

	rawResp, rerr := io.ReadAll(rspR)
	_ = rspR.Close()
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ExecResponse{ExitCode: 137, TermSignal: int(syscall.SIGKILL)}, ctx.Err()
	}
	if rerr != nil || len(rawResp) < RespWireLen {
		if waitErr != nil {
			return ExecResponse{ExitCode: 1}, waitErr
		}
		return ExecResponse{ExitCode: 1}, fmt.Errorf("dataplane: short cells-shim response")
	}
	return DecodeExecResponse(rawResp)
}

// MountCellZeroCopy mounts an uncompressed 4096-aligned CELLBIN\x01 `.cell` image
// read-only at mountDir via `cells-cellmount` (`0` unpacked disk bytes) and returns
// an unmount closure.
func MountCellZeroCopy(cellMountBin, cellPath, mountDir string) (unmount func() error, err error) {
	if err := os.MkdirAll(mountDir, 0o755); err != nil {
		return nil, err
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(cellMountBin, cellPath, mountDir, "--ready-fd", "3")
	cmd.ExtraFiles = []*os.File{readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		_ = readyR.Close()
		_ = readyW.Close()
		return nil, err
	}
	_ = readyW.Close()
	buf := make([]byte, 8)
	n, _ := readyR.Read(buf)
	_ = readyR.Close()
	if string(buf[:n]) != "OK\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("dataplane: cells-cellmount failed to mount %s", cellPath)
	}
	var once sync.Once
	return func() error {
		var uerr error
		once.Do(func() {
			uerr = exec.Command("fusermount3", "-uz", mountDir).Run()
			if uerr != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})
		return uerr
	}, nil
}

func errorsIsEINTR(err error) bool {
	return err == syscall.EINTR
}
