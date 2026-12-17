//go:build windows

package cells

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

func availablePlatformBackends(_ VMConfig, _ VZConfig) []Backend {
	return []Backend{windowsJobBackend{}, hostCoWBackend{}}
}

type windowsJobBackend struct{}

func (windowsJobBackend) Name() string { return "windows-job" }

func (windowsJobBackend) Probe(_ context.Context) (Capabilities, error) {
	caps := Capabilities{
		HostOS:           "windows",
		ExecutionOS:      "windows",
		ExecutionArch:    runtime.GOARCH,
		PrivateWorkspace: true,
		CopyOnWrite:      true,
		// PIDLimit stays false: the Job Object below sets only
		// kill-on-job-close, not an active-process (PID) limit.
		Backend:         "windows-job",
		MaxTier:         uint8(TierWorkspace),
		TrustBoundary:   TrustWorkspace,
		MultiTenantSafe: false,
		NetworkIsolation: false,
	}
	if _, err := exec.LookPath("wsl.exe"); err == nil {
		if cmd := exec.Command("wsl.exe", "--status"); cmd.Run() == nil {
			caps.WSL2 = true
		}
	}
	return caps, nil
}

func (b windowsJobBackend) PrepareInstance(ctx context.Context, _ string, _ string, reqTier Tier) (bool, error) {
	caps, err := b.Probe(ctx)
	if err != nil {
		return false, err
	}
	if uint8(reqTier) > caps.MaxTier {
		return false, fmt.Errorf("cells: windows-job supports max tier %d, requested tier %d", caps.MaxTier, reqTier)
	}
	return false, nil
}

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	modKernel32            = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW   = modKernel32.NewProc("CreateJobObjectW")
	procSetInfoJobObject   = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcToJobObj = modKernel32.NewProc("AssignProcessToJobObject")
	procOpenProcess        = modKernel32.NewProc("OpenProcess")
	procCloseHandle        = modKernel32.NewProc("CloseHandle")
)

func (b windowsJobBackend) Execute(ctx context.Context, req backendExecRequest) (Exit, error) {
	if req.Tier > TierWorkspace {
		err := fmt.Errorf("cells: windows-job supports max tier %d, requested tier %d", TierWorkspace, req.Tier)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	if !validNetworkMode(req.Network.Mode) {
		err := fmt.Errorf("cells: windows-job does not support network mode %q", req.Network.Mode)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	workDir := effectiveWorkDir(req.UpperDir, req.WorkspaceRel)
	env := sanitizeCellEnv(req.Command.Env, req.TempDir, req.CacheMounts)
	argv, err := commandArgv(req.Command)
	if err != nil {
		return Exit{Code: 1, Reason: "invalid command"}, err
	}

	jobHandle, _, jobErr := procCreateJobObjectW.Call(0, 0)
	if jobHandle == 0 {
		err := fmt.Errorf("cells: create windows job object: %v", jobErr)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	defer procCloseHandle.Call(jobHandle)
	{
		var info jobObjectExtendedLimitInfo
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
		if ok, _, serr := procSetInfoJobObject.Call(
			jobHandle,
			uintptr(jobObjectExtendedLimitInformation),
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		); ok == 0 {
			err := fmt.Errorf("cells: set windows job object limits: %v", serr)
			return Exit{Code: 1, Reason: err.Error()}, err
		}
	}

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = workDir
	cmd.Env = env
	cmd.Stdin = req.Streams.Stdin
	cmd.Stdout = req.Streams.Stdout
	cmd.Stderr = req.Streams.Stderr

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return Exit{Code: 1, Reason: err.Error(), Duration: time.Since(start)}, err
	}
	failWithoutJob := func(err error) (Exit, error) {
		// Never leave a started process running outside the Job
		// Object that promises kill-on-close cleanup.
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		return Exit{Code: 1, Reason: err.Error(), Duration: time.Since(start)}, err
	}
	if cmd.Process == nil {
		return failWithoutJob(fmt.Errorf("cells: windows job assign: process not started"))
	}
	ph, _, openErr := procOpenProcess.Call(uintptr(processSetQuota|processTerminate), 0, uintptr(cmd.Process.Pid))
	if ph == 0 {
		return failWithoutJob(fmt.Errorf("cells: open process for windows job assignment: %v", openErr))
	}
	if ok, _, assignErr := procAssignProcToJobObj.Call(jobHandle, ph); ok == 0 {
		_, _, _ = procCloseHandle.Call(ph)
		return failWithoutJob(fmt.Errorf("cells: assign process to windows job object: %v", assignErr))
	}
	_, _, _ = procCloseHandle.Call(ph)
	runErr := cmd.Wait()
	return exitFromRunErr(cmd, runErr, time.Since(start), ctx)
}
