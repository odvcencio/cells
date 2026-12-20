//go:build linux

package cells

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestExecOverVsock_StreamsStdoutStderrAndExit(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "vsock.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			serverErr <- aerr
			return
		}
		defer conn.Close()
		var env VMExecEnvelope
		if derr := json.NewDecoder(conn).Decode(&env); derr != nil {
			serverErr <- derr
			return
		}
		if env.WorkspaceTag != "workspace" || env.Command != "echo ok" {
			serverErr <- json.NewEncoder(conn).Encode(VMExecResult{ExitCode: 99, Reason: "bad envelope"})
			return
		}
		serverErr <- json.NewEncoder(conn).Encode(VMExecResult{
			ExitCode:   0,
			Reason:     "completed",
			Stdout:     "guest-stdout\n",
			Stderr:     "guest-stderr\n",
			DurationMS: 42,
			PeakMemory: 4096,
		})
	}()

	var outBuf, errBuf bytes.Buffer
	spec := VMRunSpec{
		VsockSocket: sock,
		BootTimeout: 2 * time.Second,
		NetworkMode: "none",
		Command:     Command{Command: "echo ok"},
		Streams:     Streams{Stdout: &outBuf, Stderr: &errBuf},
	}
	vmDone := make(chan error, 1)
	exit, err := execOverVsock(context.Background(), spec, vmDone)
	if err != nil {
		t.Fatalf("execOverVsock error: %v", err)
	}
	if serr := <-serverErr; serr != nil {
		t.Fatalf("mock guest error: %v", serr)
	}
	if exit.Code != 0 || exit.Reason != "completed" || exit.Duration != 42*time.Millisecond || exit.PeakMemory != 4096 {
		t.Fatalf("unexpected exit: %+v", exit)
	}
	if outBuf.String() != "guest-stdout\n" || errBuf.String() != "guest-stderr\n" {
		t.Fatalf("streams mismatch: stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
}
