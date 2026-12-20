package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/odvcencio/cells"
)

func TestServeConn_SuccessAndStderr(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	done := make(chan error, 1)
	go func() {
		done <- serveConn(context.Background(), server)
	}()

	env := cells.VMExecEnvelope{
		Command: "printf 'hello-out'; printf 'hello-err' >&2",
		Dir:     t.TempDir(),
	}
	if err := json.NewEncoder(client).Encode(env); err != nil {
		t.Fatal(err)
	}
	var res cells.VMExecResult
	if err := json.NewDecoder(client).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serveConn error: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "hello-out" || res.Stderr != "hello-err" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestServeConn_NonZeroExitCode(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	done := make(chan error, 1)
	go func() {
		done <- serveConn(context.Background(), server)
	}()

	env := cells.VMExecEnvelope{
		Argv: []string{"/bin/sh", "-c", "exit 7"},
	}
	if err := json.NewEncoder(client).Encode(env); err != nil {
		t.Fatal(err)
	}
	var res cells.VMExecResult
	if err := json.NewDecoder(client).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serveConn error: %v", err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("exit code = %d, want 7 (res=%+v)", res.ExitCode, res)
	}
}

func TestServeConn_TimeoutAndUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "rpc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			done <- aerr
			return
		}
		defer conn.Close()
		done <- serveConn(context.Background(), conn)
	}()

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := json.NewEncoder(conn).Encode(cells.VMExecEnvelope{
		Command:   "sleep 5",
		TimeoutMS: 80,
	}); err != nil {
		t.Fatal(err)
	}
	var res cells.VMExecResult
	if err := json.NewDecoder(bytes.NewBuffer(readAll(t, conn))).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serveConn error: %v", err)
	}
	if res.ExitCode != 124 || !strings.Contains(res.Reason, "timed out") {
		t.Fatalf("expected timeout result, got %+v", res)
	}
}

func readAll(t *testing.T, c net.Conn) []byte {
	t.Helper()
	var buf bytes.Buffer
	_, err := buf.ReadFrom(c)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return buf.Bytes()
}
