package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/odvcencio/cells"
)

func main() {
	socketPath := flag.String("socket", "", "Unix socket path for host RPC")
	listen := flag.Bool("listen", false, "Listen on -socket instead of dialing")
	devicePath := flag.String("device", "/dev/virtio-ports/cells.rpc", "Virtio-serial device path when -socket is empty")
	once := flag.Bool("once", true, "Handle one command envelope and exit")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, *socketPath, *listen, *devicePath, *once); err != nil {
		fmt.Fprintf(os.Stderr, "cells-guest-init: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, socketPath string, listen bool, devicePath string, once bool) error {
	if socketPath != "" {
		if listen {
			ln, err := net.Listen("unix", socketPath)
			if err != nil {
				return fmt.Errorf("listen unix %q: %w", socketPath, err)
			}
			defer func() {
				_ = ln.Close()
				_ = os.Remove(socketPath)
			}()
			for {
				conn, err := ln.Accept()
				if err != nil {
					return err
				}
				err = serveConn(ctx, conn)
				_ = conn.Close()
				if err != nil || once {
					return err
				}
			}
		}
		for {
			conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socketPath)
			if err != nil {
				return fmt.Errorf("dial unix %q: %w", socketPath, err)
			}
			err = serveConn(ctx, conn)
			_ = conn.Close()
			if err != nil || once {
				return err
			}
		}
	}

	f, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open device %q: %w", devicePath, err)
	}
	defer f.Close()
	for {
		if err := serveConn(ctx, f); err != nil || once {
			return err
		}
	}
}

func serveConn(ctx context.Context, rw io.ReadWriter) error {
	var env cells.VMExecEnvelope
	if err := json.NewDecoder(rw).Decode(&env); err != nil {
		return fmt.Errorf("decode envelope: %w", err)
	}

	res := executeEnvelope(ctx, env)
	if err := json.NewEncoder(rw).Encode(res); err != nil {
		return fmt.Errorf("encode result: %w", err)
	}
	return nil
}

func executeEnvelope(parent context.Context, env cells.VMExecEnvelope) cells.VMExecResult {
	var name string
	var args []string
	switch {
	case len(env.Argv) > 0:
		name = env.Argv[0]
		args = env.Argv[1:]
	case strings.TrimSpace(env.Command) != "":
		name = "/bin/sh"
		args = []string{"-c", env.Command}
	default:
		return cells.VMExecResult{ExitCode: 2, Reason: "empty command envelope"}
	}

	ctx := parent
	var cancel context.CancelFunc
	if env.TimeoutMS > 0 {
		ctx, cancel = context.WithTimeout(parent, time.Duration(env.TimeoutMS)*time.Millisecond)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, name, args...)
	if strings.TrimSpace(env.Dir) != "" {
		cmd.Dir = env.Dir
	}
	if len(env.Env) > 0 {
		cmd.Env = env.Env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err := cmd.Run()
	durMS := time.Since(start).Milliseconds()

	res := cells.VMExecResult{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: durMS,
	}
	if err == nil {
		return res
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.ExitCode = 124
		res.Reason = "command timed out"
		return res
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		if res.ExitCode < 0 {
			res.ExitCode = 1
		}
		res.Reason = err.Error()
		return res
	}
	res.ExitCode = 1
	res.Reason = err.Error()
	return res
}
