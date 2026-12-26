//go:build unix

package cap9p

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
)

// ServerSession manages a running C23 cap9p synthetic capability server process
// connected over an AF_UNIX socketpair.
type ServerSession struct {
	Client *Client
	cmd    *exec.Cmd
	conn   net.Conn
}

// StartServer spawns the ftlc-compiled cap9p binary serving cellPath over an
// AF_UNIX socketpair and mounts the root capability directory on Client fid 0.
func StartServer(ctx context.Context, cap9pBinPath, cellPath string) (*ServerSession, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("cap9p: socketpair: %w", err)
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])

	srvFile := os.NewFile(uintptr(fds[0]), "cap9p-srv")
	cliFile := os.NewFile(uintptr(fds[1]), "cap9p-cli")

	conn, err := net.FileConn(cliFile)
	_ = cliFile.Close()
	if err != nil {
		_ = srvFile.Close()
		return nil, fmt.Errorf("cap9p: FileConn: %w", err)
	}

	// ExtraFiles[0] becomes fd 3 in the child process.
	cmd := exec.CommandContext(ctx, cap9pBinPath, "--serve-fd", "3", cellPath)
	cmd.ExtraFiles = []*os.File{srvFile}
	if err := cmd.Start(); err != nil {
		_ = srvFile.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("cap9p: start server %s: %w", cap9pBinPath, err)
	}
	_ = srvFile.Close()

	cli := NewClient(conn)
	if _, err := cli.Mount(DefaultMsize); err != nil {
		_ = conn.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("cap9p: mount 9P2000.L capability root: %w", err)
	}
	return &ServerSession{
		Client: cli,
		cmd:    cmd,
		conn:   conn,
	}, nil
}

// Close shuts down the client socket and reaps the cap9p server process.
func (s *ServerSession) Close() error {
	_ = s.conn.Close()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Wait()
	}
	return nil
}
