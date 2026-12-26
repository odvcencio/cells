//go:build !unix

package cap9p

import (
	"context"
	"errors"
)

// ServerSession manages a running C23 cap9p synthetic capability server process.
type ServerSession struct {
	Client *Client
}

// StartServer fails closed on non-Unix hosts lacking AF_UNIX socketpair support.
func StartServer(_ context.Context, _, _ string) (*ServerSession, error) {
	return nil, errors.New("cap9p: AF_UNIX capability server unsupported on non-Unix host")
}

// Close closes the session.
func (s *ServerSession) Close() error { return nil }
