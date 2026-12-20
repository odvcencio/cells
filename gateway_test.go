package cells

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEgressGateway_SecurityAndUnixSocket(t *testing.T) {
	var seenAuth, seenNominated string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenNominated = r.Header.Get("X-Client-Secret")
		w.Header().Add("Connection", "X-Upstream-Hop")
		w.Header().Set("X-Upstream-Hop", "drop-me")
		w.Header().Set("X-Keep", "ok")
		_, _ = io.WriteString(w, "hello:"+r.URL.Path)
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewEgressGateway(GatewayConfig{
		Rules: []GatewayRule{{Host: u.Host, Scheme: "http", InjectHeaders: map[string]string{"Connection": "X-Evil"}}},
	}); err == nil {
		t.Fatal("expected error rejecting hop-by-hop injected header")
	}

	gw, err := NewEgressGateway(GatewayConfig{
		MaxBodyBytes: 16,
		Rules: []GatewayRule{{
			Host:          u.Host,
			Scheme:        "http",
			PathPrefixes:  []string{"/api"},
			AllowLoopback: true,
			InjectHeaders: map[string]string{"Authorization": "Bearer injected"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(t.TempDir(), "gw.sock")
	if err := gw.StartUnix(sockPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close(context.Background()) })

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	// Segment boundary: /apievil must be forbidden.
	resp, err := client.Get("http://unix/proxy/" + u.Host + "/apievil")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for /apievil, got %d", resp.StatusCode)
	}

	// Oversized body must return 413 instead of truncating.
	resp, err = client.Post("http://unix/proxy/"+u.Host+"/api/v1", "text/plain", strings.NewReader(strings.Repeat("x", 64)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", resp.StatusCode)
	}

	// Valid request strips caller auth & Connection-nominated header, injects trusted header, strips response hop-by-hop.
	req, _ := http.NewRequest("GET", "http://unix/proxy/"+u.Host+"/api/v1", nil)
	req.Header.Set("Authorization", "Bearer caller-spoof")
	req.Header.Add("Connection", "X-Client-Secret")
	req.Header.Set("X-Client-Secret", "drop-me")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello:/api/v1" {
		t.Fatalf("unexpected response %d %q", resp.StatusCode, body)
	}
	if seenAuth != "Bearer injected" {
		t.Fatalf("expected injected auth, got %q", seenAuth)
	}
	if seenNominated != "" {
		t.Fatalf("expected Connection-nominated header stripped, got %q", seenNominated)
	}
	if resp.Header.Get("X-Upstream-Hop") != "" || resp.Header.Get("X-Keep") != "ok" {
		t.Fatalf("unexpected response headers: %+v", resp.Header)
	}
}
