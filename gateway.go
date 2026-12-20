package cells

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultGatewayTimeout      = 60 * time.Second
	defaultGatewayMaxBodyBytes = 16 << 20
)

// GatewayRule allowlists one upstream host and headers injected outside the Cell boundary.
type GatewayRule struct {
	Host          string
	Scheme        string
	PathPrefixes  []string
	InjectHeaders map[string]string
	AllowLoopback bool
}

// GatewayConfig configures a local credential-injecting EgressGateway.
type GatewayConfig struct {
	Rules        []GatewayRule
	Timeout      time.Duration
	MaxBodyBytes int64
}

// EgressGateway is a zero-dependency loopback/Unix-socket proxy that enforces host
// and path-segment allowlists and injects credentials outside the Cell sandbox.
type EgressGateway struct {
	mu           sync.RWMutex
	rules        map[string]GatewayRule
	timeout      time.Duration
	maxBodyBytes int64
	listener     net.Listener
	socketPath   string
	server       *http.Server
	baseURL      string
	client       *http.Client
	closed       bool
}

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"proxy-connection":    true,
}

var callerStripHeaders = []string{
	"Authorization",
	"PRIVATE-TOKEN",
	"Cookie",
	"Proxy-Authorization",
	"X-Api-Key",
}

var gatewayCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

// NewEgressGateway validates cfg and returns an EgressGateway ready for Start or StartUnix.
func NewEgressGateway(cfg GatewayConfig) (*EgressGateway, error) {
	if len(cfg.Rules) == 0 {
		return nil, errors.New("cells gateway: at least one rule is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultGatewayTimeout
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultGatewayMaxBodyBytes
	}

	rules := make(map[string]GatewayRule, len(cfg.Rules))
	for _, r := range cfg.Rules {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" || strings.ContainsAny(host, "/\\ \t\r\n") {
			return nil, fmt.Errorf("cells gateway: invalid rule host %q", r.Host)
		}
		scheme := strings.ToLower(strings.TrimSpace(r.Scheme))
		if scheme == "" {
			scheme = "https"
		}
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("cells gateway: unsupported scheme %q for host %q", r.Scheme, r.Host)
		}
		headers := make(map[string]string, len(r.InjectHeaders))
		for k, v := range r.InjectHeaders {
			name := strings.TrimSpace(k)
			if name == "" || strings.ContainsAny(name, " \t\r\n:") || hopByHopHeaders[strings.ToLower(name)] {
				return nil, fmt.Errorf("cells gateway: invalid injected header %q", k)
			}
			if strings.ContainsAny(v, "\r\n") {
				return nil, fmt.Errorf("cells gateway: invalid value for injected header %q", k)
			}
			headers[name] = v
		}
		prefixes := make([]string, 0, len(r.PathPrefixes))
		for _, p := range r.PathPrefixes {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			prefixes = append(prefixes, p)
		}
		rules[host] = GatewayRule{
			Host:          host,
			Scheme:        scheme,
			PathPrefixes:  prefixes,
			InjectHeaders: headers,
			AllowLoopback: r.AllowLoopback,
		}
	}

	gw := &EgressGateway{
		rules:        rules,
		timeout:      timeout,
		maxBodyBytes: maxBody,
	}
	gw.client = gw.newClient()
	return gw, nil
}

func (g *EgressGateway) newClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("cells gateway: invalid dial addr %q: %w", addr, err)
			}
			allowLoopback := g.hostAllowsLoopback(addr)
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("cells gateway: resolve %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("cells gateway: no addresses for %q", host)
			}
			for _, ipAddr := range ips {
				if err := validateGatewayIP(ipAddr.IP, allowLoopback); err != nil {
					return nil, fmt.Errorf("cells gateway: denied upstream %q: %w", host, err)
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   g.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("cells gateway: stopped after 10 redirects")
			}
			prev := via[len(via)-1].URL
			if prev.Scheme == "https" && req.URL.Scheme == "http" {
				return errors.New("cells gateway: blocked HTTPS-to-HTTP downgrade redirect")
			}
			if !strings.EqualFold(prev.Host, req.URL.Host) {
				for _, h := range callerStripHeaders {
					req.Header.Del(h)
				}
			}
			return nil
		},
	}
}

func (g *EgressGateway) hostAllowsLoopback(addr string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if r, ok := g.rules[strings.ToLower(addr)]; ok {
		return r.AllowLoopback
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if r, ok := g.rules[strings.ToLower(host)]; ok {
			return r.AllowLoopback
		}
	}
	return false
}

func validateGatewayIP(ip net.IP, allowLoopback bool) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errors.New("invalid IP")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return errors.New("loopback address denied")
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || gatewayCGNATPrefix.Contains(addr) {
		return fmt.Errorf("non-public IP %s denied", addr)
	}
	return nil
}

// Start binds the gateway on 127.0.0.1:0.
func (g *EgressGateway) Start() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("cells gateway: closed")
	}
	if g.listener != nil {
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("cells gateway: listen loopback: %w", err)
	}
	g.listener = ln
	g.baseURL = "http://" + ln.Addr().String()
	g.server = &http.Server{Handler: http.HandlerFunc(g.serveHTTP), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = g.server.Serve(ln) }()
	return nil
}

// StartUnix binds the gateway on a mode-0600 Unix domain socket for CLONE_NEWNET cells.
func (g *EgressGateway) StartUnix(socketPath string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("cells gateway: closed")
	}
	if g.listener != nil {
		return nil
	}
	clean := filepath.Clean(socketPath)
	_ = os.Remove(clean)
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return fmt.Errorf("cells gateway: mkdir socket dir: %w", err)
	}
	ln, err := net.Listen("unix", clean)
	if err != nil {
		return fmt.Errorf("cells gateway: listen unix %q: %w", clean, err)
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(clean)
		return fmt.Errorf("cells gateway: chmod unix socket: %w", err)
	}
	g.listener = ln
	g.socketPath = clean
	g.baseURL = "http://unix"
	g.server = &http.Server{Handler: http.HandlerFunc(g.serveHTTP), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = g.server.Serve(ln) }()
	return nil
}

// URL returns the loopback base URL when started with Start.
func (g *EgressGateway) URL() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.baseURL
}

// SocketPath returns the Unix socket path when started with StartUnix.
func (g *EgressGateway) SocketPath() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.socketPath
}

// Close stops the gateway and removes any Unix socket it created.
func (g *EgressGateway) Close(ctx context.Context) error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	srv := g.server
	sock := g.socketPath
	g.mu.Unlock()
	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	if sock != "" {
		_ = os.Remove(sock)
	}
	return err
}

func (g *EgressGateway) matchRule(host, reqPath string) (GatewayRule, bool) {
	g.mu.RLock()
	rule, ok := g.rules[strings.ToLower(strings.TrimSpace(host))]
	g.mu.RUnlock()
	if !ok {
		return GatewayRule{}, false
	}
	if len(rule.PathPrefixes) == 0 {
		return rule, true
	}
	for _, prefix := range rule.PathPrefixes {
		if strings.HasSuffix(prefix, "/") {
			if strings.HasPrefix(reqPath, prefix) {
				return rule, true
			}
		} else if reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/") {
			return rule, true
		}
	}
	return GatewayRule{}, false
}

func nominatedConnectionHeaders(h http.Header) map[string]bool {
	nominated := make(map[string]bool)
	for _, val := range h.Values("Connection") {
		for _, tok := range strings.Split(val, ",") {
			if name := strings.ToLower(strings.TrimSpace(tok)); name != "" {
				nominated[name] = true
			}
		}
	}
	return nominated
}

func (g *EgressGateway) serveHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/proxy/")
	if !ok || rest == "" {
		http.Error(w, "forbidden: missing gateway target host", http.StatusForbidden)
		return
	}
	host, upstreamPath, hasSlash := strings.Cut(rest, "/")
	if hasSlash {
		upstreamPath = "/" + upstreamPath
	} else {
		upstreamPath = "/"
	}
	rule, allowed := g.matchRule(host, upstreamPath)
	if !allowed {
		http.Error(w, "forbidden: upstream host or path not allowlisted", http.StatusForbidden)
		return
	}

	var body io.Reader
	if r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, g.maxBodyBytes)
		buf, rerr := io.ReadAll(limited)
		if rerr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(rerr, &maxErr) {
				http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "bad request body", http.StatusBadRequest)
			return
		}
		if len(buf) > 0 {
			body = strings.NewReader(string(buf))
		}
	}

	targetURL := &url.URL{
		Scheme:   rule.Scheme,
		Host:     rule.Host,
		Path:     upstreamPath,
		RawQuery: r.URL.RawQuery,
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), body)
	if err != nil {
		http.Error(w, "bad gateway request", http.StatusBadRequest)
		return
	}
	nominated := nominatedConnectionHeaders(r.Header)
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] || nominated[lk] {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	for _, h := range callerStripHeaders {
		outReq.Header.Del(h)
	}
	outReq.Host = rule.Host
	for k, v := range rule.InjectHeaders {
		outReq.Header.Set(k, v)
	}

	resp, err := g.client.Do(outReq)
	if err != nil {
		if strings.Contains(err.Error(), "denied") || strings.Contains(err.Error(), "downgrade") {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "upstream gateway error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respNominated := nominatedConnectionHeaders(resp.Header)
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] || respNominated[lk] {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
