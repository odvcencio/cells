package cells

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostCoWReportsNoNetworkIsolation(t *testing.T) {
	caps, err := (hostCoWBackend{}).Probe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if caps.NetworkIsolation {
		t.Fatal("host-cow must not claim network isolation")
	}
	// network=none remains accepted for existing development workflows;
	// this backend's capability report still makes no isolation promise.
	if !validNetworkMode("none") {
		t.Fatal("host-cow should continue accepting network=none")
	}
}

func TestBuildSeatbeltProfile(t *testing.T) {
	caches := []resolvedCacheMount{
		{Name: "ro", HostDir: "/var/cache/ro", Mode: CacheReadOnly},
		{Name: "rw", HostDir: "/var/cache/rw", Mode: CacheShared},
	}

	prof := buildSeatbeltProfile("/ws/upper", "/ws/tmp", caches, "none")
	for _, want := range []string{
		"(deny network*)",
		"(deny file-write*)",
		`(literal "/dev/null")`,
		`(subpath "/ws/upper")`,
		`(subpath "/ws/tmp")`,
		`(subpath "/var/cache/rw")`,
	} {
		if !strings.Contains(prof, want) {
			t.Fatalf("profile missing %q:\n%s", want, prof)
		}
	}
	for _, forbid := range []string{"/private/tmp", `"/tmp"`, "/var/cache/ro"} {
		if strings.Contains(prof, forbid) {
			t.Fatalf("profile must not grant write access to %s:\n%s", forbid, prof)
		}
	}

	hostProf := buildSeatbeltProfile("/ws/upper", "/ws/tmp", nil, "host")
	if strings.Contains(hostProf, "(deny network*)") {
		t.Fatalf("host network profile should not deny network:\n%s", hostProf)
	}
}

func TestHostCoWExecuteFailClosed(t *testing.T) {
	ws := t.TempDir()
	b := hostCoWBackend{}

	if _, err := b.Execute(t.Context(), backendExecRequest{
		UpperDir: ws,
		Tier:     TierHardened,
		Command:  Command{Command: "true"},
	}); err == nil {
		t.Fatal("expected hostCoWBackend.Execute to fail closed for TierHardened")
	}

	if _, err := b.Execute(t.Context(), backendExecRequest{
		UpperDir: ws,
		Tier:     TierWorkspace,
		Network:  NetworkPolicy{Mode: "allowlist"},
		Command:  Command{Command: "true"},
	}); err == nil {
		t.Fatal("expected hostCoWBackend.Execute to fail closed for unsupported network mode")
	}
}

func TestEffectiveWorkDirAndSanitizeCellEnv(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "root")
	sub := filepath.Join(root, "sub")
	outside := filepath.Join(tmp, "outside")
	for _, d := range []string{root, sub, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	resolvedRoot, _ := filepath.EvalSymlinks(root)
	resolvedSub, _ := filepath.EvalSymlinks(sub)

	if err := os.Symlink(root, filepath.Join(tmp, "root-alias")); err != nil {
		t.Fatal(err)
	}
	if got := effectiveWorkDir(filepath.Join(tmp, "root-alias"), "."); got != resolvedRoot {
		t.Fatalf("effectiveWorkDir(root alias) = %q, want canonical root %q", got, resolvedRoot)
	}
	if got := effectiveWorkDir(root, "sub"); got != resolvedSub {
		t.Fatalf("effectiveWorkDir(sub) = %q, want %q", got, resolvedSub)
	}
	for _, bad := range []string{"../outside", "/etc", "escape"} {
		if got := effectiveWorkDir(root, bad); got != root && got != resolvedRoot {
			t.Fatalf("effectiveWorkDir(%q) = %q, want root %q", bad, got, root)
		}
	}

	cellTmp := filepath.Join(tmp, "celltmp")
	env := sanitizeCellEnv(map[string]string{
		"_cells_internal": "smuggled",
		"_CELLS_TOKEN":    "smuggled",
		"TMPDIR":          "/tmp/hijack",
		"GOTMPDIR":        "/tmp/hijack",
		"BAD=KEY":         "ignored",
		"CUSTOM":          "ok",
	}, cellTmp, nil)

	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}
	if _, exists := envMap["_cells_internal"]; exists {
		t.Fatal("expected lowercase _cells_ variable to be filtered")
	}
	if _, exists := envMap["_CELLS_TOKEN"]; exists {
		t.Fatal("expected uppercase _CELLS_ variable to be filtered")
	}
	if envMap["TMPDIR"] != cellTmp || envMap["GOTMPDIR"] != cellTmp {
		t.Fatalf("expected cellTmp preserved: TMPDIR=%q GOTMPDIR=%q", envMap["TMPDIR"], envMap["GOTMPDIR"])
	}
	if envMap["CUSTOM"] != "ok" {
		t.Fatalf("expected CUSTOM=ok, got %q", envMap["CUSTOM"])
	}
}
