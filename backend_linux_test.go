//go:build linux

package cells

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxLandlockTestSafeRWRejectsSymlink(t *testing.T) {
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "workspace-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if got, ok := safeLandlockRWPath(link); ok {
		t.Fatalf("safeLandlockRWPath(%q) = %q, true; want rejection", link, got)
	}
}

func TestLinuxLandlockTestSetEnvValue(t *testing.T) {
	original := []string{"A=1", "PATH=/bin", "B=2"}
	got := setEnvValue(original, "PATH", "/usr/bin")
	if len(got) != len(original) || got[1] != "PATH=/usr/bin" {
		t.Fatalf("overwrite: got %#v", got)
	}
	if original[1] != "PATH=/bin" {
		t.Fatalf("setEnvValue mutated input: %#v", original)
	}
	got = setEnvValue(got, "C", "3")
	if len(got) != 4 || got[3] != "C=3" {
		t.Fatalf("append: got %#v", got)
	}
}

func TestLinuxLandlockTestAddRuleRejectsSymlink(t *testing.T) {
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := addLandlockPathRule(-1, link, 0, 0, true); err == nil {
		t.Fatal("expected symlink RW path rejection")
	}
}
