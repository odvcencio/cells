package cells

import (
	"fmt"
	"path/filepath"
	"strings"
)

func buildSeatbeltProfile(upperDir, tempDir string, caches []resolvedCacheMount, netMode string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	if strings.ToLower(strings.TrimSpace(netMode)) != "host" {
		b.WriteString("(deny network*)\n")
	}
	b.WriteString("(deny file-write*)\n")
	b.WriteString("(allow file-write* (literal \"/dev/null\"))\n")
	writeSubpaths := []string{upperDir, tempDir}
	for _, cm := range caches {
		if cm.HostDir != "" && cm.Mode != CacheReadOnly {
			writeSubpaths = append(writeSubpaths, cm.HostDir)
		}
	}
	for _, p := range writeSubpaths {
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		fmt.Fprintf(&b, "(allow file-write* (subpath %q))\n", clean)
	}
	return b.String()
}
