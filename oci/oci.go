// Package oci implements a zero-dependency bidirectional OCI Image Layout bridge
// between standard OCI tar/tar+gzip layers and sealed .cell images.
package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/odvcencio/cells/format"
)

const (
	MediaTypeCellBin       = "application/vnd.m31.cell.v1+bin"
	MediaTypeOCIManifest   = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeOCIConfig     = "application/vnd.oci.image.config.v1+json"
	MediaTypeOCILayerTar   = "application/vnd.oci.image.layer.v1.tar"
	MediaTypeOCILayerTarGz = "application/vnd.oci.image.layer.v1.tar+gzip"
)

type ociLayoutMarker struct {
	ImageLayoutVersion string `json:"imageLayoutVersion"`
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *ociPlatform      `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ociPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

type ociIndex struct {
	SchemaVersion int          `json:"schemaVersion"`
	Manifests     []descriptor `json:"manifests"`
}

type ociImageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

type ociImageConfig struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	RootFS       struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// ExportLayout writes a verified .cell file into an OCI Image Layout directory.
func ExportLayout(cellPath, layoutDir string) (string, error) {
	art, err := format.Verify(cellPath, format.VerifyOptions{})
	if err != nil {
		return "", fmt.Errorf("oci: verify cell: %w", err)
	}
	cellBytes, err := os.ReadFile(cellPath)
	if err != nil {
		return "", fmt.Errorf("oci: read cell: %w", err)
	}

	blobRoot := filepath.Join(layoutDir, "blobs", "sha256")
	if err := os.MkdirAll(blobRoot, 0o755); err != nil {
		return "", fmt.Errorf("oci: create layout dir: %w", err)
	}

	cellDesc, err := writeBlob(blobRoot, MediaTypeCellBin, cellBytes)
	if err != nil {
		return "", err
	}

	cfg := ociImageConfig{
		Architecture: art.Manifest.GOARCH,
		OS:           art.Manifest.GOOS,
	}
	cfg.RootFS.Type = "layers"
	cfg.RootFS.DiffIDs = []string{cellDesc.Digest}
	cfgBytes, _ := json.Marshal(cfg)
	cfgDesc, err := writeBlob(blobRoot, MediaTypeOCIConfig, cfgBytes)
	if err != nil {
		return "", err
	}

	manifest := ociImageManifest{
		SchemaVersion: 2,
		MediaType:     MediaTypeOCIManifest,
		Config:        cfgDesc,
		Layers:        []descriptor{cellDesc},
	}
	manifestBytes, _ := json.Marshal(manifest)
	manifestDesc, err := writeBlob(blobRoot, MediaTypeOCIManifest, manifestBytes)
	if err != nil {
		return "", err
	}
	manifestDesc.Annotations = map[string]string{
		"org.opencontainers.image.ref.name": art.Manifest.Name,
	}
	if art.Manifest.GOOS != "" || art.Manifest.GOARCH != "" {
		manifestDesc.Platform = &ociPlatform{
			OS:           art.Manifest.GOOS,
			Architecture: art.Manifest.GOARCH,
		}
	}

	idx := ociIndex{
		SchemaVersion: 2,
		Manifests:     []descriptor{manifestDesc},
	}
	idxBytes, _ := json.MarshalIndent(idx, "", "  ")
	if err := os.WriteFile(filepath.Join(layoutDir, "index.json"), idxBytes, 0o644); err != nil {
		return "", err
	}
	markerBytes, _ := json.Marshal(ociLayoutMarker{ImageLayoutVersion: "1.0.0"})
	if err := os.WriteFile(filepath.Join(layoutDir, "oci-layout"), markerBytes, 0o644); err != nil {
		return "", err
	}
	return manifestDesc.Digest, nil
}

// ImportLayout converts an OCI Image Layout (native .cell layer or standard
// OCI tar/tar+gzip layers) into a verified .cell file at outCellPath.
func ImportLayout(layoutDir, outCellPath string) (*format.Artifact, error) {
	return ImportLayoutForPlatform(layoutDir, outCellPath, runtime.GOOS, runtime.GOARCH)
}

// ImportLayoutForPlatform imports the OCI manifest matching targetOS/targetArch.
func ImportLayoutForPlatform(layoutDir, outCellPath, targetOS, targetArch string) (*format.Artifact, error) {
	indexFile, err := os.Open(filepath.Join(layoutDir, "index.json"))
	if err != nil {
		return nil, fmt.Errorf("oci: read index.json: %w", err)
	}
	idxBytes, readErr := io.ReadAll(io.LimitReader(indexFile, maxIndexBytes+1))
	closeErr := indexFile.Close()
	if readErr != nil {
		return nil, fmt.Errorf("oci: read index.json: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("oci: close index.json: %w", closeErr)
	}
	if int64(len(idxBytes)) > maxIndexBytes {
		return nil, fmt.Errorf("oci: index.json exceeds limit %d bytes", maxIndexBytes)
	}
	var idx ociIndex
	if err := json.Unmarshal(idxBytes, &idx); err != nil {
		return nil, fmt.Errorf("oci: decode index.json: %w", err)
	}
	if len(idx.Manifests) == 0 {
		return nil, fmt.Errorf("oci: empty index.json in %s", layoutDir)
	}

	selected := -1
	var targetVariant string
	if parts := strings.Split(targetArch, "/"); len(parts) == 2 {
		targetArch, targetVariant = parts[0], parts[1]
	}
	var matching []int
	for i, desc := range idx.Manifests {
		if desc.Platform != nil && desc.Platform.OS == targetOS && desc.Platform.Architecture == targetArch {
			if targetVariant != "" {
				if desc.Platform.Variant == targetVariant {
					selected = i
					break
				}
				continue
			}
			matching = append(matching, i)
		}
	}
	if selected < 0 && len(matching) > 0 {
		if len(matching) > 1 {
			variants := make(map[string]bool)
			for _, mi := range matching {
				variants[idx.Manifests[mi].Platform.Variant] = true
			}
			if len(variants) > 1 {
				return nil, fmt.Errorf("oci: ambiguous manifests for platform %s/%s (multiple variants)", targetOS, targetArch)
			}
		}
		selected = matching[0]
	}
	if selected < 0 {
		if len(idx.Manifests) == 1 && idx.Manifests[0].Platform == nil {
			selected = 0
		} else {
			return nil, fmt.Errorf("oci: no manifest for platform %s/%s", targetOS, targetArch)
		}
	}
	manifestBytes, err := readBlob(layoutDir, idx.Manifests[selected].Digest)
	if err != nil {
		return nil, err
	}
	var manifest ociImageManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("oci: decode manifest: %w", err)
	}
	if manifest.Config.MediaType != "" && manifest.Config.MediaType != MediaTypeOCIConfig {
		return nil, fmt.Errorf("oci: unsupported config media type %q", manifest.Config.MediaType)
	}
	if manifest.Config.Digest != "" {
		cfgRaw, err := readBlob(layoutDir, manifest.Config.Digest)
		if err != nil {
			return nil, fmt.Errorf("oci: read config: %w", err)
		}
		if manifest.Config.Size > 0 && int64(len(cfgRaw)) != manifest.Config.Size {
			return nil, fmt.Errorf("oci: config %s size %d != descriptor size %d", manifest.Config.Digest, len(cfgRaw), manifest.Config.Size)
		}
	}
	if len(manifest.Layers) == 0 {
		return nil, fmt.Errorf("oci: image manifest has no layers")
	}

	if len(manifest.Layers) > maxLayerCount {
		return nil, fmt.Errorf("oci: layer count %d exceeds limit %d", len(manifest.Layers), maxLayerCount)
	}

	if len(manifest.Layers) == 1 && manifest.Layers[0].MediaType == MediaTypeCellBin {
		raw, err := readBlob(layoutDir, manifest.Layers[0].Digest)
		if err != nil {
			return nil, err
		}
		if manifest.Layers[0].Size > 0 && int64(len(raw)) != manifest.Layers[0].Size {
			return nil, fmt.Errorf("oci: layer %s size %d != descriptor size %d", manifest.Layers[0].Digest, len(raw), manifest.Layers[0].Size)
		}
		outDir := filepath.Dir(outCellPath)
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return nil, err
		}
		tmpFile, err := os.CreateTemp(outDir, ".cell-import-*")
		if err != nil {
			return nil, err
		}
		tmpPath := tmpFile.Name()
		if _, err := tmpFile.Write(raw); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
		art, verr := format.Verify(tmpPath, format.VerifyOptions{})
		if verr != nil {
			_ = os.Remove(tmpPath)
			return nil, verr
		}
		if err := os.Rename(tmpPath, outCellPath); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
		art.Path = outCellPath
		return art, nil
	}

	// Unpack standard OCI tar / tar+gzip layers into a staging directory and pack to .cell.
	stageDir, err := os.MkdirTemp("", "cells-oci-import-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	var totalExtracted int64
	var totalEntries int
	for _, layer := range manifest.Layers {
		raw, err := readBlob(layoutDir, layer.Digest)
		if err != nil {
			return nil, err
		}
		if layer.Size > 0 && int64(len(raw)) != layer.Size {
			return nil, fmt.Errorf("oci: layer %s size %d != descriptor size %d", layer.Digest, len(raw), layer.Size)
		}
		var r io.Reader = bytes.NewReader(raw)
		var gz *gzip.Reader
		if strings.HasSuffix(layer.MediaType, "+gzip") || isGzip(raw) {
			gz, err = gzip.NewReader(r)
			if err != nil {
				return nil, fmt.Errorf("oci: open gzip layer %s: %w", layer.Digest, err)
			}
			r = gz
		}
		uerr := untarSafeWithEntryBudget(r, stageDir, &totalExtracted, &totalEntries)
		if gz != nil {
			_ = gz.Close()
		}
		if uerr != nil {
			return nil, fmt.Errorf("oci: extract layer %s: %w", layer.Digest, uerr)
		}
	}

	return format.Pack(stageDir, outCellPath, format.PackOptions{
		Name:     filepath.Base(layoutDir),
		Profile:  "dev",
		Compress: true,
	})
}

func writeBlob(blobRoot, mediaType string, data []byte) (descriptor, error) {
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(blobRoot, hexSum), data, 0o644); err != nil {
		return descriptor{}, err
	}
	return descriptor{
		MediaType: mediaType,
		Digest:    "sha256:" + hexSum,
		Size:      int64(len(data)),
	}, nil
}

func readBlob(layoutDir, digest string) ([]byte, error) {
	algo, hexSum, ok := strings.Cut(digest, ":")
	if !ok || algo != "sha256" || !isValidSHA256Hex(hexSum) {
		return nil, fmt.Errorf("oci: unsupported or malformed blob digest %q", digest)
	}
	p := filepath.Join(layoutDir, "blobs", algo, hexSum)
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("oci: stat blob %s: %w", digest, err)
	}
	if fi.Size() > maxBlobBytes {
		return nil, fmt.Errorf("oci: blob %s size %d exceeds limit %d bytes", digest, fi.Size(), maxBlobBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("oci: read blob %s: %w", digest, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBlobBytes+1))
	if err != nil {
		return nil, fmt.Errorf("oci: read blob %s: %w", digest, err)
	}
	if int64(len(raw)) > maxBlobBytes {
		return nil, fmt.Errorf("oci: blob %s exceeds limit %d bytes", digest, maxBlobBytes)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != hexSum {
		return nil, fmt.Errorf("oci: digest mismatch on blob %s", digest)
	}
	return raw, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isGzip(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

var maxExtractedEntries = 100000

// maxExtractedBytes bounds cumulative regular-file bytes untarSafe will write,
// maxExtractedEntries bounds cumulative tar headers, maxBlobBytes bounds a single OCI blob read, and maxLayerCount bounds layers per manifest.
const (
	maxIndexBytes     int64 = 4 << 20
	maxExtractedBytes int64 = 512 << 20
	maxBlobBytes      int64 = maxExtractedBytes + (64 << 20)
	maxLayerCount     int   = 128
)

func pathWithinDir(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// resolvePathWithin resolves candidate against its existing ancestor via
// EvalSymlinks (honouring any pre-existing symlinks in ancestors) and verifies
// the result stays inside root. The final components need not exist yet.
func resolvePathWithin(root, candidate string) (string, error) {
	existing := candidate
	var suffix []string
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return "", fmt.Errorf("oci: path %q has no existing ancestor", candidate)
		}
		suffix = append([]string{filepath.Base(existing)}, suffix...)
		existing = parent
	}
	resolved, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return "", fmt.Errorf("oci: resolve %q: %w", candidate, err)
	}
	for _, seg := range suffix {
		resolved = filepath.Join(resolved, seg)
	}
	if !pathWithinDir(root, resolved) {
		return "", fmt.Errorf("oci: path %q escapes destination %q", candidate, root)
	}
	return resolved, nil
}

// ensureSafeParentDir creates target's parent directory if needed, but only
// after resolving its existing ancestor via EvalSymlinks and verifying it
// stays inside root, so a symlinked ancestor cannot redirect writes outside
// destDir. It returns the resolved target path (resolved parent + base name).
func ensureSafeParentDir(root, target string) (string, error) {
	parent := filepath.Dir(target)
	existing := parent
	var suffix []string
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return "", err
		}
		up := filepath.Dir(existing)
		if up == existing {
			return "", fmt.Errorf("oci: path %q has no existing ancestor", target)
		}
		suffix = append([]string{filepath.Base(existing)}, suffix...)
		existing = up
	}
	resolvedParent, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return "", fmt.Errorf("oci: resolve parent of %q: %w", target, err)
	}
	if !pathWithinDir(root, resolvedParent) {
		return "", fmt.Errorf("oci: path %q escapes destination %q", target, root)
	}
	for _, seg := range suffix {
		resolvedParent = filepath.Join(resolvedParent, seg)
	}
	if len(suffix) > 0 {
		if err := os.MkdirAll(resolvedParent, 0o755); err != nil {
			return "", err
		}
		resolvedParent, err = filepath.EvalSymlinks(resolvedParent)
		if err != nil {
			return "", err
		}
		if !pathWithinDir(root, resolvedParent) {
			return "", fmt.Errorf("oci: path %q escapes destination %q", target, root)
		}
	}
	return filepath.Join(resolvedParent, filepath.Base(target)), nil
}

func untarSafe(r io.Reader, dst string) error {
	var totalExtracted int64
	return untarSafeWithBudget(r, dst, &totalExtracted)
}

func untarSafeWithBudget(r io.Reader, dst string, totalExtracted *int64) error {
	var totalEntries int
	return untarSafeWithEntryBudget(r, dst, totalExtracted, &totalEntries)
}

func untarSafeWithEntryBudget(r io.Reader, dst string, totalExtracted *int64, totalEntries *int) error {
	cleanDst := filepath.Clean(dst)
	if err := os.MkdirAll(cleanDst, 0o755); err != nil {
		return err
	}
	absDst, err := filepath.Abs(cleanDst)
	if err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(absDst)
	if err != nil {
		return err
	}

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		*totalEntries++
		if *totalEntries > maxExtractedEntries {
			return fmt.Errorf("oci: tar entry count exceeds limit %d", maxExtractedEntries)
		}
		cleanName := filepath.ToSlash(filepath.Clean(hdr.Name))
		cleanName = strings.TrimPrefix(cleanName, "./")
		if cleanName == "." || cleanName == "" {
			continue
		}
		if cleanName == ".." || strings.HasPrefix(cleanName, "../") || strings.HasPrefix(cleanName, "/") {
			return fmt.Errorf("oci: tar entry %q escapes destination %q", hdr.Name, root)
		}
		target := filepath.Join(root, filepath.FromSlash(cleanName))

		base := filepath.Base(cleanName)
		if strings.HasPrefix(base, ".wh.") {
			if base == ".wh..wh..opq" {
				resolvedDir, err := resolvePathWithin(root, filepath.Dir(target))
				if err != nil {
					return err
				}
				if resolvedDir == root {
					children, err := os.ReadDir(root)
					if err != nil {
						return err
					}
					for _, child := range children {
						if err := os.RemoveAll(filepath.Join(root, child.Name())); err != nil {
							return err
						}
					}
				} else {
					if err := os.RemoveAll(resolvedDir); err != nil {
						return err
					}
					if err := os.MkdirAll(resolvedDir, 0o755); err != nil {
						return err
					}
				}
			} else {
				whTarget := strings.TrimPrefix(base, ".wh.")
				if whTarget == "" || whTarget == "." || whTarget == ".." || strings.ContainsRune(whTarget, '/') {
					return fmt.Errorf("oci: malformed whiteout entry %q", hdr.Name)
				}
				removed := filepath.Join(filepath.Dir(target), whTarget)
				resolvedRemoved, err := resolvePathWithin(root, removed)
				if err != nil {
					return err
				}
				if err := os.RemoveAll(resolvedRemoved); err != nil {
					return err
				}
			}
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			resolvedTarget, err := ensureSafeParentDir(root, target)
			if err != nil {
				return err
			}
			if fi, err := os.Lstat(resolvedTarget); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("oci: refusing to extract directory %q through symlink", hdr.Name)
				}
				if !fi.IsDir() {
					return fmt.Errorf("oci: tar entry %q collides with non-directory", hdr.Name)
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			// Mask off setuid/setgid/sticky bits from untrusted tar headers.
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o755
			}
			if err := os.MkdirAll(resolvedTarget, mode); err != nil {
				return err
			}
			if _, err := resolvePathWithin(root, resolvedTarget); err != nil {
				return err
			}
			if err := os.Chmod(resolvedTarget, mode); err != nil {
				return err
			}
		case tar.TypeSymlink:
			resolvedTarget, err := ensureSafeParentDir(root, target)
			if err != nil {
				return err
			}
			if hdr.Linkname == "" {
				return fmt.Errorf("oci: symlink %q has empty target", hdr.Name)
			}
			var candidate string
			if filepath.IsAbs(hdr.Linkname) {
				candidate = filepath.Clean(hdr.Linkname)
			} else {
				candidate = filepath.Join(filepath.Dir(resolvedTarget), filepath.FromSlash(hdr.Linkname))
			}
			if _, err := resolvePathWithin(root, candidate); err != nil {
				return fmt.Errorf("oci: symlink %q -> %q rejected: %w", hdr.Name, hdr.Linkname, err)
			}
			if err := os.RemoveAll(resolvedTarget); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, resolvedTarget); err != nil {
				return err
			}
		case tar.TypeLink:
			resolvedTarget, err := ensureSafeParentDir(root, target)
			if err != nil {
				return err
			}
			cleanLink := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(hdr.Linkname)), "./")
			if hdr.Linkname == "" || filepath.IsAbs(hdr.Linkname) || cleanLink == "." || cleanLink == ".." || strings.HasPrefix(cleanLink, "../") || strings.HasPrefix(cleanLink, "/") {
				return fmt.Errorf("oci: hardlink %q -> %q escapes destination %q", hdr.Name, hdr.Linkname, root)
			}
			linkSrc, err := resolvePathWithin(root, filepath.Join(root, filepath.FromSlash(cleanLink)))
			if err != nil {
				return fmt.Errorf("oci: hardlink %q -> %q rejected: %w", hdr.Name, hdr.Linkname, err)
			}
			srcInfo, err := os.Lstat(linkSrc)
			if err != nil {
				return fmt.Errorf("oci: stat hardlink target %q: %w", hdr.Linkname, err)
			}
			if !srcInfo.Mode().IsRegular() {
				return fmt.Errorf("oci: refusing hardlink %q to non-regular target %q", hdr.Name, hdr.Linkname)
			}
			if fi, err := os.Lstat(resolvedTarget); err == nil {
				if fi.IsDir() {
					return fmt.Errorf("oci: tar entry %q collides with directory", hdr.Name)
				}
				if err := os.Remove(resolvedTarget); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			if err := os.Link(linkSrc, resolvedTarget); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			resolvedTarget, err := ensureSafeParentDir(root, target)
			if err != nil {
				return err
			}
			if fi, err := os.Lstat(resolvedTarget); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("oci: refusing to write through symlink %q", hdr.Name)
				}
				if fi.IsDir() {
					return fmt.Errorf("oci: tar entry %q collides with directory", hdr.Name)
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			// Mask off setuid/setgid/sticky bits from untrusted tar headers.
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			if hdr.Size < 0 {
				return fmt.Errorf("oci: tar entry %q has negative size %d", hdr.Name, hdr.Size)
			}
			remaining := maxExtractedBytes - *totalExtracted
			if hdr.Size > remaining {
				return fmt.Errorf("oci: tar entry %q exceeds maximum extracted size (%d bytes)", hdr.Name, maxExtractedBytes)
			}
			f, err := os.OpenFile(resolvedTarget, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			written, copyErr := io.Copy(f, io.LimitReader(tr, remaining+1))
			closeErr := f.Close()
			if copyErr != nil {
				_ = os.Remove(resolvedTarget)
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if written > remaining {
				_ = os.Remove(resolvedTarget)
				return fmt.Errorf("oci: tar entry %q exceeds maximum extracted size (%d bytes)", hdr.Name, maxExtractedBytes)
			}
			if written != hdr.Size {
				_ = os.Remove(resolvedTarget)
				return fmt.Errorf("oci: tar entry %q truncated: wrote %d of %d bytes", hdr.Name, written, hdr.Size)
			}
			*totalExtracted += written
			if err := os.Chmod(resolvedTarget, mode); err != nil {
				return err
			}
		}
	}
}
