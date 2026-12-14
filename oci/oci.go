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
	Annotations map[string]string `json:"annotations,omitempty"`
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
	idxBytes, err := os.ReadFile(filepath.Join(layoutDir, "index.json"))
	if err != nil {
		return nil, fmt.Errorf("oci: read index.json: %w", err)
	}
	var idx ociIndex
	if err := json.Unmarshal(idxBytes, &idx); err != nil {
		return nil, fmt.Errorf("oci: decode index.json: %w", err)
	}
	if len(idx.Manifests) == 0 {
		return nil, fmt.Errorf("oci: empty index.json in %s", layoutDir)
	}

	manifestBytes, err := readBlob(layoutDir, idx.Manifests[0].Digest)
	if err != nil {
		return nil, err
	}
	var manifest ociImageManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("oci: decode manifest: %w", err)
	}
	if len(manifest.Layers) == 0 {
		return nil, fmt.Errorf("oci: image manifest has no layers")
	}

	if len(manifest.Layers) == 1 && manifest.Layers[0].MediaType == MediaTypeCellBin {
		raw, err := readBlob(layoutDir, manifest.Layers[0].Digest)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(outCellPath), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outCellPath, raw, 0o644); err != nil {
			return nil, err
		}
		return format.Verify(outCellPath, format.VerifyOptions{})
	}

	// Unpack standard OCI tar / tar+gzip layers into a staging directory and pack to .cell.
	stageDir, err := os.MkdirTemp("", "cells-oci-import-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	for _, layer := range manifest.Layers {
		raw, err := readBlob(layoutDir, layer.Digest)
		if err != nil {
			return nil, err
		}
		var r io.Reader = bytes.NewReader(raw)
		if strings.HasSuffix(layer.MediaType, "+gzip") || isGzip(raw) {
			gz, gerr := gzip.NewReader(r)
			if gerr != nil {
				return nil, fmt.Errorf("oci: open gzip layer %s: %w", layer.Digest, gerr)
			}
			defer gz.Close()
			r = gz
		}
		if err := untarSafe(r, stageDir); err != nil {
			return nil, fmt.Errorf("oci: extract layer %s: %w", layer.Digest, err)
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
	if !ok || algo != "sha256" || hexSum == "" {
		return nil, fmt.Errorf("oci: unsupported blob digest %q", digest)
	}
	p := filepath.Join(layoutDir, "blobs", algo, hexSum)
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("oci: read blob %s: %w", digest, err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != hexSum {
		return nil, fmt.Errorf("oci: digest mismatch on blob %s", digest)
	}
	return raw, nil
}

func isGzip(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

// maxExtractedBytes bounds the total regular-file bytes untarSafe will write
// for a single layer, preventing decompression/tar bombs from exhausting disk.
const maxExtractedBytes int64 = 512 << 20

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
	var totalExtracted int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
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
				if err := os.RemoveAll(resolvedDir); err != nil {
					return err
				}
				if err := os.MkdirAll(resolvedDir, 0o755); err != nil {
					return err
				}
			} else {
				removed := filepath.Join(filepath.Dir(target), strings.TrimPrefix(base, ".wh."))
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
			remaining := maxExtractedBytes - totalExtracted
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
			totalExtracted += written
			if err := os.Chmod(resolvedTarget, mode); err != nil {
				return err
			}
		}
	}
}
