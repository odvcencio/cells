//go:build !linux

package workspace

func diffOverlayOS(baseDir, upperDir string) ([]Change, error) {
	return nil, nil
}
