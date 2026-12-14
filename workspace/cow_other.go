//go:build !darwin

package workspace

func cloneDirCoW(srcDir, dstDir string) bool {
	return false
}
