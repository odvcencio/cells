//go:build darwin

package workspace

import "os/exec"

func cloneDirCoW(srcDir, dstDir string) bool {
	if _, err := exec.LookPath("cp"); err != nil {
		return false
	}
	cmd := exec.Command("cp", "-cR", "--", srcDir+"/.", dstDir)
	return cmd.Run() == nil
}
