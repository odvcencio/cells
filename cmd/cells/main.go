// Command cells is the CLI for the Cells cross-platform micro-runtime and
// .cell/.cellpack sealed artifact toolchain.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/odvcencio/cells"
	"github.com/odvcencio/cells/format"
	"github.com/odvcencio/cells/oci"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stdout)
		return 0
	}
	var err error
	switch args[0] {
	case "doctor":
		err = cmdDoctor(args[1:], stdout)
	case "backends":
		err = cmdBackends(args[1:], stdout)
	case "pack":
		err = cmdPack(args[1:], stdout)
	case "inspect":
		err = cmdInspect(args[1:], stdout)
	case "verify":
		err = cmdVerify(args[1:], stdout)
	case "oci":
		err = cmdOCI(args[1:], stdout)
	case "run":
		err = cmdRun(args[1:], stdout, stderr)
	case "bench":
		err = cmdBench(args[1:], stdout)
	default:
		printUsage(stderr)
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintf(stderr, "cells: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: cells <command> [options]

Commands:
  doctor [--dir DIR] [--backend NAME] [--json]
  backends [--dir DIR] [--json]
  pack [--name NAME] [--kind cell|cellpack] [--profile edge|dev|ci] [--goos OS] [--goarch ARCH] [--abi ABI] [--compress] [--hugepage] [--allow-over-budget] <src-dir> <out.cell>
  inspect [--json] <artifact.cell>
  verify [--base BASE.cell] [--json] <artifact.cell>
  oci export <in.cell> <layout-dir>
  oci import <layout-dir> <out.cell>
  run [--dir DIR] [--backend NAME] [--image CELL] [--tier 0|1|2] [--network none|host] [--json] -- <command...>
  bench [--dir DIR] [--backend NAME] [--tier 0|1|2] [--iterations N] [--json]
`)
}

func cmdDoctor(args []string, stdout io.Writer) error {
	var dir, backend string
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			asJSON = true
		case "--dir":
			i++
			if i >= len(args) {
				return fmt.Errorf("--dir requires a value")
			}
			dir = args[i]
		case "--backend":
			i++
			if i >= len(args) {
				return fmt.Errorf("--backend requires a value")
			}
			backend = args[i]
		default:
			return fmt.Errorf("unexpected flag %q", args[i])
		}
	}
	var opts []cells.Option
	if dir != "" {
		opts = append(opts, cells.WithWorkDir(dir))
	}
	if backend != "" {
		opts = append(opts, cells.WithBackend(backend))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return err
	}
	defer rt.Close()
	caps, err := rt.Probe(context.Background())
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(stdout, caps)
	}
	fmt.Fprintf(stdout, "Backend: %s (%s/%s)\nMaxTier: %d\nCopyOnWrite: %t\nProcessIsolation: %t\nNetworkIsolation: %t\nOverlayFS: %t\nLandlockABI: %d\nKVM: %t\nVirtualizationFramework: %t\nWSL2: %t\n",
		caps.Backend, caps.HostOS, caps.ExecutionArch, caps.MaxTier,
		caps.CopyOnWrite, caps.ProcessIsolation, caps.NetworkIsolation,
		caps.OverlayFS, caps.LandlockABI, caps.KVM, caps.VirtualizationFramework, caps.WSL2)
	return nil
}

func cmdBackends(args []string, stdout io.Writer) error {
	var dir string
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			asJSON = true
		case "--dir":
			i++
			if i >= len(args) {
				return fmt.Errorf("--dir requires a value")
			}
			dir = args[i]
		default:
			return fmt.Errorf("unexpected flag %q", args[i])
		}
	}
	var opts []cells.Option
	if dir != "" {
		opts = append(opts, cells.WithWorkDir(dir))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return err
	}
	defer rt.Close()
	list, err := rt.Backends(context.Background())
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(stdout, list)
	}
	for _, c := range list {
		fmt.Fprintf(stdout, "%-16s tier=%d cow=%t proc=%t net=%t overlay=%t\n",
			c.Backend, c.MaxTier, c.CopyOnWrite, c.ProcessIsolation, c.NetworkIsolation, c.OverlayFS)
	}
	return nil
}

func cmdPack(args []string, stdout io.Writer) error {
	var opts format.PackOptions
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name":
			i++
			opts.Name = args[i]
		case "--kind":
			i++
			opts.Kind = args[i]
		case "--profile":
			i++
			opts.Profile = args[i]
		case "--goos":
			i++
			opts.GOOS = args[i]
		case "--goarch":
			i++
			opts.GOARCH = args[i]
		case "--abi":
			i++
			opts.ABI = args[i]
		case "--compress":
			opts.Compress = true
		case "--hugepage":
			opts.HugePageAligned = true
		case "--allow-over-budget":
			opts.AllowOverBudget = true
		default:
			if strings.HasPrefix(args[i], "-") {
				return fmt.Errorf("unknown flag %q", args[i])
			}
			pos = append(pos, args[i])
		}
	}
	if len(pos) != 2 {
		return fmt.Errorf("usage: cells pack [flags] <src-dir> <out.cell>")
	}
	art, err := format.Pack(pos[0], pos[1], opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Packed: %s\nKind: %s\nEntries: %d\nMerkleRoot: %s\nBaseABIHash: %s\n",
		art.Path, art.Manifest.Kind, len(art.Entries), art.Header.MerkleRootHex(), art.Header.BaseABIHashHex())
	return nil
}

func cmdInspect(args []string, stdout io.Writer) error {
	asJSON := false
	var pos []string
	for _, a := range args {
		if a == "--json" {
			asJSON = true
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: cells inspect [--json] <artifact.cell>")
	}
	art, err := format.Open(pos[0])
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(stdout, struct {
			Manifest    format.Manifest `json:"manifest"`
			MerkleRoot  string          `json:"merkle_root"`
			BaseABIHash string          `json:"base_abi_hash"`
			Entries     int             `json:"entries"`
		}{
			Manifest:    art.Manifest,
			MerkleRoot:  art.Header.MerkleRootHex(),
			BaseABIHash: art.Header.BaseABIHashHex(),
			Entries:     len(art.Entries),
		})
	}
	fmt.Fprintf(stdout, "Name: %s (%s)\nPlatform: %s/%s (%s)\nProfile: %s\nEntries: %d\nMerkleRoot: %s\nBaseABIHash: %s\n",
		art.Manifest.Name, art.Manifest.Kind, art.Manifest.GOOS, art.Manifest.GOARCH, art.Manifest.ABI,
		art.Manifest.Profile.Name, len(art.Entries), art.Header.MerkleRootHex(), art.Header.BaseABIHashHex())
	return nil
}

func cmdVerify(args []string, stdout io.Writer) error {
	var basePath string
	asJSON := false
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			asJSON = true
		case "--base":
			i++
			if i >= len(args) {
				return fmt.Errorf("--base requires a path")
			}
			basePath = args[i]
		default:
			pos = append(pos, args[i])
		}
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: cells verify [--base BASE.cell] [--json] <artifact.cell>")
	}
	art, err := format.Verify(pos[0], format.VerifyOptions{BaseCellPath: basePath})
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(stdout, map[string]any{
			"verified":      true,
			"merkle_root":   art.Header.MerkleRootHex(),
			"base_abi_hash": art.Header.BaseABIHashHex(),
			"entries":       len(art.Entries),
		})
	}
	fmt.Fprintf(stdout, "Verified: %s (%d entries, root=%s)\n", pos[0], len(art.Entries), art.Header.MerkleRootHex())
	return nil
}

func cmdOCI(args []string, stdout io.Writer) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: cells oci export <in.cell> <layout-dir> | cells oci import <layout-dir> <out.cell>")
	}
	switch args[0] {
	case "export":
		digest, err := oci.ExportLayout(args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Exported: %s (digest=%s)\n", args[2], digest)
		return nil
	case "import":
		art, err := oci.ImportLayout(args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Imported: %s (root=%s)\n", args[2], art.Header.MerkleRootHex())
		return nil
	default:
		return fmt.Errorf("unknown oci subcommand %q", args[0])
	}
}

func cmdRun(args []string, stdout, stderr io.Writer) error {
	var dir, backend, image string
	tier := cells.TierWorkspace
	network := "none"
	asJSON := false
	var cmdArgs []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			cmdArgs = args[i+1:]
			break
		}
		switch args[i] {
		case "--dir":
			i++
			dir = args[i]
		case "--backend":
			i++
			backend = args[i]
		case "--image":
			i++
			image = args[i]
		case "--network":
			i++
			network = args[i]
		case "--tier":
			i++
			t, err := strconv.Atoi(args[i])
			if err != nil || t < 0 || t > 2 {
				return fmt.Errorf("invalid --tier %q", args[i])
			}
			tier = cells.Tier(t)
		case "--json":
			asJSON = true
		default:
			if strings.HasPrefix(args[i], "-") {
				return fmt.Errorf("unknown flag %q", args[i])
			}
			cmdArgs = args[i:]
			i = len(args)
		}
	}
	if len(cmdArgs) == 0 {
		return fmt.Errorf("usage: cells run [flags] -- <command...>")
	}
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	var opts []cells.Option
	opts = append(opts, cells.WithWorkDir(absDir))
	if backend != "" {
		opts = append(opts, cells.WithBackend(backend))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return err
	}
	defer rt.Close()

	res, err := rt.Resolve(context.Background(), cells.Spec{
		Image:       image,
		Workspace:   absDir,
		MinimumTier: tier,
		Network:     cells.NetworkPolicy{Mode: network},
	})
	if err != nil {
		return err
	}
	inst, err := rt.Instantiate(context.Background(), res, "")
	if err != nil {
		return err
	}
	defer inst.Destroy(context.Background())

	var c cells.Command
	if len(cmdArgs) == 1 {
		c.Command = cmdArgs[0]
	} else {
		c.Argv = cmdArgs
	}
	exit, execErr := inst.Exec(context.Background(), c, cells.Streams{Stdout: stdout, Stderr: stderr})
	patch, diffErr := inst.Diff(context.Background(), "")
	if asJSON {
		_ = writeJSON(stderr, struct {
			Exit  cells.Exit  `json:"exit"`
			Patch cells.Patch `json:"patch"`
		}{Exit: exit, Patch: patch})
	}
	if execErr != nil {
		return execErr
	}
	if diffErr != nil {
		return diffErr
	}
	if exit.Code != 0 {
		return fmt.Errorf("command exited with code %d", exit.Code)
	}
	return nil
}

func cmdBench(args []string, stdout io.Writer) error {
	var dir, backend string
	tier := cells.TierWorkspace
	iters := 5
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dir":
			i++
			dir = args[i]
		case "--backend":
			i++
			backend = args[i]
		case "--tier":
			i++
			t, _ := strconv.Atoi(args[i])
			tier = cells.Tier(t)
		case "--iterations":
			i++
			n, _ := strconv.Atoi(args[i])
			if n > 0 {
				iters = n
			}
		case "--json":
			asJSON = true
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if dir == "" {
		dir = "."
	}
	var opts []cells.Option
	opts = append(opts, cells.WithWorkDir(dir), cells.WithZygoteWarmup(iters))
	if backend != "" {
		opts = append(opts, cells.WithBackend(backend))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return err
	}
	defer rt.Close()

	res, err := rt.Resolve(context.Background(), cells.Spec{
		MinimumTier: tier,
		Network:     cells.NetworkPolicy{Mode: "none"},
	})
	if err != nil {
		return err
	}
	var totalExec, totalDestroy time.Duration
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		inst, err := rt.Instantiate(context.Background(), res, "")
		if err != nil {
			return err
		}
		_, err = inst.Exec(context.Background(), cells.Command{Command: "true"}, cells.Streams{})
		if err != nil {
			_ = inst.Destroy(context.Background())
			return err
		}
		totalExec += time.Since(t0)
		d0 := time.Now()
		_ = inst.Destroy(context.Background())
		totalDestroy += time.Since(d0)
	}
	rep := struct {
		Backend       string  `json:"backend"`
		Tier          uint8   `json:"tier"`
		Iterations    int     `json:"iterations"`
		AvgCellRunMS  float64 `json:"avg_cell_run_ms"`
		AvgRollbackMS float64 `json:"avg_rollback_ms"`
	}{
		Backend:       instBackend(rt),
		Tier:          uint8(tier),
		Iterations:    iters,
		AvgCellRunMS:  float64(totalExec.Microseconds()) / float64(iters) / 1000.0,
		AvgRollbackMS: float64(totalDestroy.Microseconds()) / float64(iters) / 1000.0,
	}
	if asJSON {
		return writeJSON(stdout, rep)
	}
	fmt.Fprintf(stdout, "Backend: %s (tier=%d, n=%d)\nAvg Cell Instantiate+Exec: %.2fms\nAvg O(1) Rollback: %.2fms\n",
		rep.Backend, rep.Tier, rep.Iterations, rep.AvgCellRunMS, rep.AvgRollbackMS)
	return nil
}

func instBackend(rt *cells.Runtime) string {
	c, err := rt.Probe(context.Background())
	if err != nil {
		return "unknown"
	}
	return c.Backend
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}
