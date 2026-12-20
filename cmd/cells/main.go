// Command cells is the CLI for the Cells cross-platform micro-runtime and
// .cell/.cellpack sealed artifact toolchain.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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
	case "materialize":
		err = cmdMaterialize(args[1:], stdout)
	case "stack":
		err = cmdStack(args[1:], stdout)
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
		var ecErr *exitCodeError
		if errors.As(err, &ecErr) {
			fmt.Fprintf(stderr, "cells: %v\n", err)
			if ecErr.Code < 1 || ecErr.Code > 255 {
				return 1
			}
			return ecErr.Code
		}
		fmt.Fprintf(stderr, "cells: %v\n", err)
		return 1
	}
	return 0
}

// exitCodeError carries a child command's non-zero exit code through
// cmdRun so run/main can propagate it instead of collapsing it to 1.
type exitCodeError struct {
	Code int
}

func (e *exitCodeError) Error() string {
	return fmt.Sprintf("command exited with code %d", e.Code)
}

// nextArg consumes the value following the flag at *i, bounds-checking
// first so a trailing flag returns an error instead of panicking.
func nextArg(args []string, i *int, flag string) (string, error) {
	if *i+1 >= len(args) {
		return "", fmt.Errorf("%s requires a value", flag)
	}
	*i++
	return args[*i], nil
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: cells <command> [options]

Commands:
  doctor [--dir DIR] [--state-dir DIR] [--cache-dir DIR] [--backend NAME] [--json]
  backends [--dir DIR] [--state-dir DIR] [--cache-dir DIR] [--json]
  pack [--name NAME] [--kind cell|cellpack] [--profile edge|dev|ci] [--goos OS] [--goarch ARCH] [--abi ABI] [--base-abi HASH] [--whiteout PATH] [--compress] [--hugepage] [--allow-over-budget] <src-dir> <out.cell>
  materialize <artifact.cell> <dest-dir>
  stack <base.cell> [--pack DELTA.cellpack]... <dest-dir>
  inspect [--json] <artifact.cell>
  verify [--base BASE.cell] [--json] <artifact.cell>
  oci export <in.cell> <layout-dir>
  oci import <layout-dir> <out.cell>
  run [--dir DIR] [--state-dir DIR] [--cache-dir DIR] [--backend NAME] [--image CELL] [--tier 0|1|2] [--multi-tenant] [--network none|host] [--json] -- <command...>
  bench [--dir DIR] [--state-dir DIR] [--cache-dir DIR] [--backend NAME] [--tier 0|1|2] [--iterations N] [--parallel N] [--compare] [--json]
`)
}

func cmdDoctor(args []string, stdout io.Writer) error {
	var dir, stateDir, cacheDir, backend string
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			asJSON = true
		case "--dir":
			v, err := nextArg(args, &i, "--dir")
			if err != nil {
				return err
			}
			dir = v
		case "--state-dir":
			v, err := nextArg(args, &i, "--state-dir")
			if err != nil {
				return err
			}
			stateDir = v
		case "--cache-dir":
			v, err := nextArg(args, &i, "--cache-dir")
			if err != nil {
				return err
			}
			cacheDir = v
		case "--backend":
			v, err := nextArg(args, &i, "--backend")
			if err != nil {
				return err
			}
			backend = v
		default:
			return fmt.Errorf("unexpected flag %q", args[i])
		}
	}
	var opts []cells.Option
	if dir != "" {
		opts = append(opts, cells.WithWorkDir(dir))
	}
	if stateDir != "" {
		opts = append(opts, cells.WithStateDir(stateDir))
	}
	if cacheDir != "" {
		opts = append(opts, cells.WithCacheDir(cacheDir))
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
	fmt.Fprintf(stdout, "Backend: %s (%s/%s)\nMaxTier: %d\nTrustBoundary: %s\nMultiTenantSafe: %t\nCopyOnWrite: %t\nProcessIsolation: %t\nNetworkIsolation: %t\nOverlayFS: %t\nLandlockABI: %d\nKVM: %t\nVirtualizationFramework: %t\nWSL2: %t\n",
		caps.Backend, caps.HostOS, caps.ExecutionArch, caps.MaxTier,
		caps.TrustBoundary, caps.MultiTenantSafe,
		caps.CopyOnWrite, caps.ProcessIsolation, caps.NetworkIsolation,
		caps.OverlayFS, caps.LandlockABI, caps.KVM, caps.VirtualizationFramework, caps.WSL2)
	if caps.Hypervisor != "" {
		fmt.Fprintf(stdout, "Hypervisor: %s\n", caps.Hypervisor)
	}
	if caps.UnavailableReason != "" {
		fmt.Fprintf(stdout, "UnavailableReason: %s\n", caps.UnavailableReason)
	}
	return nil
}

func cmdBackends(args []string, stdout io.Writer) error {
	var dir, stateDir, cacheDir string
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			asJSON = true
		case "--dir":
			v, err := nextArg(args, &i, "--dir")
			if err != nil {
				return err
			}
			dir = v
		case "--state-dir":
			v, err := nextArg(args, &i, "--state-dir")
			if err != nil {
				return err
			}
			stateDir = v
		case "--cache-dir":
			v, err := nextArg(args, &i, "--cache-dir")
			if err != nil {
				return err
			}
			cacheDir = v
		default:
			return fmt.Errorf("unexpected flag %q", args[i])
		}
	}
	var opts []cells.Option
	if dir != "" {
		opts = append(opts, cells.WithWorkDir(dir))
	}
	if stateDir != "" {
		opts = append(opts, cells.WithStateDir(stateDir))
	}
	if cacheDir != "" {
		opts = append(opts, cells.WithCacheDir(cacheDir))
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
		fmt.Fprintf(stdout, "%-16s tier=%d trust=%-13s multi_tenant=%t cow=%t proc=%t net=%t overlay=%t",
			c.Backend, c.MaxTier, c.TrustBoundary, c.MultiTenantSafe, c.CopyOnWrite, c.ProcessIsolation, c.NetworkIsolation, c.OverlayFS)
		if c.Hypervisor != "" {
			fmt.Fprintf(stdout, " hypervisor=%s", c.Hypervisor)
		}
		if c.UnavailableReason != "" {
			fmt.Fprintf(stdout, " reason=%q", c.UnavailableReason)
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

func cmdPack(args []string, stdout io.Writer) error {
	var opts format.PackOptions
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name":
			v, err := nextArg(args, &i, "--name")
			if err != nil {
				return err
			}
			opts.Name = v
		case "--kind":
			v, err := nextArg(args, &i, "--kind")
			if err != nil {
				return err
			}
			opts.Kind = v
		case "--profile":
			v, err := nextArg(args, &i, "--profile")
			if err != nil {
				return err
			}
			opts.Profile = v
		case "--goos":
			v, err := nextArg(args, &i, "--goos")
			if err != nil {
				return err
			}
			opts.GOOS = v
		case "--goarch":
			v, err := nextArg(args, &i, "--goarch")
			if err != nil {
				return err
			}
			opts.GOARCH = v
		case "--abi":
			v, err := nextArg(args, &i, "--abi")
			if err != nil {
				return err
			}
			opts.ABI = v
		case "--base-abi":
			v, err := nextArg(args, &i, "--base-abi")
			if err != nil { return err }
			decoded, err := hex.DecodeString(strings.TrimPrefix(v, "sha256:"))
			if err != nil || len(decoded) != 32 { return fmt.Errorf("invalid --base-abi hash") }
			var hash [32]byte
			copy(hash[:], decoded)
			opts.BaseABIHash = &hash
		case "--whiteout":
			v, err := nextArg(args, &i, "--whiteout")
			if err != nil { return err }
			opts.Whiteouts = append(opts.Whiteouts, v)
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

func cmdMaterialize(args []string, stdout io.Writer) error {
	if len(args) != 2 { return fmt.Errorf("usage: cells materialize <artifact.cell> <dest-dir>") }
	if err := format.Materialize(args[0], args[1]); err != nil { return err }
	fmt.Fprintf(stdout, "Materialized: %s\n", args[1])
	return nil
}

func cmdStack(args []string, stdout io.Writer) error {
	var packs []string
	var pos []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--pack" {
			v, err := nextArg(args, &i, "--pack"); if err != nil { return err }; packs = append(packs, v)
		} else if strings.HasPrefix(args[i], "-") { return fmt.Errorf("unknown flag %q", args[i]) } else { pos = append(pos, args[i]) }
	}
	if len(pos) != 2 { return fmt.Errorf("usage: cells stack <base.cell> [--pack DELTA.cellpack]... <dest-dir>") }
	digest, err := format.Stack(pos[0], packs, pos[1]); if err != nil { return err }
	fmt.Fprintf(stdout, "Stacked: %s (digest=%s)\n", pos[1], digest)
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
		if strings.HasPrefix(a, "-") {
			return fmt.Errorf("unknown flag %q", a)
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
			v, err := nextArg(args, &i, "--base")
			if err != nil {
				return err
			}
			basePath = v
		default:
			if strings.HasPrefix(args[i], "-") {
				return fmt.Errorf("unknown flag %q", args[i])
			}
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
	var dir, stateDir, cacheDir, backend, image string
	tier := cells.TierWorkspace
	tierExplicit := false
	multiTenant := false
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
			v, err := nextArg(args, &i, "--dir")
			if err != nil {
				return err
			}
			dir = v
		case "--state-dir":
			v, err := nextArg(args, &i, "--state-dir")
			if err != nil {
				return err
			}
			stateDir = v
		case "--cache-dir":
			v, err := nextArg(args, &i, "--cache-dir")
			if err != nil {
				return err
			}
			cacheDir = v
		case "--backend":
			v, err := nextArg(args, &i, "--backend")
			if err != nil {
				return err
			}
			backend = v
		case "--image":
			v, err := nextArg(args, &i, "--image")
			if err != nil {
				return err
			}
			image = v
		case "--network":
			v, err := nextArg(args, &i, "--network")
			if err != nil {
				return err
			}
			network = v
		case "--tier":
			v, err := nextArg(args, &i, "--tier")
			if err != nil {
				return err
			}
			t, err := strconv.Atoi(v)
			if err != nil || t < 0 || t > 2 {
				return fmt.Errorf("invalid --tier %q", v)
			}
			tier = cells.Tier(t)
			tierExplicit = true
		case "--multi-tenant":
			multiTenant = true
			tier = cells.TierDedicatedVM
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
	if multiTenant && tierExplicit && tier < cells.TierDedicatedVM {
		return fmt.Errorf("--multi-tenant requires tier 2 (hardware VM)")
	}
	if multiTenant {
		tier = cells.TierDedicatedVM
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
	info, err := os.Stat(absDir)
	if err != nil {
		return fmt.Errorf("cannot access run directory %q: %w", absDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("run directory %q is not a directory", absDir)
	}
	var opts []cells.Option
	opts = append(opts, cells.WithWorkDir(absDir))
	if stateDir != "" {
		opts = append(opts, cells.WithStateDir(stateDir))
	}
	if cacheDir != "" {
		opts = append(opts, cells.WithCacheDir(cacheDir))
	}
	if backend != "" {
		opts = append(opts, cells.WithBackend(backend))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return err
	}
	defer rt.Close()

	res, err := rt.Resolve(context.Background(), cells.Spec{
		Image:          image,
		Workspace:      absDir,
		MinimumTier:    tier,
		Network:        cells.NetworkPolicy{Mode: network},
		SkipTreeDigest: !asJSON,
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
	var stdoutW, stderrW io.Writer = stdout, stderr
	var outBuf, errBuf bytes.Buffer
	if asJSON {
		stdoutW, stderrW = &outBuf, &errBuf
	}
	exit, execErr := inst.Exec(context.Background(), c, cells.Streams{Stdout: stdoutW, Stderr: stderrW})
	var patch cells.Patch
	var diffErr error
	if asJSON {
		patch, diffErr = inst.Diff(context.Background(), "")
		if err := writeJSON(stdout, struct {
			Exit   cells.Exit  `json:"exit"`
			Patch  cells.Patch `json:"patch"`
			Stdout string      `json:"stdout"`
			Stderr string      `json:"stderr"`
		}{Exit: exit, Patch: patch, Stdout: outBuf.String(), Stderr: errBuf.String()}); err != nil {
			return err
		}
	}
	if execErr != nil {
		return execErr
	}
	if diffErr != nil {
		return diffErr
	}
	if exit.Code != 0 {
		return &exitCodeError{Code: exit.Code}
	}
	return nil
}

func cmdBench(args []string, stdout io.Writer) error {
	var dir, stateDir, cacheDir, backend string
	tier := cells.TierHardened
	tierExplicit := false
	iters := 5
	parallelN := 8
	compare := false
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dir":
			v, err := nextArg(args, &i, "--dir")
			if err != nil {
				return err
			}
			dir = v
		case "--state-dir":
			v, err := nextArg(args, &i, "--state-dir")
			if err != nil {
				return err
			}
			stateDir = v
		case "--cache-dir":
			v, err := nextArg(args, &i, "--cache-dir")
			if err != nil {
				return err
			}
			cacheDir = v
		case "--backend":
			v, err := nextArg(args, &i, "--backend")
			if err != nil {
				return err
			}
			backend = v
		case "--tier":
			v, err := nextArg(args, &i, "--tier")
			if err != nil {
				return err
			}
			t, err := strconv.Atoi(v)
			if err != nil || t < 0 || t > 2 {
				return fmt.Errorf("invalid --tier %q", v)
			}
			tier = cells.Tier(t)
			tierExplicit = true
		case "--iterations":
			v, err := nextArg(args, &i, "--iterations")
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid --iterations %q", v)
			}
			iters = n
		case "--parallel":
			v, err := nextArg(args, &i, "--parallel")
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid --parallel %q", v)
			}
			parallelN = n
		case "--compare":
			compare = true
		case "--json":
			asJSON = true
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if dir == "" {
		dir = "."
	}
	if !tierExplicit {
		if capsProbe, err := probeCapsForDir(dir, stateDir, cacheDir, backend); err == nil && uint8(tier) > capsProbe.MaxTier {
			tier = cells.Tier(capsProbe.MaxTier)
		}
	}
	if compare {
		return cmdBenchCompare(dir, stateDir, cacheDir, backend, iters, parallelN, asJSON, stdout)
	}
	rep, err := runSingleBackendBench(dir, stateDir, cacheDir, backend, tier, iters, parallelN)
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(stdout, rep)
	}
	fmt.Fprintf(stdout, "Backend: %s (tier=%d, n=%d, parallel=%d)\nAvg Cell Instantiate+Exec: %.2fms\nAvg Branch: %.2fms\nAvg O(1) Rollback: %.2fms\nParallel(%d) Wall: %.2fms\n",
		rep.Backend, rep.Tier, rep.Iterations, rep.Parallel, rep.AvgCellRunMS, rep.AvgBranchMS, rep.AvgRollbackMS, rep.Parallel, rep.ParallelWallMS)
	return nil
}

type benchBackendReport struct {
	Backend        string  `json:"backend"`
	Tier           uint8   `json:"tier"`
	Iterations     int     `json:"iterations"`
	Parallel       int     `json:"parallel"`
	AvgCellRunMS   float64 `json:"avg_cell_run_ms"`
	AvgBranchMS    float64 `json:"avg_branch_ms"`
	AvgRollbackMS  float64 `json:"avg_rollback_ms"`
	ParallelWallMS float64 `json:"parallel_wall_ms"`
}

func probeCapsForDir(dir, stateDir, cacheDir, backend string) (cells.Capabilities, error) {
	opts := []cells.Option{cells.WithWorkDir(dir)}
	if stateDir != "" {
		opts = append(opts, cells.WithStateDir(stateDir))
	}
	if cacheDir != "" {
		opts = append(opts, cells.WithCacheDir(cacheDir))
	}
	if backend != "" {
		opts = append(opts, cells.WithBackend(backend))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return cells.Capabilities{}, err
	}
	defer rt.Close()
	return rt.Probe(context.Background())
}

func runSingleBackendBench(dir, stateDir, cacheDir, backend string, tier cells.Tier, iters, parallelN int) (benchBackendReport, error) {
	var opts []cells.Option
	opts = append(opts, cells.WithWorkDir(dir), cells.WithZygoteWarmup(iters+parallelN))
	if stateDir != "" {
		opts = append(opts, cells.WithStateDir(stateDir))
	}
	if cacheDir != "" {
		opts = append(opts, cells.WithCacheDir(cacheDir))
	}
	if backend != "" {
		opts = append(opts, cells.WithBackend(backend))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return benchBackendReport{}, err
	}
	defer rt.Close()

	res, err := rt.Resolve(context.Background(), cells.Spec{
		MinimumTier: tier,
		Network:     cells.NetworkPolicy{Mode: "none"},
	})
	if err != nil {
		return benchBackendReport{}, err
	}

	var totalExec, totalDestroy, totalBranch time.Duration
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		inst, err := rt.Instantiate(context.Background(), res, "")
		if err != nil {
			return benchBackendReport{}, err
		}
		exit, err := inst.Exec(context.Background(), cells.Command{Command: "true"}, cells.Streams{})
		if err != nil {
			if derr := inst.Destroy(context.Background()); derr != nil {
				return benchBackendReport{}, derr
			}
			return benchBackendReport{}, err
		}
		if exit.Code != 0 {
			if derr := inst.Destroy(context.Background()); derr != nil {
				return benchBackendReport{}, derr
			}
			return benchBackendReport{}, fmt.Errorf("command exited with code %d", exit.Code)
		}
		totalExec += time.Since(t0)

		b0 := time.Now()
		br, berr := inst.Branch(context.Background())
		if berr == nil {
			totalBranch += time.Since(b0)
			if derr := br.Destroy(context.Background()); derr != nil {
				return benchBackendReport{}, derr
			}
		}

		d0 := time.Now()
		if derr := inst.Destroy(context.Background()); derr != nil {
			return benchBackendReport{}, derr
		}
		totalDestroy += time.Since(d0)
	}

	var parWall time.Duration
	if parallelN > 0 {
		p0 := time.Now()
		var wg sync.WaitGroup
		errCh := make(chan error, parallelN)
		for w := 0; w < parallelN; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				inst, ierr := rt.Instantiate(context.Background(), res, "")
				if ierr != nil {
					errCh <- ierr
					return
				}
				exit, eerr := inst.Exec(context.Background(), cells.Command{Command: "true"}, cells.Streams{})
				derr := inst.Destroy(context.Background())
				if derr != nil {
					errCh <- derr
				} else if eerr != nil {
					errCh <- eerr
				} else if exit.Code != 0 {
					errCh <- fmt.Errorf("command exited with code %d", exit.Code)
				}
			}(w)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			if e != nil {
				return benchBackendReport{}, e
			}
		}
		parWall = time.Since(p0)
	}

	return benchBackendReport{
		Backend:        instBackend(rt),
		Tier:           uint8(tier),
		Iterations:     iters,
		Parallel:       parallelN,
		AvgCellRunMS:   float64(totalExec.Microseconds()) / float64(iters) / 1000.0,
		AvgBranchMS:    float64(totalBranch.Microseconds()) / float64(iters) / 1000.0,
		AvgRollbackMS:  float64(totalDestroy.Microseconds()) / float64(iters) / 1000.0,
		ParallelWallMS: float64(parWall.Microseconds()) / 1000.0,
	}, nil
}

func cmdBenchCompare(dir, stateDir, cacheDir, forcedBackend string, iters, parallelN int, asJSON bool, stdout io.Writer) error {
	benchWS, err := os.MkdirTemp("", "cells-bench-ws-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(benchWS)
	for i := 0; i < 4; i++ {
		_ = os.WriteFile(filepath.Join(benchWS, fmt.Sprintf("f%d.txt", i)), []byte("cells-compare-sample\n"), 0o644)
	}

	opts := []cells.Option{cells.WithWorkDir(dir)}
	if stateDir != "" {
		opts = append(opts, cells.WithStateDir(stateDir))
	}
	if cacheDir != "" {
		opts = append(opts, cells.WithCacheDir(cacheDir))
	}
	rt, err := cells.New(opts...)
	if err != nil {
		return err
	}
	allCaps, err := rt.Backends(context.Background())
	_ = rt.Close()
	if err != nil {
		return err
	}

	var backends []benchBackendReport
	for _, c := range allCaps {
		if forcedBackend != "" && !strings.EqualFold(c.Backend, forcedBackend) {
			continue
		}
		rep, rerr := runSingleBackendBench(benchWS, stateDir, cacheDir, c.Backend, cells.Tier(c.MaxTier), iters, parallelN)
		if rerr != nil {
			continue
		}
		backends = append(backends, rep)
	}

	artTmp, err := os.MkdirTemp("", "cells-bench-art-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(artTmp)
	cellFile := filepath.Join(artTmp, "sample.cell")
	ociDir := filepath.Join(artTmp, "oci")
	tPack0 := time.Now()
	_, packErr := format.Pack(benchWS, cellFile, format.PackOptions{Name: "sample", Compress: true})
	cellPackMS := float64(time.Since(tPack0).Microseconds()) / 1000.0
	var cellSize, ociSize int64
	var cellMatMS, ociMatMS float64
	if packErr == nil {
		if st, serr := os.Stat(cellFile); serr == nil {
			cellSize = st.Size()
		}
		if _, oerr := oci.ExportLayout(cellFile, ociDir); oerr == nil {
			_ = filepath.WalkDir(ociDir, func(p string, d os.DirEntry, werr error) error {
				if werr == nil && !d.IsDir() {
					if info, ierr := d.Info(); ierr == nil {
						ociSize += info.Size()
					}
				}
				return nil
			})
			tOci0 := time.Now()
			impCell := filepath.Join(artTmp, "imp.cell")
			if _, ierr := oci.ImportLayout(ociDir, impCell); ierr == nil {
				_ = format.Materialize(impCell, filepath.Join(artTmp, "oci-mat"))
			}
			ociMatMS = float64(time.Since(tOci0).Microseconds()) / 1000.0
		}
		tMat0 := time.Now()
		_ = format.Materialize(cellFile, filepath.Join(artTmp, "cell-mat"))
		cellMatMS = float64(time.Since(tMat0).Microseconds()) / 1000.0
	}

	type compareReport struct {
		Backends          []benchBackendReport `json:"backends"`
		CellBytes         int64                `json:"cell_bytes"`
		OCIBytes          int64                `json:"oci_bytes"`
		CellPackMS        float64              `json:"cell_pack_ms"`
		CellMaterializeMS float64              `json:"cell_materialize_ms"`
		OCIMaterializeMS  float64              `json:"oci_materialize_ms"`
	}
	out := compareReport{
		Backends:          backends,
		CellBytes:         cellSize,
		OCIBytes:          ociSize,
		CellPackMS:        cellPackMS,
		CellMaterializeMS: cellMatMS,
		OCIMaterializeMS:  ociMatMS,
	}
	if asJSON {
		return writeJSON(stdout, out)
	}
	for _, b := range out.Backends {
		fmt.Fprintf(stdout, "%-16s tier=%d run=%.2fms branch=%.2fms rollback=%.2fms parallel(%d)=%.2fms\n",
			b.Backend, b.Tier, b.AvgCellRunMS, b.AvgBranchMS, b.AvgRollbackMS, b.Parallel, b.ParallelWallMS)
	}
	fmt.Fprintf(stdout, "Artifact: .cell=%dB (pack=%.2fms mat=%.2fms) oci=%dB (import+mat=%.2fms)\n",
		out.CellBytes, out.CellPackMS, out.CellMaterializeMS, out.OCIBytes, out.OCIMaterializeMS)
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
