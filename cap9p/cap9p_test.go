package cap9p

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/odvcencio/cells/format"
)

func TestWireClientRoundtripInMemory(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	// Minimal in-memory 9P2000.L responder for Tversion + Tattach + Twalk + Tlopen + Tread + Tclunk.
	done := make(chan struct{})
	go func() {
		defer close(done)
		var hdr [7]byte
		for {
			if _, err := io.ReadFull(sConn, hdr[:]); err != nil {
				return
			}
			sz := binary.LittleEndian.Uint32(hdr[0:4])
			op := hdr[4]
			tag := binary.LittleEndian.Uint16(hdr[5:7])
			body := make([]byte, sz-7)
			if len(body) > 0 {
				if _, err := io.ReadFull(sConn, body); err != nil {
					return
				}
			}
			writeResp := func(rop uint8, rbody []byte) {
				f := make([]byte, 7+len(rbody))
				binary.LittleEndian.PutUint32(f[0:4], uint32(len(f)))
				f[4] = rop
				binary.LittleEndian.PutUint16(f[5:7], tag)
				copy(f[7:], rbody)
				_, _ = sConn.Write(f)
			}
			switch op {
			case MsgTversion:
				rb := make([]byte, 4+2+8)
				binary.LittleEndian.PutUint32(rb[0:4], 65536)
				binary.LittleEndian.PutUint16(rb[4:6], 8)
				copy(rb[6:], "9P2000.L")
				writeResp(MsgRversion, rb)
			case MsgTattach:
				var rb [13]byte
				rb[0] = QTDir
				writeResp(MsgRattach, rb[:])
			case MsgTwalk:
				rb := make([]byte, 2+13)
				binary.LittleEndian.PutUint16(rb[0:2], 1)
				rb[2] = QTFile
				writeResp(MsgRwalk, rb)
			case MsgTlopen:
				var rb [17]byte
				binary.LittleEndian.PutUint32(rb[13:17], 65512)
				writeResp(MsgRlopen, rb[:])
			case MsgTread:
				const msg = "123456789\n"
				rb := make([]byte, 4+len(msg))
				binary.LittleEndian.PutUint32(rb[0:4], uint32(len(msg)))
				copy(rb[4:], msg)
				writeResp(MsgRread, rb)
			case MsgTclunk:
				writeResp(MsgRclunk, nil)
			}
		}
	}()

	cli := NewClient(cConn)
	if _, err := cli.Mount(65536); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	got, err := cli.ReadFile("clock")
	if err != nil {
		t.Fatalf("ReadFile(clock): %v", err)
	}
	if string(got) != "123456789\n" {
		t.Fatalf("ReadFile(clock) = %q, want %q", string(got), "123456789\n")
	}
	_ = cConn.Close()
	<-done
}

func TestFTLCZeroAllocAnd32MiBCellbinAnd9P2000LServer(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("C23 ftlc Linux x86-64 test skipped on non-linux/amd64")
	}
	if _, err := FindFTLC(); err != nil {
		t.Skipf("skipping ftlc C23 build check: %v", err)
	}

	tmp := t.TempDir()
	bundle, err := BuildFTLCBinaries(tmp)
	if err != nil {
		t.Fatalf("BuildFTLCBinaries: %v", err)
	}

	// 1. Assert ftlc --facts proves ZERO heap allocations across 100% of functions in both binaries!
	if len(bundle.CellbinMmap.AllocatingFunctions) != 0 {
		t.Fatalf("cellbin_mmap has heap-allocating functions: %v", bundle.CellbinMmap.AllocatingFunctions)
	}
	if len(bundle.Cap9P.AllocatingFunctions) != 0 {
		t.Fatalf("cap9p has heap-allocating functions: %v", bundle.Cap9P.AllocatingFunctions)
	}

	// 2. Generate real 32 MiB page-aligned CELLBIN\x01 .cell artifact via C23 cellbin_mmap --gen
	//    and assert 100% wire compatibility with Go cells/format.Verify!
	cell32Path := filepath.Join(tmp, "pkg32m.cell")
	if out, err := exec.Command(bundle.CellbinMmap.BinaryPath, "--gen", cell32Path).CombinedOutput(); err != nil {
		t.Fatalf("cellbin_mmap --gen: %v (%s)", err, string(out))
	}
	art, err := format.Verify(cell32Path, format.VerifyOptions{})
	if err != nil {
		t.Fatalf("format.Verify on C23-generated 32 MiB .cell failed: %v", err)
	}
	if art.Header.UnpackedBytes != 32<<20 {
		t.Fatalf("UnpackedBytes = %d, want %d", art.Header.UnpackedBytes, 32<<20)
	}

	// 3. Reverse parity: pack a directory via Go cells/format.Pack and verify via C23 cellbin_mmap --verify
	//    (which also runs the 1-bit MAP_PRIVATE tamper fail-closed -EIO self-test).
	goSrc := filepath.Join(tmp, "gosrc")
	if err := os.MkdirAll(filepath.Join(goSrc, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}
	samplePayload := make([]byte, 8192)
	for i := range samplePayload {
		samplePayload[i] = byte(i*29 + 7)
	}
	if err := os.WriteFile(filepath.Join(goSrc, "cfg", "policy.dat"), samplePayload, 0o644); err != nil {
		t.Fatal(err)
	}
	goCellPath := filepath.Join(tmp, "gopacked.cell")
	if _, err := format.Pack(goSrc, goCellPath, format.PackOptions{
		Name:     "go-to-c23-parity",
		Profile:  "dev",
		Compress: false,
	}); err != nil {
		t.Fatalf("format.Pack: %v", err)
	}
	verOut, err := exec.Command(bundle.CellbinMmap.BinaryPath, "--verify", goCellPath).CombinedOutput()
	if err != nil {
		t.Fatalf("cellbin_mmap --verify on Go-packed .cell failed: %v\n%s", err, string(verOut))
	}
	if !strings.Contains(string(verOut), "VERIFY_OK") || !strings.Contains(string(verOut), "TAMPER_TEST_OK") {
		t.Fatalf("unexpected cellbin_mmap --verify output:\n%s", string(verOut))
	}

	// 4. Launch live cross-process C23 cap9p (--serve-fd) over AF_UNIX socketpair and drive via Go 9P2000.L Client!
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sess, err := StartServer(ctx, bundle.Cap9P.BinaryPath, cell32Path)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer sess.Close()
	cli := sess.Client

	// (a) Treaddir("/") must expose ctl, clock, env, net, pkg.
	rootFid := uint32(29)
	if _, err := cli.Walk(0, rootFid); err != nil {
		t.Fatalf("Walk root clone: %v", err)
	}
	if _, _, err := cli.Lopen(rootFid, DotLRdonly); err != nil {
		t.Fatalf("Lopen root: %v", err)
	}
	ents, err := cli.Readdir(rootFid, 0, 1024)
	if err != nil {
		t.Fatalf("Readdir(/): %v", err)
	}
	_ = cli.Clunk(rootFid)
	if len(ents) != 5 {
		t.Fatalf("Readdir(/) count = %d, want 5 (%+v)", len(ents), ents)
	}

	// (b) Deterministic /clock steering & monotonic limit ratchet via /ctl.
	if err := cli.WriteFile([]byte("clock freeze 1700000000500"), "ctl"); err != nil {
		t.Fatalf("WriteFile(ctl clock freeze): %v", err)
	}
	clkBytes, err := cli.ReadFile("clock")
	if err != nil {
		t.Fatalf("ReadFile(clock): %v", err)
	}
	if strings.TrimSpace(string(clkBytes)) != "1700000000500" {
		t.Fatalf("/clock = %q, want 1700000000500", string(clkBytes))
	}
	if err := cli.WriteFile([]byte("clock advance 500"), "ctl"); err != nil {
		t.Fatalf("WriteFile(ctl clock advance): %v", err)
	}
	clkBytes, err = cli.ReadFile("clock")
	if err != nil || strings.TrimSpace(string(clkBytes)) != "1700000001000" {
		t.Fatalf("/clock after advance = %q (err=%v), want 1700000001000", string(clkBytes), err)
	}
	if err := cli.WriteFile([]byte("limit max_pids 128"), "ctl"); err != nil {
		t.Fatalf("tighten max_pids: %v", err)
	}
	if err := cli.WriteFile([]byte("limit max_pids 256"), "ctl"); !IsErrno(err, ErrnoEPERM) {
		t.Fatalf("expected EPERM when raising max_pids above tightened ratchet, got %v", err)
	}

	// (c) /env & /env/CELLS_TIER read + update.
	tierBytes, err := cli.ReadFile("env", "CELLS_TIER")
	if err != nil || strings.TrimSpace(string(tierBytes)) != "1" {
		t.Fatalf("/env/CELLS_TIER = %q (err=%v), want 1", string(tierBytes), err)
	}
	if err := cli.WriteFile([]byte("CELLS_PROFILE=hardened-9p\n"), "env"); err != nil {
		t.Fatalf("WriteFile(/env): %v", err)
	}
	profBytes, err := cli.ReadFile("env", "CELLS_PROFILE")
	if err != nil || strings.TrimSpace(string(profBytes)) != "hardened-9p" {
		t.Fatalf("/env/CELLS_PROFILE = %q (err=%v), want hardened-9p", string(profBytes), err)
	}

	// (d) /net/allowlist gateway validation (rejects loopback & CGNAT 100.64.0.0/10) + net freeze seal.
	if err := cli.WriteFile([]byte("https://api.anthropic.com/v1/\n"), "net", "allowlist"); err != nil {
		t.Fatalf("allowlist valid host: %v", err)
	}
	if err := cli.WriteFile([]byte("http://127.0.0.1:8080/\n"), "net", "allowlist"); !IsErrno(err, ErrnoEINVAL) {
		t.Fatalf("expected EINVAL on loopback allowlist rule, got %v", err)
	}
	if err := cli.WriteFile([]byte("https://100.64.42.1/internal\n"), "net", "allowlist"); !IsErrno(err, ErrnoEINVAL) {
		t.Fatalf("expected EINVAL on CGNAT 100.64.0.0/10 allowlist rule, got %v", err)
	}
	if err := cli.WriteFile([]byte("net freeze"), "ctl"); err != nil {
		t.Fatalf("net freeze: %v", err)
	}
	if err := cli.WriteFile([]byte("https://example.com/\n"), "net", "allowlist"); !IsErrno(err, ErrnoEPERM) {
		t.Fatalf("expected EPERM on frozen /net/allowlist write, got %v", err)
	}

	// (e) Zero-copy /pkg/pkg/data_042.bin read via 9P2000.L + SHA-256 verification against format.Artifact TOC!
	var wantSHA string
	for _, ent := range art.Entries {
		if ent.Path == "pkg/data_042.bin" {
			wantSHA = ent.SHA256
			break
		}
	}
	if wantSHA == "" {
		t.Fatal("pkg/data_042.bin not found in 32 MiB .cell TOC")
	}

	pkgFid := uint32(30)
	if _, err := cli.Walk(0, pkgFid, "pkg", "pkg", "data_042.bin"); err != nil {
		t.Fatalf("Walk(/pkg/pkg/data_042.bin): %v", err)
	}
	attr, err := cli.Getattr(pkgFid)
	if err != nil {
		t.Fatalf("Getattr(/pkg/pkg/data_042.bin): %v", err)
	}
	if attr.Size != 65536 {
		t.Fatalf("Getattr size = %d, want 65536", attr.Size)
	}
	_ = cli.Clunk(pkgFid)

	pkgBytes, err := cli.ReadFile("pkg", "pkg", "data_042.bin")
	if err != nil {
		t.Fatalf("ReadFile(/pkg/pkg/data_042.bin): %v", err)
	}
	if len(pkgBytes) != 65536 {
		t.Fatalf("len(pkgBytes) = %d, want 65536", len(pkgBytes))
	}
	sum := sha256.Sum256(pkgBytes)
	gotSHA := "sha256:" + hex.EncodeToString(sum[:])
	if gotSHA != wantSHA {
		t.Fatalf("/pkg/pkg/data_042.bin digest = %s, want %s", gotSHA, wantSHA)
	}
}
