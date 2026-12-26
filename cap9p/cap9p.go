// Package cap9p implements a zero-GC Plan 9 9P2000.L synthetic capability
// namespace controller, wire client, and zero-copy CELLBIN\x01 mmap package
// server backed by embedded C23 sources compilable with ftlc.
package cap9p

import (
	"embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

//go:embed c23/* c23/include/ftl/*
var embeddedC23 embed.FS

// Linux 9P2000.L protocol opcodes (include/net/9p/9p.h).
const (
	MsgRlerror  uint8 = 7
	MsgTlopen   uint8 = 12
	MsgRlopen   uint8 = 13
	MsgTgetattr uint8 = 24
	MsgRgetattr uint8 = 25
	MsgTreaddir uint8 = 40
	MsgRreaddir uint8 = 41
	MsgTversion uint8 = 100
	MsgRversion uint8 = 101
	MsgTattach  uint8 = 104
	MsgRattach  uint8 = 105
	MsgTwalk    uint8 = 110
	MsgRwalk    uint8 = 111
	MsgTopen    uint8 = 112
	MsgRopen    uint8 = 113
	MsgTread    uint8 = 116
	MsgRread    uint8 = 117
	MsgTwrite   uint8 = 118
	MsgRwrite   uint8 = 119
	MsgTclunk   uint8 = 120
	MsgRclunk   uint8 = 121
)

// 9P2000.L Qid types and open flags.
const (
	QTFile uint8 = 0x00
	QTDir  uint8 = 0x80

	DotLRdonly uint32 = 00000000
	DotLWronly uint32 = 00000001
	DotLRdwr   uint32 = 00000002
	DotLTrunc  uint32 = 00001000

	DefaultMsize uint32 = 262144
	NoTag        uint16 = 0xFFFF
	NoFid        uint32 = 0xFFFFFFFF
)

// Common Linux errno codes returned inside 9P2000.L Rlerror frames.
const (
	ErrnoEPERM  uint32 = 1
	ErrnoENOENT uint32 = 2
	ErrnoEIO    uint32 = 5
	ErrnoEBADF  uint32 = 9
	ErrnoEACCES uint32 = 13
	ErrnoEISDIR uint32 = 21
	ErrnoEINVAL uint32 = 22
	ErrnoENOSYS uint32 = 38
)

// Lerror represents a 9P2000.L Rlerror response carrying a Linux errno code.
type Lerror struct {
	Code uint32
}

func (e *Lerror) Error() string {
	return fmt.Sprintf("cap9p: 9P2000.L Rlerror errno=%d", e.Code)
}

// IsErrno reports whether err is a 9P2000.L Rlerror with the given Linux errno value.
func IsErrno(err error, code uint32) bool {
	var le *Lerror
	return errors.As(err, &le) && le.Code == code
}

// Qid is the 13-byte Plan 9 unique server file identifier.
type Qid struct {
	Type    uint8
	Version uint32
	Path    uint64
}

// Dirent describes one entry returned by 9P2000.L Treaddir.
type Dirent struct {
	Qid    Qid
	Offset uint64
	Type   uint8
	Name   string
}

// Attr holds basic metadata returned by 9P2000.L Tgetattr.
type Attr struct {
	Valid uint64
	Qid   Qid
	Mode  uint32
	Size  uint64
}

func decodeQid(b []byte) Qid {
	return Qid{
		Type:    b[0],
		Version: binary.LittleEndian.Uint32(b[1:5]),
		Path:    binary.LittleEndian.Uint64(b[5:13]),
	}
}

// Client speaks 9P2000.L over any full-duplex io.ReadWriteCloser (e.g. AF_UNIX socketpair or virtio-9p stream).
type Client struct {
	mu      sync.Mutex
	rwc     io.ReadWriteCloser
	msize   uint32
	nextFid atomic.Uint32
	nextTag atomic.Uint32
}

// NewClient wraps rwc in a 9P2000.L client. Call Mount to perform Tversion + Tattach on fid 0.
func NewClient(rwc io.ReadWriteCloser) *Client {
	c := &Client{
		rwc:   rwc,
		msize: DefaultMsize,
	}
	c.nextFid.Store(1)
	return c
}

// Close closes the underlying transport stream.
func (c *Client) Close() error {
	return c.rwc.Close()
}

func (c *Client) allocTag() uint16 {
	t := uint16(c.nextTag.Add(1) & 0x7FFF)
	if t == 0 || t == NoTag {
		return 1
	}
	return t
}

func (c *Client) allocTempFid() uint32 {
	// Cycle ephemeral fids across [1..24] so repeated ReadFile/WriteFile calls
	// fit comfortably inside compact fixed-size 32-fid C23 capability servers.
	n := c.nextFid.Add(1)
	return 1 + (n % 24)
}

func (c *Client) rpc(msgType uint8, tag uint16, body []byte) (uint8, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	total := uint32(7 + len(body))
	frame := make([]byte, total)
	binary.LittleEndian.PutUint32(frame[0:4], total)
	frame[4] = msgType
	binary.LittleEndian.PutUint16(frame[5:7], tag)
	copy(frame[7:], body)

	if _, err := c.rwc.Write(frame); err != nil {
		return 0, nil, fmt.Errorf("cap9p: write op %d: %w", msgType, err)
	}

	var rhdr [7]byte
	if _, err := io.ReadFull(c.rwc, rhdr[:]); err != nil {
		return 0, nil, fmt.Errorf("cap9p: read response header: %w", err)
	}
	rsz := binary.LittleEndian.Uint32(rhdr[0:4])
	rtype := rhdr[4]
	rtag := binary.LittleEndian.Uint16(rhdr[5:7])
	if rsz < 7 || rsz > DefaultMsize+64 {
		return 0, nil, fmt.Errorf("cap9p: invalid response frame size %d", rsz)
	}
	rbody := make([]byte, rsz-7)
	if len(rbody) > 0 {
		if _, err := io.ReadFull(c.rwc, rbody); err != nil {
			return 0, nil, fmt.Errorf("cap9p: read response body: %w", err)
		}
	}
	if rtag != tag {
		return 0, nil, fmt.Errorf("cap9p: tag mismatch got %d want %d", rtag, tag)
	}
	if rtype == MsgRlerror {
		if len(rbody) < 4 {
			return 0, nil, &Lerror{Code: ErrnoEIO}
		}
		return 0, nil, &Lerror{Code: binary.LittleEndian.Uint32(rbody[0:4])}
	}
	return rtype, rbody, nil
}

// Version negotiates protocol version ("9P2000.L") and maximum frame size.
func (c *Client) Version(wantMsize uint32) (uint32, string, error) {
	if wantMsize == 0 {
		wantMsize = DefaultMsize
	}
	const ver = "9P2000.L"
	body := make([]byte, 4+2+len(ver))
	binary.LittleEndian.PutUint32(body[0:4], wantMsize)
	binary.LittleEndian.PutUint16(body[4:6], uint16(len(ver)))
	copy(body[6:], ver)

	rtype, rbody, err := c.rpc(MsgTversion, NoTag, body)
	if err != nil {
		return 0, "", err
	}
	if rtype != MsgRversion || len(rbody) < 6 {
		return 0, "", fmt.Errorf("cap9p: unexpected Rversion type=%d len=%d", rtype, len(rbody))
	}
	gotMsize := binary.LittleEndian.Uint32(rbody[0:4])
	vlen := int(binary.LittleEndian.Uint16(rbody[4:6]))
	if 6+vlen > len(rbody) {
		return 0, "", errors.New("cap9p: truncated Rversion string")
	}
	gotVer := string(rbody[6 : 6+vlen])
	if gotVer != "9P2000.L" {
		return 0, gotVer, fmt.Errorf("cap9p: server rejected 9P2000.L (got %q)", gotVer)
	}
	c.msize = gotMsize
	return gotMsize, gotVer, nil
}

// Attach attaches rootFid (conventionally 0) to the capability server's root directory.
func (c *Client) Attach(rootFid uint32, uname, aname string) (Qid, error) {
	body := make([]byte, 4+4+2+len(uname)+2+len(aname)+4)
	p := 0
	binary.LittleEndian.PutUint32(body[p:p+4], rootFid)
	p += 4
	binary.LittleEndian.PutUint32(body[p:p+4], NoFid)
	p += 4
	binary.LittleEndian.PutUint16(body[p:p+2], uint16(len(uname)))
	p += 2
	copy(body[p:], uname)
	p += len(uname)
	binary.LittleEndian.PutUint16(body[p:p+2], uint16(len(aname)))
	p += 2
	copy(body[p:], aname)
	p += len(aname)
	binary.LittleEndian.PutUint32(body[p:p+4], 0) // n_uname

	rtype, rbody, err := c.rpc(MsgTattach, c.allocTag(), body)
	if err != nil {
		return Qid{}, err
	}
	if rtype != MsgRattach || len(rbody) < 13 {
		return Qid{}, fmt.Errorf("cap9p: unexpected Rattach type=%d len=%d", rtype, len(rbody))
	}
	return decodeQid(rbody[0:13]), nil
}

// Mount performs Tversion("9P2000.L") and Tattach(fid=0) on the synthetic root.
func (c *Client) Mount(wantMsize uint32) (Qid, error) {
	if _, _, err := c.Version(wantMsize); err != nil {
		return Qid{}, err
	}
	return c.Attach(0, "cell", "")
}

// Walk traverses path elements from baseFid and binds the destination to newFid.
func (c *Client) Walk(baseFid, newFid uint32, elems ...string) ([]Qid, error) {
	sz := 4 + 4 + 2
	for _, e := range elems {
		sz += 2 + len(e)
	}
	body := make([]byte, sz)
	binary.LittleEndian.PutUint32(body[0:4], baseFid)
	binary.LittleEndian.PutUint32(body[4:8], newFid)
	binary.LittleEndian.PutUint16(body[8:10], uint16(len(elems)))
	p := 10
	for _, e := range elems {
		binary.LittleEndian.PutUint16(body[p:p+2], uint16(len(e)))
		p += 2
		copy(body[p:], e)
		p += len(e)
	}

	rtype, rbody, err := c.rpc(MsgTwalk, c.allocTag(), body)
	if err != nil {
		return nil, err
	}
	if rtype != MsgRwalk || len(rbody) < 2 {
		return nil, fmt.Errorf("cap9p: unexpected Rwalk type=%d len=%d", rtype, len(rbody))
	}
	nwqid := int(binary.LittleEndian.Uint16(rbody[0:2]))
	if 2+nwqid*13 > len(rbody) {
		return nil, errors.New("cap9p: truncated Rwalk qids")
	}
	qids := make([]Qid, nwqid)
	for i := 0; i < nwqid; i++ {
		qids[i] = decodeQid(rbody[2+i*13 : 2+(i+1)*13])
	}
	if nwqid != len(elems) {
		return qids, &Lerror{Code: ErrnoENOENT}
	}
	return qids, nil
}

// Lopen opens fid using 9P2000.L DotL* open flags.
func (c *Client) Lopen(fid, flags uint32) (Qid, uint32, error) {
	var body [8]byte
	binary.LittleEndian.PutUint32(body[0:4], fid)
	binary.LittleEndian.PutUint32(body[4:8], flags)

	rtype, rbody, err := c.rpc(MsgTlopen, c.allocTag(), body[:])
	if err != nil {
		return Qid{}, 0, err
	}
	if rtype != MsgRlopen || len(rbody) < 17 {
		return Qid{}, 0, fmt.Errorf("cap9p: unexpected Rlopen type=%d len=%d", rtype, len(rbody))
	}
	return decodeQid(rbody[0:13]), binary.LittleEndian.Uint32(rbody[13:17]), nil
}

// Getattr queries basic inode attributes via 9P2000.L Tgetattr.
func (c *Client) Getattr(fid uint32) (Attr, error) {
	var body [12]byte
	binary.LittleEndian.PutUint32(body[0:4], fid)
	binary.LittleEndian.PutUint64(body[4:12], 0x07FF)

	rtype, rbody, err := c.rpc(MsgTgetattr, c.allocTag(), body[:])
	if err != nil {
		return Attr{}, err
	}
	if rtype != MsgRgetattr || len(rbody) < 65 {
		return Attr{}, fmt.Errorf("cap9p: unexpected Rgetattr type=%d len=%d", rtype, len(rbody))
	}
	return Attr{
		Valid: binary.LittleEndian.Uint64(rbody[0:8]),
		Qid:   decodeQid(rbody[8:21]),
		Mode:  binary.LittleEndian.Uint32(rbody[21:25]),
		Size:  binary.LittleEndian.Uint64(rbody[49:57]),
	}, nil
}

// Readdir lists directory entries on an opened directory fid.
func (c *Client) Readdir(fid uint32, offset uint64, count uint32) ([]Dirent, error) {
	if count == 0 {
		count = 2000
	}
	var body [16]byte
	binary.LittleEndian.PutUint32(body[0:4], fid)
	binary.LittleEndian.PutUint64(body[4:12], offset)
	binary.LittleEndian.PutUint32(body[12:16], count)

	rtype, rbody, err := c.rpc(MsgTreaddir, c.allocTag(), body[:])
	if err != nil {
		return nil, err
	}
	if rtype != MsgRreaddir || len(rbody) < 4 {
		return nil, fmt.Errorf("cap9p: unexpected Rreaddir type=%d len=%d", rtype, len(rbody))
	}
	dlen := int(binary.LittleEndian.Uint32(rbody[0:4]))
	if 4+dlen > len(rbody) {
		return nil, errors.New("cap9p: truncated Rreaddir data")
	}
	buf := rbody[4 : 4+dlen]
	var out []Dirent
	for p := 0; p < len(buf); {
		if p+24 > len(buf) {
			return nil, errors.New("cap9p: short dirent header")
		}
		q := decodeQid(buf[p : p+13])
		noff := binary.LittleEndian.Uint64(buf[p+13 : p+21])
		dtype := buf[p+21]
		nlen := int(binary.LittleEndian.Uint16(buf[p+22 : p+24]))
		p += 24
		if p+nlen > len(buf) {
			return nil, errors.New("cap9p: short dirent name")
		}
		out = append(out, Dirent{
			Qid:    q,
			Offset: noff,
			Type:   dtype,
			Name:   string(buf[p : p+nlen]),
		})
		p += nlen
	}
	return out, nil
}

// Read reads up to count bytes at offset from an opened fid.
func (c *Client) Read(fid uint32, offset uint64, count uint32) ([]byte, error) {
	maxChunk := c.msize - 11
	if count > maxChunk {
		count = maxChunk
	}
	var body [16]byte
	binary.LittleEndian.PutUint32(body[0:4], fid)
	binary.LittleEndian.PutUint64(body[4:12], offset)
	binary.LittleEndian.PutUint32(body[12:16], count)

	rtype, rbody, err := c.rpc(MsgTread, c.allocTag(), body[:])
	if err != nil {
		return nil, err
	}
	if rtype != MsgRread || len(rbody) < 4 {
		return nil, fmt.Errorf("cap9p: unexpected Rread type=%d len=%d", rtype, len(rbody))
	}
	n := int(binary.LittleEndian.Uint32(rbody[0:4]))
	if 4+n > len(rbody) {
		return nil, errors.New("cap9p: truncated Rread payload")
	}
	out := make([]byte, n)
	copy(out, rbody[4:4+n])
	return out, nil
}

// Write writes data at offset to an opened fid.
func (c *Client) Write(fid uint32, offset uint64, data []byte) (uint32, error) {
	body := make([]byte, 16+len(data))
	binary.LittleEndian.PutUint32(body[0:4], fid)
	binary.LittleEndian.PutUint64(body[4:12], offset)
	binary.LittleEndian.PutUint32(body[12:16], uint32(len(data)))
	copy(body[16:], data)

	rtype, rbody, err := c.rpc(MsgTwrite, c.allocTag(), body)
	if err != nil {
		return 0, err
	}
	if rtype != MsgRwrite || len(rbody) < 4 {
		return 0, fmt.Errorf("cap9p: unexpected Rwrite type=%d len=%d", rtype, len(rbody))
	}
	return binary.LittleEndian.Uint32(rbody[0:4]), nil
}

// Clunk releases fid on the capability server.
func (c *Client) Clunk(fid uint32) error {
	var body [4]byte
	binary.LittleEndian.PutUint32(body[0:4], fid)
	rtype, _, err := c.rpc(MsgTclunk, c.allocTag(), body[:])
	if err != nil {
		return err
	}
	if rtype != MsgRclunk {
		return fmt.Errorf("cap9p: unexpected Rclunk type=%d", rtype)
	}
	return nil
}

// ReadFile walks from root fid 0 to elems, opens RDONLY, reads all bytes until EOF, and clunks.
func (c *Client) ReadFile(elems ...string) ([]byte, error) {
	fid := c.allocTempFid()
	if _, err := c.Walk(0, fid, elems...); err != nil {
		return nil, err
	}
	defer func() { _ = c.Clunk(fid) }()

	if _, _, err := c.Lopen(fid, DotLRdonly); err != nil {
		return nil, err
	}
	var all []byte
	chunk := c.msize - 11
	if chunk > 65536 {
		chunk = 65536
	}
	for off := uint64(0); ; {
		part, err := c.Read(fid, off, chunk)
		if err != nil {
			return nil, err
		}
		if len(part) == 0 {
			break
		}
		all = append(all, part...)
		off += uint64(len(part))
		if uint32(len(part)) < chunk {
			break
		}
	}
	return all, nil
}

// WriteFile walks from root fid 0 to elems, opens WRONLY, writes data, and clunks.
func (c *Client) WriteFile(data []byte, elems ...string) error {
	fid := c.allocTempFid()
	if _, err := c.Walk(0, fid, elems...); err != nil {
		return err
	}
	defer func() { _ = c.Clunk(fid) }()

	if _, _, err := c.Lopen(fid, DotLWronly); err != nil {
		return err
	}
	_, err := c.Write(fid, 0, data)
	return err
}

// FTLCBinaryReceipt records build size and --facts allocation audit for one C23 binary.
type FTLCBinaryReceipt struct {
	Name                string
	BinaryPath          string
	FactsPath           string
	BinaryBytes         int64
	TotalFunctions      int
	UserFunctions       int
	AllocatingFunctions []string
}

// FTLCBundle holds both compiled C23 binaries (cellbin_mmap and cap9p).
type FTLCBundle struct {
	CellbinMmap FTLCBinaryReceipt
	Cap9P       FTLCBinaryReceipt
}

type ftlcFactsFile struct {
	Functions []struct {
		Name      string          `json:"name"`
		Runtime   bool            `json:"runtime"`
		Allocates json.RawMessage `json:"allocates"`
	} `json:"functions"`
}

// FindFTLC locates the ftlc C23 compiler via $FTLC, PATH, ~/.ftlc/bin/ftlc,
// or ~/.local/bin/ftlc.
func FindFTLC() (string, error) {
	if env := strings.TrimSpace(os.Getenv("FTLC")); env != "" {
		if env == "none" || env == "off" {
			return "", errors.New("ftlc disabled via FTLC=" + env)
		}
		if st, err := os.Stat(env); err == nil && !st.IsDir() {
			return env, nil
		}
		return "", fmt.Errorf("FTLC=%q not found", env)
	}
	if p, err := exec.LookPath("ftlc"); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, cand := range []string{
			filepath.Join(home, ".ftlc", "bin", "ftlc"),
			filepath.Join(home, ".local", "bin", "ftlc"),
		} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, nil
			}
		}
	}
	return "", errors.New("ftlc compiler not found in $FTLC, PATH, ~/.ftlc/bin/ftlc, or ~/.local/bin/ftlc")
}

// WriteEmbeddedC23 unpacks the embedded C23 sources into dir.
func WriteEmbeddedC23(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "include", "ftl"), 0o755); err != nil {
		return err
	}
	files := []string{
		"include/ftl/sha256.h",
		"cellbin_vfs.h",
		"cells_seccomp_bpf.h",
		"cellbin_mmap.c",
		"cap9p.c",
	}
	for _, rel := range files {
		raw, err := embeddedC23.ReadFile("c23/" + rel)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func compileOneFTLC(ftlcPath, srcDir, outDir, name, cFile string) (FTLCBinaryReceipt, error) {
	binPath := filepath.Join(outDir, name)
	factsPath := filepath.Join(outDir, name+"_facts.json")
	cmd := exec.Command(
		ftlcPath,
		"-std=gnu23", "-O3", "-march=native",
		"-Wall", "-Wextra", "-Werror",
		"-I", filepath.Join(srcDir, "include"),
		"--facts="+factsPath,
		"-o", binPath,
		filepath.Join(srcDir, cFile),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return FTLCBinaryReceipt{}, fmt.Errorf("ftlc compile %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	st, err := os.Stat(binPath)
	if err != nil {
		return FTLCBinaryReceipt{}, err
	}
	rawFacts, err := os.ReadFile(factsPath)
	if err != nil {
		return FTLCBinaryReceipt{}, err
	}
	var doc ftlcFactsFile
	if err := json.Unmarshal(rawFacts, &doc); err != nil {
		return FTLCBinaryReceipt{}, err
	}
	rec := FTLCBinaryReceipt{
		Name:           name,
		BinaryPath:     binPath,
		FactsPath:      factsPath,
		BinaryBytes:    st.Size(),
		TotalFunctions: len(doc.Functions),
	}
	for _, fn := range doc.Functions {
		if !fn.Runtime {
			rec.UserFunctions++
		}
		trimmed := strings.TrimSpace(string(fn.Allocates))
		if trimmed != "" && trimmed != "null" {
			rec.AllocatingFunctions = append(rec.AllocatingFunctions, fn.Name)
		}
	}
	return rec, nil
}

// BuildFTLCBinaries compiles cellbin_mmap and cap9p into outDir and audits both --facts files.
func BuildFTLCBinaries(outDir string) (FTLCBundle, error) {
	ftlcPath, err := FindFTLC()
	if err != nil {
		return FTLCBundle{}, err
	}
	srcDir := filepath.Join(outDir, "src")
	if err := WriteEmbeddedC23(srcDir); err != nil {
		return FTLCBundle{}, err
	}
	cbRec, err := compileOneFTLC(ftlcPath, srcDir, outDir, "cellbin_mmap", "cellbin_mmap.c")
	if err != nil {
		return FTLCBundle{}, err
	}
	p9Rec, err := compileOneFTLC(ftlcPath, srcDir, outDir, "cap9p", "cap9p.c")
	if err != nil {
		return FTLCBundle{}, err
	}
	return FTLCBundle{CellbinMmap: cbRec, Cap9P: p9Rec}, nil
}
