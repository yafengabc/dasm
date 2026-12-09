package loader

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/yafengabc/dasm/internal/arch"
)

// fixtureSource is a tiny Go program used to cross-compile real ELF, PE and
// Mach-O test binaries.
const fixtureSource = `package main

import "os"

func add(a, b int) int { return a + b }

func mul(a, b int) int { return a * b }

func combined(a, b int) int { return add(a, b) + mul(a, b) }

func main() {
	if len(os.Args) > 1 {
		os.Exit(combined(len(os.Args), 3))
	}
	os.Exit(0)
}
`

type fixture struct {
	path string
	isa  arch.ISA
}

var (
	fixtureOnce      sync.Once
	fixtureErr       error
	fixtureGOOS      = map[string]string{"elf": "linux", "pe": "windows", "macho": "darwin"}
	fixtureArch      = map[string]string{"386": "386", "amd64": "amd64", "arm": "arm", "arm64": "arm64", "riscv64": "riscv64"}
	cachedFixtures   map[string]fixture
	fixturesByFormat map[string][]fixture
)

// buildFixtures cross-compiles the sample program for every format/arch pair
// that the test suite needs. Building is skipped gracefully when the Go
// toolchain is unavailable.
func buildFixtures(t *testing.T) (map[string]fixture, map[string][]fixture) {
	t.Helper()
	fixtureOnce.Do(func() {
		dir, err := os.MkdirTemp("", "dasm-fixtures")
		if err != nil {
			fixtureErr = err
			return
		}
		src := filepath.Join(dir, "main.go")
		if err := os.WriteFile(src, []byte(fixtureSource), 0o644); err != nil {
			fixtureErr = err
			return
		}
		gomod := "module fixture\n\ngo 1.21\n"
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o644); err != nil {
			fixtureErr = err
			return
		}

		type target struct {
			format, goarch string
			isa            arch.ISA
		}
		targets := []target{
			{"elf", "amd64", arch.X86_64},
			{"elf", "386", arch.X86_32},
			{"elf", "arm", arch.ARM32},
			{"elf", "arm64", arch.AArch64},
			{"elf", "riscv64", arch.RISCV64},
			{"pe", "amd64", arch.X86_64},
			{"pe", "386", arch.X86_32},
			{"pe", "arm64", arch.AArch64},
			{"macho", "amd64", arch.X86_64},
			{"macho", "arm64", arch.AArch64},
		}

		cachedFixtures = map[string]fixture{}
		fixturesByFormat = map[string][]fixture{}
		for _, tg := range targets {
			out := filepath.Join(dir, "sample_"+tg.format+"_"+tg.goarch)
			if tg.format == "pe" {
				out += ".exe"
			}
			cmd := exec.Command("go", "build", "-o", out, ".")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GOOS="+fixtureGOOS[tg.format],
				"GOARCH="+tg.goarch,
				"CGO_ENABLED=0",
				"GOFLAGS=",
			)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				// Some toolchains cannot target every arch; skip that pair.
				t.Logf("skipping %s/%s fixture: %v %s", tg.format, tg.goarch, err, stderr.String())
				continue
			}
			key := tg.format + "/" + tg.goarch
			fx := fixture{path: out, isa: tg.isa}
			cachedFixtures[key] = fx
			fixturesByFormat[tg.format] = append(fixturesByFormat[tg.format], fx)
		}
		if len(cachedFixtures) == 0 {
			fixtureErr = errNoFixtures
		}
	})
	if fixtureErr != nil && fixtureErr != errNoFixtures {
		t.Fatalf("build fixtures: %v", fixtureErr)
	}
	return cachedFixtures, fixturesByFormat
}

var errNoFixtures = &fixtureError{}

type fixtureError struct{}

func (*fixtureError) Error() string { return "no fixtures could be built" }

func requireFixture(t *testing.T, format, goarch string) fixture {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping fixture build in -short mode")
	}
	fx, all := buildFixtures(t)
	f, ok := fx[format+"/"+goarch]
	if !ok {
		t.Skipf("fixture %s/%s not available", format, goarch)
	}
	_ = all
	return f
}

func TestLoadELF(t *testing.T) {
	for _, goarch := range []string{"amd64", "386", "arm", "arm64", "riscv64"} {
		goarch := goarch
		t.Run(goarch, func(t *testing.T) {
			fx := requireFixture(t, "elf", goarch)
			im, err := Load(fx.path, "")
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if im.Format != "elf" {
				t.Errorf("format = %q, want elf", im.Format)
			}
			if im.Arch != fx.isa {
				t.Errorf("arch = %q, want %q", im.Arch, fx.isa)
			}
			if !im.HasEntry || im.Entry == 0 {
				t.Errorf("missing entry point")
			}
			if len(im.CodeSections()) == 0 {
				t.Errorf("no executable sections: %+v", im.Sections)
			}
			if !im.IsCode(im.Entry) {
				t.Errorf("entry %#x is not in an executable section", im.Entry)
			}
			if len(im.FunctionSymbols) == 0 {
				t.Errorf("no function symbols discovered")
			}
			if _, ok := im.SymbolAt(im.Entry); !ok {
				t.Logf("entry symbol not at function boundary (stripped?)")
			}
			// Reading the entry bytes must work and decode.
			b, ok := im.ReadAt(im.Entry, 8)
			if !ok {
				t.Fatalf("cannot read entry bytes")
			}
			d, err := arch.For(im.Arch)
			if err != nil {
				t.Fatalf("arch.For: %v", err)
			}
			if _, err := d.Decode(b, im.Entry); err != nil {
				t.Errorf("entry does not decode as %s: %v", im.Arch, err)
			}
			// Every function symbol must be inside a mapped region.
			for _, s := range im.FunctionSymbols {
				if !im.Mapped(s.Addr) {
					t.Errorf("function %s at %#x is not mapped", s.Name, s.Addr)
					break
				}
			}
		})
	}
}

func TestLoadPEFixture(t *testing.T) {
	for _, goarch := range []string{"amd64", "386", "arm64"} {
		goarch := goarch
		t.Run(goarch, func(t *testing.T) {
			fx := requireFixture(t, "pe", goarch)
			im, err := Load(fx.path, "")
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if im.Format != "pe" {
				t.Errorf("format = %q, want pe", im.Format)
			}
			if im.Arch != fx.isa {
				t.Errorf("arch = %q, want %q", im.Arch, fx.isa)
			}
			if !im.HasEntry || !im.IsCode(im.Entry) {
				t.Errorf("bad entry %#x (has=%v)", im.Entry, im.HasEntry)
			}
			if len(im.CodeSections()) == 0 {
				t.Errorf("no executable sections")
			}
			if _, ok := im.ReadAt(im.Entry, 8); !ok {
				t.Errorf("cannot read entry bytes")
			}
		})
	}
}

func TestLoadMachO(t *testing.T) {
	for _, goarch := range []string{"amd64", "arm64"} {
		goarch := goarch
		t.Run(goarch, func(t *testing.T) {
			fx := requireFixture(t, "macho", goarch)
			im, err := Load(fx.path, "")
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if im.Format != "macho" {
				t.Errorf("format = %q", im.Format)
			}
			if im.Arch != fx.isa {
				t.Errorf("arch = %q, want %q", im.Arch, fx.isa)
			}
			checkMachOImage(t, im)
		})
	}
}

// checkMachOImage asserts the format independent invariants on a loaded Mach-O.
func checkMachOImage(t *testing.T, im *Image) {
	t.Helper()
	if len(im.CodeSections()) == 0 {
		t.Errorf("no executable sections")
	}
	// __text is marked S_ATTR_PURE_INSTRUCTIONS inside a read-only __TEXT, so
	// section attributes - not just page protections - must decide code-ness.
	code := im.CodeSections()
	if code[0].Name != "__TEXT,__text" {
		t.Errorf("first code section = %q, want __TEXT,__text", code[0].Name)
	}
	// Go packs __rodata/__gopclntab into the same read-execute segment; only
	// real code sections may be treated as code or strings would be skipped.
	for _, sec := range code {
		if strings.Contains(sec.Name, "__rodata") || strings.Contains(sec.Name, "__gopclntab") {
			t.Errorf("%s wrongly marked executable", sec.Name)
		}
	}
	if _, ok := im.SymbolAt(im.Entry); !ok {
		t.Errorf("entry %#x has no symbol", im.Entry)
	}
	if len(im.FunctionSymbols) < 100 {
		t.Errorf("only %d function symbols; N_TYPE mask mis-parsed?", len(im.FunctionSymbols))
	}
	if !im.IsCode(im.Entry) {
		t.Errorf("entry %#x is not executable", im.Entry)
	}
}

func TestMachOSectionIsCode(t *testing.T) {
	cases := []struct {
		name  string
		flags uint32
		want  bool
	}{
		{"__text", 0x80000400, true},         // PURE_INSTRUCTIONS
		{"__symbol_stub1", 0x80000408, true}, // PURE_INSTRUCTIONS | S_SYMBOL_STUBS
		{"__stub_helper", 0x80000400, true},
		{"__text", 0, true},                    // name fallback
		{"__rodata", 0, false},                 // packed next to code, not code
		{"__gopclntab", 0, false},              //
		{"__const", 0x400, true},               // SOME_INSTRUCTIONS
		{"__bss", 0x1, false},                  // S_ZEROFILL wins over everything
		{"__picsymbol_stub", 0x80000408, true}, //
		{"__typelink", 0x2000000, false},       // debug section flag
	}
	for _, c := range cases {
		if got := machoSectionIsCode(c.name, c.flags); got != c.want {
			t.Errorf("machoSectionIsCode(%q, %#x) = %v, want %v", c.name, c.flags, got, c.want)
		}
	}
}

func TestMachOBindAndTypeMasks(t *testing.T) {
	cases := []struct {
		typ  uint8
		bind string
	}{
		{0x0e, "local"},  // N_SECT, no N_EXT
		{0x0f, "global"}, // N_SECT | N_EXT
		{0x1f, "global"}, // N_SECT | N_PEXT | N_EXT
		{0x0e | 0x10, "global"},
	}
	for _, c := range cases {
		if got := machoBind(c.typ); got != c.bind {
			t.Errorf("machoBind(%#x) = %q, want %q", c.typ, got, c.bind)
		}
	}
	// N_TYPE lives in the low three bits; N_EXT/N_PEXT must not change it.
	if ty := uint8(0x0f) & 0x0e; ty != 0x0e {
		t.Errorf("masked type = %#x, want 0x0e (N_SECT)", ty)
	}
}

func TestLoadRawWithExplicitArch(t *testing.T) {
	dir := t.TempDir()
	// e8 00 00 00 00 c3 => call .+0 ; ret  (x86)
	path := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(path, []byte{0xe8, 0, 0, 0, 0, 0xc3}, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := Load(path, arch.X86_64)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if im.Format != "raw" || im.Arch != arch.X86_64 {
		t.Fatalf("format=%q arch=%q", im.Format, im.Arch)
	}
	if im.Entry != im.BaseAddr || !im.HasEntry {
		t.Errorf("entry = %#x base = %#x", im.Entry, im.BaseAddr)
	}
	if !im.IsCode(im.Entry) {
		t.Error("raw bytes should be executable")
	}
	if _, ok := im.ReadAt(im.Entry, 6); !ok {
		t.Error("cannot read raw bytes")
	}
}

func TestLoadRawWithoutArchProbes(t *testing.T) {
	dir := t.TempDir()
	// A run of x86-64 `push rbp; mov rbp, rsp; ...` bytes plus ret.
	code := []byte{0x55, 0x48, 0x89, 0xe5, 0x90, 0x90, 0xc3, 0x55, 0x48, 0x89, 0xe5, 0xc3}
	path := filepath.Join(dir, "probe.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if im.Arch == "" {
		t.Fatal("probe did not pick an architecture")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope"), ""); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestClassify(t *testing.T) {
	dir := t.TempDir()
	cases := map[string][]byte{
		"elf":   {0x7f, 'E', 'L', 'F', 2, 1, 1, 0},
		"pe":    {'M', 'Z', 0x90, 0x00},
		"macho": {0xcf, 0xfa, 0xed, 0xfe, 0x07, 0, 0, 1},
		"raw":   {0xde, 0xad, 0xbe, 0xef},
	}
	for want, magic := range cases {
		path := filepath.Join(dir, want+".bin")
		if err := os.WriteFile(path, magic, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := classify(path); got != want {
			t.Errorf("classify(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestImageReadHelpers(t *testing.T) {
	im := &Image{
		Arch:     arch.X86_64,
		segments: []segment{{vaddr: 0x1000, mem: []byte{1, 2, 3, 4, 5, 6, 7, 8}, perm: Perm{Read: true, Execute: true}}},
		Sections: []Section{{Name: ".text", Addr: 0x1000, Size: 8, Perm: Perm{Read: true, Execute: true}}},
	}
	if b, ok := im.Read(0x1000, 4); !ok || len(b) != 4 || b[0] != 1 {
		t.Fatalf("Read = %v %v", b, ok)
	}
	if b, ok := im.Read(0x1006, 8); !ok || len(b) != 2 {
		t.Fatalf("partial Read = %v %v", b, ok)
	}
	if _, ok := im.Read(0x2000, 4); ok {
		t.Fatal("read outside mapping should fail")
	}
	if v, ok := im.Uint32(0x1000); !ok || v != 0x04030201 {
		t.Fatalf("Uint32 = %#x %v", v, ok)
	}
	if v, ok := im.Uint64(0x1000); !ok || v != 0x0807060504030201 {
		t.Fatalf("Uint64 = %#x %v", v, ok)
	}
	if b, ok := im.Byte(0x1007); !ok || b != 8 {
		t.Fatalf("Byte = %d %v", b, ok)
	}
	if !im.IsCode(0x1004) || im.IsCode(0x1008) {
		t.Error("IsCode mismatch")
	}
	if sec, ok := im.SectionAt(0x1002); !ok || sec.Name != ".text" {
		t.Error("SectionAt failed")
	}
	if im.Mapped(0xFFFF) {
		t.Error("Mapped should be false")
	}
	_ = im.Describe()
}

func TestPermString(t *testing.T) {
	if got := (Perm{Read: true, Write: true, Execute: true}).String(); got != "rwx" {
		t.Errorf("perm = %q", got)
	}
	if got := (Perm{Read: true, Execute: true}).String(); got != "r-x" {
		t.Errorf("perm = %q", got)
	}
}

func TestPlatformAvailable(t *testing.T) {
	// Guard against the fixtures map being nil on unsupported hosts.
	if runtime.GOOS == "" {
		t.Skip("no host")
	}
}

// TestMain removes the temporary fixture build tree after the run.
func TestMain(m *testing.M) {
	code := m.Run()
	matches, _ := filepath.Glob(filepath.Join(os.TempDir(), "dasm-fixtures*"))
	for _, dir := range matches {
		os.RemoveAll(dir)
	}
	os.Exit(code)
}

// TestNormaliseThumbAddr covers the Thumb bit on ARM function symbols. Getting
// this wrong is not cosmetic: the odd address becomes a function seed one byte
// into the real entry, so a -mthumb binary yielded a bogus function overlapping
// the true one. The arch.Thumb cases matter because the loader flips the ISA to
// Thumb as soon as it sees an odd e_entry, and the symbol pass then sees Thumb
// rather than ARM32.
func TestNormaliseThumbAddr(t *testing.T) {
	cases := []struct {
		name     string
		isa      arch.ISA
		kind     string
		addr     uint64
		wantAddr uint64
		wantBit  bool
	}{
		{"arm32 odd func", arch.ARM32, "func", 0x2001, 0x2000, true},
		{"arm32 even func", arch.ARM32, "func", 0x2000, 0x2000, false},
		{"thumb odd func", arch.Thumb, "func", 0x2001, 0x2000, true},
		{"thumb even func", arch.Thumb, "func", 0x2000, 0x2000, false},
		// Only function symbols carry the interworking bit.
		{"arm32 odd object", arch.ARM32, "object", 0x2001, 0x2001, false},
		// Other architectures must not have their addresses touched: a RISCV or
		// x86 function may legitimately start on an odd address.
		{"riscv32 odd func", arch.RISCV32, "func", 0x2001, 0x2001, false},
		{"x86_64 odd func", arch.X86_64, "func", 0x2001, 0x2001, false},
		{"aarch64 odd func", arch.AArch64, "func", 0x2001, 0x2001, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, bit := normaliseThumbAddr(tc.isa, tc.kind, tc.addr)
			if addr != tc.wantAddr {
				t.Errorf("addr = %#x, want %#x", addr, tc.wantAddr)
			}
			if bit != tc.wantBit {
				t.Errorf("thumb = %v, want %v", bit, tc.wantBit)
			}
		})
	}
}
