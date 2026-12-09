package analyzer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tinyagent/dasm/internal/arch"
	"github.com/tinyagent/dasm/internal/loader"
)

const fixtureSource = `package main

import (
	"fmt"
	"os"
)

var greeting = "hello from fixture"

func add(a, b int) int { return a + b }

func mul(a, b int) int { return a * b }

func combined(a, b int) int { return add(a, b) + mul(a, b) }

func unreachable(a int) int {
	if a > 10 {
		return a * 2
	}
	return a - 1
}

func main() {
	fmt.Println(greeting)
	os.Exit(combined(len(os.Args), 3) + unreachable(4))
}
`

var (
	fxOnce sync.Once
	fxPath string
	fxErr  error
)

// nativeFixture builds the sample program for the host platform.
func nativeFixture(t *testing.T) string {
	t.Helper()
	fxOnce.Do(func() {
		dir, err := os.MkdirTemp("", "dasm-analyzer")
		if err != nil {
			fxErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixture\n\ngo 1.21\n"), 0o644); err != nil {
			fxErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(fixtureSource), 0o644); err != nil {
			fxErr = err
			return
		}
		out := filepath.Join(dir, "sample.exe")
		cmd := exec.Command("go", "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			fxErr = err
			t.Logf("build output: %s", b)
			return
		}
		fxPath = out
	})
	if fxErr != nil {
		t.Skipf("cannot build fixture: %v", fxErr)
	}
	return fxPath
}

func TestAnalyzeNative(t *testing.T) {
	path := nativeFixture(t)
	res, err := Analyze(path, "", Options{})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(res.Functions) < 3 {
		t.Fatalf("only %d functions discovered", len(res.Functions))
	}
	if res.Entry == 0 {
		t.Fatal("no entry point")
	}

	// Every function must have at least one block of instructions.
	for _, f := range res.Functions {
		if len(f.Blocks) == 0 {
			t.Errorf("function %#x has no blocks", f.Addr)
			continue
		}
		hasInsn := false
		for _, b := range f.Blocks {
			if b.End < b.Start {
				t.Errorf("function %#x block %#x has end < start", f.Addr, b.Start)
			}
			if len(b.Insns) > 0 {
				hasInsn = true
			}
		}
		if !hasInsn {
			t.Errorf("function %#x has no instructions", f.Addr)
		}
		if f.End < f.Addr {
			t.Errorf("function %#x has end %#x < addr", f.Addr, f.End)
		}
	}

	// The fixture's main must be found via symbols.
	var found bool
	for _, f := range res.Functions {
		if strings.HasSuffix(f.Name, "main.main") || f.Name == "main.main" {
			found = true
			if len(f.Callees) == 0 {
				t.Errorf("main.main has no callees")
			}
			break
		}
	}
	if !found {
		t.Errorf("main.main not discovered among %d functions", len(res.Functions))
	}

	// The greeting literal lives inside a packed rodata run (Go merges string
	// literals), so look for a string containing it and check that main.main
	// references it.
	var greeting *String
	for i := range res.Strings {
		if strings.Contains(res.Strings[i].Text, "hello from fixture") {
			greeting = &res.Strings[i]
			break
		}
	}
	if greeting == nil {
		t.Fatalf("greeting string not found among %d strings", len(res.Strings))
	}
	if len(greeting.Funcs) == 0 {
		t.Errorf("greeting string has no referencing functions")
	}

	// Cross references must be non-empty and self consistent.
	if len(res.CodeXrefs) == 0 {
		t.Error("no cross references recorded")
	}
	for target, list := range res.CodeXrefs {
		for _, x := range list {
			if x.To != target {
				t.Errorf("xref %#x recorded under %#x", x.To, target)
			}
			if x.From == 0 {
				t.Errorf("xref with zero source for %#x", target)
			}
		}
	}
	if !strings.Contains(res.Summary(), "functions:") {
		t.Error("summary missing function count")
	}
}

func TestAnalyzeNoHeuristics(t *testing.T) {
	path := nativeFixture(t)
	full, err := Analyze(path, "", Options{})
	if err != nil {
		t.Fatal(err)
	}
	lean, err := Analyze(path, "", Options{NoHeuristics: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(lean.Functions) > len(full.Functions) {
		t.Errorf("symbol-only analysis found more functions (%d > %d)", len(lean.Functions), len(full.Functions))
	}
	// Symbols still cover the fixture's own functions.
	var foundMain bool
	for _, f := range lean.Functions {
		if f.Name == "main.main" {
			foundMain = true
		}
	}
	if !foundMain {
		t.Error("symbol-only analysis missed main.main")
	}
}

func TestAnalyzeRawX86(t *testing.T) {
	// Hand assembled x86-64:
	//  0x1000: push rbp; mov rbp, rsp; call 0x1010; pop rbp; ret
	//  0x1010: push rbp; mov rbp, rsp; pop rbp; ret
	code := []byte{
		0x55, 0x48, 0x89, 0xe5, // push rbp; mov rbp, rsp
		0xe8, 0x07, 0x00, 0x00, 0x00, // call 0x1010
		0x5d,                         // pop rbp
		0xc3,                         // ret
		0x90, 0x90, 0x90, 0x90, 0x90, // alignment padding (5 bytes)
		0x55, 0x48, 0x89, 0xe5, // push rbp; mov rbp, rsp
		0x5d, // pop rbp
		0xc3, // ret
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "hand.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}

	im, err := loader.Load(path, arch.X86_64)
	if err != nil {
		t.Fatal(err)
	}
	base := im.BaseAddr
	res, err := AnalyzeImage(im, Options{})
	if err != nil {
		t.Fatal(err)
	}

	caller := res.FunctionAt(base)
	if caller == nil {
		t.Fatalf("no function at entry %#x", base)
	}
	if len(caller.Callees) == 0 || caller.Callees[0].Addr != base+0x10 {
		t.Fatalf("callees = %+v, want %#x", caller.Callees, base+0x10)
	}
	callee := res.FunctionAt(base + 0x10)
	if callee == nil {
		t.Fatalf("call target %#x was not analysed", base+0x10)
	}
	if len(callee.Callers) != 1 || callee.Callers[0] != base {
		t.Errorf("callers = %+v", callee.Callers)
	}
	if len(caller.Blocks) < 1 {
		t.Fatal("caller has no blocks")
	}
	// The ret must terminate the first block.
	blk := caller.Blocks[0]
	if last := blk.Insns[len(blk.Insns)-1]; last.Flow != arch.FlowRet {
		t.Errorf("last insn flow = %q, want ret", last.Flow)
	}
	// Untaken padding must not become a function.
	if f := res.FunctionAt(base + 0x0a); f != nil {
		t.Errorf("padding address %#x became a function", base+0x0a)
	}
}

func TestAnalyzeRawConditional(t *testing.T) {
	// 0x1000: cmp eax, 0; je 0x100a; ret; nop; nop; ret
	code := []byte{
		0x83, 0xf8, 0x00, // cmp eax, 0
		0x74, 0x05, // je +5 -> 0x100a
		0xc3,       // ret
		0x90, 0x90, // nops
		0xc3, // ret
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cond.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := loader.Load(path, arch.X86_64)
	if err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeImage(im, Options{NoHeuristics: true})
	if err != nil {
		t.Fatal(err)
	}
	f := res.FunctionAt(im.BaseAddr)
	if f == nil {
		t.Fatal("entry function missing")
	}
	if len(f.Blocks) < 2 {
		t.Fatalf("expected 2 basic blocks, got %d", len(f.Blocks))
	}
	var taken, fall bool
	for _, e := range f.Edges {
		if e.Kind == EdgeTaken && e.Cond != "" {
			taken = true
		}
		if e.Kind == EdgeFall {
			fall = true
		}
	}
	if !taken || !fall {
		t.Errorf("edges = %+v, want both taken and fallthrough", f.Edges)
	}
}

func TestFunctionContaining(t *testing.T) {
	res := &Result{
		Functions: []*Function{
			{Addr: 0x100, End: 0x110},
			{Addr: 0x200, End: 0x210},
		},
	}
	if f := res.FunctionContaining(0x105); f == nil || f.Addr != 0x100 {
		t.Errorf("FunctionContaining(0x105) = %+v", f)
	}
	if f := res.FunctionContaining(0x300); f != nil {
		t.Errorf("FunctionContaining(0x300) = %+v, want nil", f)
	}
	if f := res.FunctionContaining(0x110); f != nil {
		t.Errorf("end address must be exclusive, got %+v", f)
	}
}

func TestScanStrings(t *testing.T) {
	data := []byte("abcd\x00\x00h\x00e\x00l\x00l\x00o\x00\x00\x00\x01\x02")
	res := &Result{opts: Options{MinStringLen: 4}.withDefaults()}
	res.scanStrings(data, 0x1000, 4, map[uint64]bool{})
	var ascii, utf16 bool
	for _, s := range res.Strings {
		if s.Enc == "ascii" && s.Text == "abcd" && s.Addr == 0x1000 {
			ascii = true
		}
		if s.Enc == "utf16le" && s.Text == "hello" {
			utf16 = true
		}
	}
	if !ascii {
		t.Errorf("ascii string missing: %+v", res.Strings)
	}
	if !utf16 {
		t.Errorf("utf16 string missing: %+v", res.Strings)
	}
}

func TestOptionsDefaults(t *testing.T) {
	o := Options{}.withDefaults()
	if o.MinStringLen != 4 || o.MaxInsns == 0 || o.MaxFunctions == 0 {
		t.Errorf("bad defaults: %+v", o)
	}
}

// TestMain removes the temporary fixture build tree after the run.
func TestMain(m *testing.M) {
	code := m.Run()
	matches, _ := filepath.Glob(filepath.Join(os.TempDir(), "dasm-analyzer*"))
	for _, dir := range matches {
		os.RemoveAll(dir)
	}
	os.Exit(code)
}
