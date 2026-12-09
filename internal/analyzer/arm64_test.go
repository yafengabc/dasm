package analyzer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yafengabc/dasm/internal/arch"
	"github.com/yafengabc/dasm/internal/loader"
)

// TestArm64Prologue checks the frame setups arm64Prologue recognises. The
// encodings come from GNU as (aarch64-linux-gnu).
func TestArm64Prologue(t *testing.T) {
	cases := []struct {
		name string
		hex  []byte
		want bool
	}{
		{"stp-x29-x30-16", []byte{0xfd, 0x7b, 0xbf, 0xa9}, true},
		{"stp-x29-x30-32", []byte{0xfd, 0x7b, 0xbe, 0xa9}, true},
		{"stp-other-pair", []byte{0xfd, 0x7b, 0xbd, 0xa9}, true},
		{"str-x30-16", []byte{0xfe, 0x0f, 0x1f, 0xf8}, true},
		{"sub-sp-16", []byte{0xff, 0x43, 0x00, 0xd1}, true},
		{"mov-x29-sp", []byte{0xfd, 0x03, 0x00, 0x91}, false},
		{"ret", []byte{0xc0, 0x03, 0x5f, 0xd6}, false},
		{"nop", []byte{0x1f, 0x20, 0x03, 0xd5}, false},
	}
	for _, tc := range cases {
		if got := arm64Prologue(tc.hex); got != tc.want {
			t.Errorf("%s: arm64Prologue = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestAnalyzeRawARM64 exercises the arm64 flow: a frame-full entry function that
// calls a callee, plus an unreachable function found only through the prologue
// heuristic after alignment padding.
func TestAnalyzeRawARM64(t *testing.T) {
	code := []byte{
		0xfd, 0x7b, 0xbf, 0xa9, // 0x1000: stp x29, x30, [sp, #-16]!
		0xfd, 0x03, 0x00, 0x91, // 0x1004: mov x29, sp
		0x02, 0x00, 0x00, 0x94, // 0x1008: bl 0x1010
		0xc0, 0x03, 0x5f, 0xd6, // 0x100c: ret
		0xfd, 0x7b, 0xbf, 0xa9, // 0x1010: stp x29, x30, [sp, #-16]!
		0xc0, 0x03, 0x5f, 0xd6, // 0x1014: ret
		0x1f, 0x20, 0x03, 0xd5, // 0x1018: nop
		0x1f, 0x20, 0x03, 0xd5, // 0x101c: nop
		0xfd, 0x7b, 0xbf, 0xa9, // 0x1020: stp x29, x30, [sp, #-16]! (unreachable)
		0xc0, 0x03, 0x5f, 0xd6, // 0x1024: ret
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "hand-a64.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := loader.Load(path, arch.AArch64)
	if err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeImage(im, Options{})
	if err != nil {
		t.Fatal(err)
	}
	base := im.BaseAddr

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
	// The first block must end on the ret, so the frame body is not merged with
	// the following function.
	blk := caller.Blocks[0]
	if last := blk.Insns[len(blk.Insns)-1]; last.Flow != arch.FlowRet {
		t.Errorf("last insn flow = %q, want ret", last.Flow)
	}
	// The unreachable frame after the nop padding is only reachable through the
	// prologue heuristic.
	if f := res.FunctionAt(base + 0x20); f == nil {
		t.Errorf("prologue at %#x was not seeded as a function", base+0x20)
	}
}

// TestArm64Alignment checks that the resync granularity of an arm64 image is the
// 4-byte instruction size rather than the 2-byte default.
func TestArm64Alignment(t *testing.T) {
	if got := alignment(arch.AArch64); got != 4 {
		t.Errorf("alignment(arm64) = %d, want 4", got)
	}
}

// TestArm64ResyncKeepsGrid checks that an undecodable arm64 encoding advances by
// a whole 4-byte instruction instead of one byte. A one-byte step lands inside
// the next instruction and fabricates plausible garbage; the aligned `.word` row
// keeps the stream on the instruction grid.
func TestArm64ResyncKeepsGrid(t *testing.T) {
	// 0x88fbfc41 (casal) is an LSE atomics encoding arm64asm does not know, so
	// it stands in for any decoder coverage gap.
	code := []byte{
		0x41, 0xfc, 0xfb, 0x88, // 0x1000: casal w27, w1, [x2]   -> undecodable
		0x20, 0x00, 0x80, 0xd2, // 0x1004: mov x0, #1
		0xc0, 0x03, 0x5f, 0xd6, // 0x1008: ret
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "resync-a64.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := loader.Load(path, arch.AArch64)
	if err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeImage(im, Options{})
	if err != nil {
		t.Fatal(err)
	}
	insns, _, err := res.Disasm(im.BaseAddr, im.BaseAddr+uint64(len(code)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(insns) != 3 {
		t.Fatalf("got %d instructions, want 3: %+v", len(insns), insns)
	}
	first := insns[0]
	if first.Len != 4 || first.Op != ".word" || first.Text != ".word 0x88fbfc41" {
		t.Errorf("undecodable = %d/%q %q, want 4/.word", first.Len, first.Op, first.Text)
	}
	if first.Fault != "undecodable" {
		t.Errorf("fault = %q", first.Fault)
	}
	// The stream must resume on the very next instruction boundary.
	if got := insns[1]; got.Addr != im.BaseAddr+4 || got.Text != "mov x0, #0x1" {
		t.Errorf("second insn = %#x %q, want %#x mov x0, #0x1",
			got.Addr, got.Text, im.BaseAddr+4)
	}
	if got := insns[2]; got.Flow != arch.FlowRet {
		t.Errorf("third insn = %q, want ret", got.Text)
	}
	for _, ins := range insns {
		if ins.Addr%4 != 0 {
			t.Errorf("instruction at %#x is not 4-byte aligned", ins.Addr)
		}
	}
}

// TestResyncStep pins the per-ISA granularity: only the fixed-32-bit ISAs may
// skip four bytes, otherwise a bad x86 byte would swallow three real insns.
func TestResyncStep(t *testing.T) {
	cases := map[arch.ISA]uint64{
		arch.X86_16:  1,
		arch.X86_32:  1,
		arch.X86_64:  1,
		arch.Thumb:   2,
		arch.RISCV32: 2,
		arch.ARM32:   4,
		arch.AArch64: 4,
	}
	for isa, want := range cases {
		if got := resyncStep(isa); got != want {
			t.Errorf("resyncStep(%s) = %d, want %d", isa, got, want)
		}
	}
}

// TestRISCVJalIsCall pins that `jal ra, target` is treated as a call, not a
// jump. Every RISC-V JAL used to be FlowJump, so a function that called four
// helpers reported only the first: the descent saw a jump, stopped the block
// there, and the other callees never got seeded. Found by diffing a real
// clang-compiled RV32 binary against its symbol table (entry: size 8 vs 50).
func TestRISCVJalIsCall(t *testing.T) {
	code := []byte{
		0x13, 0x01, 0x01, 0x00, // 0x1000: addi sp, sp, 0
		0xef, 0x00, 0x80, 0x01, // 0x1004: jal ra, 0x101c   (call, rd=x1)
		0x82, 0x80, // 0x1008: c.jr ra  (entry returns here)
		0x01, 0x00, // 0x100a: c.nop    (pad to the 4-byte grid)
		0x01, 0x00, // 0x100c: c.nop
		0x01, 0x00, // 0x100e: c.nop
		0x01, 0x00, // 0x1010: c.nop
		0x01, 0x00, // 0x1012: c.nop
		0x01, 0x00, // 0x1014: c.nop
		0x01, 0x00, // 0x1016: c.nop
		0x01, 0x00, // 0x1018: c.nop
		0x82, 0x80, // 0x101a: c.jr ra  (pad)
		0x82, 0x80, // 0x101c: c.jr ra  (callee)
		0x00, 0x00, // 0x101e: c.unimp
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "hand-rv32.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := loader.Load(path, arch.RISCV32)
	if err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeImage(im, Options{})
	if err != nil {
		t.Fatal(err)
	}
	base := im.BaseAddr

	entry := res.FunctionAt(base)
	if entry == nil {
		t.Fatalf("no function at entry %#x", base)
	}
	var called bool
	for _, c := range entry.Callees {
		if c.Addr == base+0x1c {
			called = true
		}
	}
	if !called {
		t.Errorf("callees = %+v, want %#x (jal ra must be a call)", entry.Callees, base+0x1c)
	}
	if callee := res.FunctionAt(base + 0x1c); callee == nil {
		t.Errorf("call target %#x was not analysed", base+0x1c)
	} else if len(callee.Callers) == 0 {
		t.Errorf("call target %#x has no callers", base+0x1c)
	}
}
