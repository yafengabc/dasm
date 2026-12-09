package analyzer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tinyagent/dasm/internal/arch"
	"github.com/tinyagent/dasm/internal/loader"
)

// TestInstructionUnit checks that the undecodable row covers exactly one
// instruction unit. RISC-V is variable length and self-describing: bits 1..0 of
// the first parcel are 0b11 for a 32-bit instruction. Deciding by ISA alone
// would emit a 2-byte row for a rejected 32-bit encoding (flq, fnmadd.h) and
// desynchronise every following instruction.
func TestInstructionUnit(t *testing.T) {
	cases := []struct {
		name string
		isa  arch.ISA
		hex  []byte
		want uint64
	}{
		{"riscv 16-bit parcel", arch.RISCV64, []byte{0x01, 0x00}, 2},
		{"riscv 32-bit parcel", arch.RISCV64, []byte{0x57, 0x32, 0x4a, 0xa2}, 4},
		{"riscv 32-bit rv32", arch.RISCV32, []byte{0x13, 0x05, 0x15, 0x00}, 4},
		{"arm64 fixed", arch.AArch64, []byte{0x41, 0xfc, 0xfb, 0x88}, 4},
		{"arm32 fixed", arch.ARM32, []byte{0x00, 0x00, 0xa0, 0xe1}, 4},
		{"thumb 16-bit", arch.Thumb, []byte{0x00, 0xbf}, 2},
		{"x86 byte granular", arch.X86_64, []byte{0x0f, 0x0b, 0x90, 0x90}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := instructionUnit(tc.isa, tc.hex); got != tc.want {
				t.Errorf("instructionUnit(%s, %x) = %d, want %d", tc.isa, tc.hex, got, tc.want)
			}
		})
	}
}

// TestRISCVResyncKeepsParcel checks the disassembly stream stays on the
// instruction grid across a rejected 32-bit RISC-V encoding.
func TestRISCVResyncKeepsParcel(t *testing.T) {
	code := []byte{
		0x57, 0x32, 0x4a, 0xa2, // 0x1000: flq f18, 0x100 ... (32-bit, unsupported)
		0x13, 0x05, 0x15, 0x00, // 0x1004: addi a0, a0, 1
		0x67, 0x80, 0x00, 0x00, // 0x1008: ret
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "riscv-resync.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := loader.Load(path, arch.RISCV64)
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
	if first.Len != 4 || first.Op != ".word" || first.Text != ".word 0xa24a3257" {
		t.Errorf("undecodable = %d/%q %q, want 4/.word 0xa24a3257",
			first.Len, first.Op, first.Text)
	}
	if got := insns[1]; got.Addr != im.BaseAddr+4 || got.Op != "addi" {
		t.Errorf("second insn = %#x %q, want %#x addi", got.Addr, got.Text, im.BaseAddr+4)
	}
	if got := insns[2]; got.Flow != arch.FlowRet {
		t.Errorf("third insn = %q, want ret", got.Text)
	}
}

// TestRISCVUnimpIsTrap checks that zero fill is not reported as a CSR access.
func TestRISCVUnimpIsTrap(t *testing.T) {
	code := []byte{
		0x00, 0x00, // unimp
		0x13, 0x05, 0x15, 0x00, // addi a0, a0, 1
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "riscv-unimp.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := loader.Load(path, arch.RISCV64)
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
	if len(insns) == 0 {
		t.Fatal("no instructions decoded")
	}
	if insns[0].Op != "unimp" || insns[0].Flow != arch.FlowTrap {
		t.Errorf("first insn = %q flow=%q, want unimp/trap", insns[0].Text, insns[0].Flow)
	}
}
