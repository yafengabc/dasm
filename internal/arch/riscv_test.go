package arch

import (
	"encoding/hex"
	"testing"
)

// TestRISCVUnimp covers the architectural "permanently undefined" encoding
// 0x0000, which riscv64asm decodes as `csrrw x0, cycle, x0`. Linkers zero-fill
// with it, so trusting the library would turn padding into CSR accesses.
func TestRISCVUnimp(t *testing.T) {
	for _, isa := range []ISA{RISCV32, RISCV64} {
		for _, h := range []string{"0000", "00000000"} {
			ins := mustDecode(t, isa, h, 0x1000)
			if ins.Len != 2 {
				t.Errorf("%s %s len = %d, want 2", isa, h, ins.Len)
			}
			if ins.Op != "unimp" || ins.Text != "unimp" {
				t.Errorf("%s %s = %q (%s), want unimp", isa, h, ins.Text, ins.Op)
			}
			if ins.Flow != FlowTrap {
				t.Errorf("%s %s flow = %q, want trap", isa, h, ins.Flow)
			}
		}
	}
}

// TestRISCVShortTailNoPanic pins the RV32 C.JAL fast path against a short tail
// slice. Read() returns fewer than the 16 bytes it asks for at a section end, so
// Decode can be handed a 1-byte buffer; indexing buf[:2] unguarded panicked.
func TestRISCVShortTailNoPanic(t *testing.T) {
	for _, isa := range []ISA{RISCV32, RISCV64} {
		d, err := For(isa)
		if err != nil {
			t.Fatalf("For(%s): %v", isa, err)
		}
		for _, hexBytes := range []string{"13", "25", "05", "ff"} {
			b, err := hex.DecodeString(hexBytes)
			if err != nil {
				t.Fatalf("DecodeString(%q): %v", hexBytes, err)
			}
			if _, err := d.Decode(b, 0x1000); err != nil {
				continue // a 1-byte tail may legitimately fail to decode
			}
		}
	}
}

// TestRISCV32Encodings pins RV32-specific behaviour on hand assembled encodings,
// since Go cannot cross-compile to a 32-bit RISC-V target.
func TestRISCV32Encodings(t *testing.T) {
	cases := []struct {
		name   string
		hex    string
		length int
		flow   Flow
		target uint64
		hasTgt bool
	}{
		{"addi a0, a0, 1", "13051500", 4, FlowNext, 0, false},
		{"c.addi sp, 16", "4101", 2, FlowNext, 0, false},
		{"beq a0, a1, +0x38", "630cb502", 4, FlowCond, 0x1038, true},
		{"jal ra, +8", "ef008000", 4, FlowCall, 0x1008, true},
		{"c.jr ra", "8280", 2, FlowRet, 0, false},
		{"unimp", "0000", 2, FlowTrap, 0, false},
		// 0x2501 / 0x2001 are the one C1 slot where RV32 and RV64 disagree:
		// RV32 encodes C.JAL there, RV64 encodes C.ADDIW (0x2501) or nothing
		// (0x2001, which would be c.addiw with rd=x0). Leaning on riscv64asm
		// decoded them as `addiw` and undecodable respectively.
		{"c.jal +0x600", "0125", 2, FlowCall, 0x1600, true},
		{"c.jal +2", "0920", 2, FlowCall, 0x1002, true},
		{"c.jal -4", "f53f", 2, FlowCall, 0xffc, true},
		// riscv64asm reports the C.J Simm doubled (it stores the displacement in
		// units of 2), which put the target 4 bytes past the real one. Decode
		// from the encoding instead: 0xa011 is `c.j +4`.
		{"c.j +4", "11a0", 2, FlowJump, 0x1004, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := mustDecode(t, RISCV32, tc.hex, 0x1000)
			if ins.Len != tc.length {
				t.Errorf("len = %d, want %d", ins.Len, tc.length)
			}
			if ins.Flow != tc.flow {
				t.Errorf("flow = %q, want %q (%s)", ins.Flow, tc.flow, ins.Text)
			}
			if ins.HasTarget != tc.hasTgt || (tc.hasTgt && ins.Target != tc.target) {
				t.Errorf("target = %#x (ok=%v), want %#x (%s)",
					ins.Target, ins.HasTarget, tc.target, ins.Text)
			}
		})
	}
}

// TestRISCV64CompressedJump pins the same encoding on RV64, where the library
// decodes it as `JAL x0, 8`; the address and the rendered text must both use the
// real 2-byte displacement.
func TestRISCV64CompressedJump(t *testing.T) {
	ins := mustDecode(t, RISCV64, "11a0", 0x1125e)
	if ins.Op != "c.j" || ins.Text != "c.j 0x11262" {
		t.Errorf("op/text = %q %q, want c.j 0x11262", ins.Op, ins.Text)
	}
	if ins.Flow != FlowJump || ins.Target != 0x11262 || !ins.HasTarget {
		t.Errorf("flow=%q target=%#x ok=%v, want jump 0x11262", ins.Flow, ins.Target, ins.HasTarget)
	}
}
