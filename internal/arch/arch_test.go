package arch

import (
	"encoding/hex"
	"testing"
)

func mustDecode(t *testing.T, isa ISA, hexBytes string, addr uint64) Insn {
	t.Helper()
	d, err := For(isa)
	if err != nil {
		t.Fatalf("For(%s): %v", isa, err)
	}
	b, err := hex.DecodeString(hexBytes)
	if err != nil {
		t.Fatalf("bad hex %q: %v", hexBytes, err)
	}
	ins, err := d.Decode(b, addr)
	if err != nil {
		t.Fatalf("decode %s (%s): %v", hexBytes, isa, err)
	}
	return ins
}

func TestX86ControlFlow(t *testing.T) {
	cases := []struct {
		name   string
		isa    ISA
		hex    string
		addr   uint64
		flow   Flow
		target uint64
		hasTgt bool
	}{
		{"call rel32", X86_64, "e8f0ffffff", 0x1000, FlowCall, 0xff5, true},
		{"jmp rel32", X86_64, "e900000000", 0x1000, FlowJump, 0x1005, true},
		{"jmp short", X86_64, "ebfe", 0x1000, FlowJump, 0x1000, true},
		{"je rel8", X86_64, "7410", 0x1000, FlowCond, 0x1012, true},
		{"jne rel8", X86_32, "7500", 0x2000, FlowCond, 0x2002, true},
		{"loop", X86_32, "e2fe", 0x2000, FlowCond, 0x2000, true},
		{"ret", X86_64, "c3", 0x1000, FlowRet, 0, false},
		{"indirect call", X86_64, "ffd0", 0x1000, FlowIndCall, 0, false},
		{"indirect jmp", X86_64, "ffe0", 0x1000, FlowIndJump, 0, false},
		{"syscall", X86_64, "0f05", 0x1000, FlowSyscall, 0, false},
		{"ud2", X86_64, "0f0b", 0x1000, FlowTrap, 0, false},
		{"hlt", X86_64, "f4", 0x1000, FlowTrap, 0, false},
		{"int3", X86_64, "cc", 0x1000, FlowSyscall, 0, false},
		{"nop", X86_64, "90", 0x1000, FlowNext, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := mustDecode(t, tc.isa, tc.hex, tc.addr)
			if ins.Flow != tc.flow {
				t.Errorf("flow = %q, want %q (%s)", ins.Flow, tc.flow, ins.Text)
			}
			if ins.HasTarget != tc.hasTgt || (tc.hasTgt && ins.Target != tc.target) {
				t.Errorf("target = %#x (ok=%v), want %#x (ok=%v)", ins.Target, ins.HasTarget, tc.target, tc.hasTgt)
			}
		})
	}
}

func TestX86Lengths(t *testing.T) {
	cases := []struct {
		isa  ISA
		hex  string
		want int
	}{
		{X86_64, "554889e5", 1},
		{X86_64, "4889e5", 3},
		{X86_32, "55", 1},
		{X86_16, "b80100", 3},
	}
	for _, tc := range cases {
		ins := mustDecode(t, tc.isa, tc.hex, 0x1000)
		if ins.Len != tc.want {
			t.Errorf("%s %s: len = %d, want %d", tc.isa, tc.hex, ins.Len, tc.want)
		}
	}
}

func TestX86RIPRelativeRef(t *testing.T) {
	// 48 8d 3d 10 00 00 00 = lea rdi, [rip+0x10]
	ins := mustDecode(t, X86_64, "488d3d10000000", 0x1000)
	if len(ins.Refs) != 1 {
		t.Fatalf("refs = %v, want 1", ins.Refs)
	}
	if got, want := ins.Refs[0].Addr, uint64(0x1017); got != want {
		t.Errorf("ref addr = %#x, want %#x", got, want)
	}
}

func TestARMControlFlow(t *testing.T) {
	cases := []struct {
		name   string
		hex    string
		addr   uint64
		flow   Flow
		target uint64
		hasTgt bool
		cond   string
	}{
		// b . at 0x8000: branch offset -8 => target 0x8000
		{"b self", "feffffea", 0x8000, FlowJump, 0x8000, true, ""},
		{"bl", "0a0000eb", 0x8000, FlowCall, 0x8030, true, ""},
		{"bne", "fdffff1a", 0x8000, FlowCond, 0x7ffc, true, "ne"},
		{"bx lr", "1eff2fe1", 0x8000, FlowRet, 0, false, ""},
		{"push", "f0402de9", 0x8000, FlowNext, 0, false, ""},
		{"svc", "000000ef", 0x8000, FlowSyscall, 0, false, ""},
		{"pop pc", "f080bde8", 0x8000, FlowIndJump, 0, false, ""},
		{"ldr pc", "04f09fe5", 0x8000, FlowIndJump, 0, false, ""},
		// blx immed folds the H bit into the offset: armasm reports PCRel
		// 0xc5920a for fb316482 at 0x1c63c, landing on 0xc7584e (not ...4c).
		// Clearing bit 1 would shift every BLX target by two bytes.
		{"blx hi bit", "826431fb", 0x1c63c, FlowCall, 0xc7584e, true, ""},
		{"blx back", "fcfffffb", 0x9ea4c, FlowCall, 0x9ea46, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := mustDecode(t, ARM32, tc.hex, tc.addr)
			if ins.Flow != tc.flow {
				t.Errorf("flow = %q, want %q (%s)", ins.Flow, tc.flow, ins.Text)
			}
			if ins.HasTarget != tc.hasTgt || (tc.hasTgt && ins.Target != tc.target) {
				t.Errorf("target = %#x (ok=%v), want %#x", ins.Target, ins.HasTarget, tc.target)
			}
			if ins.Cond != tc.cond {
				t.Errorf("cond = %q, want %q", ins.Cond, tc.cond)
			}
		})
	}
}

func TestARMLiteralPool(t *testing.T) {
	// e59f0010 = ldr r0, [pc, #0x10] @ 0x8000 -> (0x8004+4)&^3 + 0x10
	ins := mustDecode(t, ARM32, "10009fe5", 0x8000)
	if len(ins.Refs) != 1 {
		t.Fatalf("refs = %v", ins.Refs)
	}
	if got, want := ins.Refs[0].Addr, uint64(0x8018); got != want {
		t.Errorf("ref = %#x, want %#x", got, want)
	}
}

func TestThumbControlFlow(t *testing.T) {
	cases := []struct {
		name   string
		hex    string
		addr   uint64
		flow   Flow
		target uint64
		hasTgt bool
		len    int
	}{
		{"nop", "00bf", 0x100, FlowNext, 0, false, 2},
		{"push", "00b5", 0x100, FlowNext, 0, false, 2},
		// e7fe = b . (offset -4 encoded as -2*2 relative to PC+4)
		{"b self", "fee7", 0x100, FlowJump, 0x100, true, 2},
		{"bl", "00f000f8", 0x100, FlowCall, 0x104, true, 4},
		{"pop pc", "01bd", 0x100, FlowIndJump, 0, false, 2},
		{"bx lr", "7047", 0x100, FlowRet, 0, false, 2},
		{"svc", "00df", 0x100, FlowSyscall, 0, false, 2},
		{"udf", "00de", 0x100, FlowTrap, 0, false, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := mustDecode(t, Thumb, tc.hex, tc.addr)
			if ins.Len != tc.len {
				t.Errorf("len = %d, want %d (%s)", ins.Len, tc.len, ins.Text)
			}
			if ins.Flow != tc.flow {
				t.Errorf("flow = %q, want %q (%s)", ins.Flow, tc.flow, ins.Text)
			}
			if ins.HasTarget != tc.hasTgt || (tc.hasTgt && ins.Target != tc.target) {
				t.Errorf("target = %#x (ok=%v), want %#x", ins.Target, ins.HasTarget, tc.target)
			}
		})
	}
}

func TestThumbConditionalBranch(t *testing.T) {
	// d1fe = bne . ; PC+4 + (-4) = 0x100
	ins := mustDecode(t, Thumb, "fed1", 0x100)
	if ins.Flow != FlowCond || !ins.HasTarget || ins.Target != 0x100 || ins.Cond != "ne" {
		t.Fatalf("got flow=%q target=%#x cond=%q", ins.Flow, ins.Target, ins.Cond)
	}
}

func TestRISCVControlFlow(t *testing.T) {
	cases := []struct {
		name   string
		hex    string
		addr   uint64
		flow   Flow
		target uint64
		hasTgt bool
	}{
		{"nop", "13000000", 0x1000, FlowNext, 0, false},
		{"ret", "67800000", 0x1000, FlowRet, 0, false},
		{"jal ra", "eff09fff", 0x1000, FlowCall, 0xff8, true},
		// jal x0 discards the return address, so it is a jump, not a call.
		{"jal zero", "6ff09fff", 0x1000, FlowJump, 0xff8, true},
		{"bne", "e318f5fe", 0x1000, FlowCond, 0xff0, true},
		{"c.nop", "0100", 0x1000, FlowNext, 0, false},
		{"c.ret", "8280", 0x1000, FlowRet, 0, false},
		{"jalr a0", "67000500", 0x1000, FlowIndJump, 0, false},
		{"ecall", "73000000", 0x1000, FlowSyscall, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := mustDecode(t, RISCV32, tc.hex, tc.addr)
			if ins.Flow != tc.flow {
				t.Errorf("flow = %q, want %q (%s)", ins.Flow, tc.flow, ins.Text)
			}
			if ins.HasTarget != tc.hasTgt || (tc.hasTgt && ins.Target != tc.target) {
				t.Errorf("target = %#x (ok=%v), want %#x", ins.Target, ins.HasTarget, tc.target)
			}
		})
	}
}

func TestRISCV64Decode(t *testing.T) {
	ins := mustDecode(t, RISCV64, "67800000", 0x2000)
	if ins.Flow != FlowRet {
		t.Fatalf("ret flow = %q", ins.Flow)
	}
	if ins.ISA != RISCV64 {
		t.Fatalf("isa = %q", ins.ISA)
	}
}

func TestParseISA(t *testing.T) {
	cases := map[string]ISA{
		"amd64": X86_64, "x64": X86_64, "x86": X86_32, "i386": X86_32,
		"arm": ARM32, "thumb": Thumb, "riscv32": RISCV32, "rv64": RISCV64,
	}
	for in, want := range cases {
		got, err := ParseISA(in)
		if err != nil || got != want {
			t.Errorf("ParseISA(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseISA("mips"); err == nil {
		t.Error("expected error for mips")
	}
}

func TestISAMetadata(t *testing.T) {
	if X86_64.Width() != 64 || ARM32.Width() != 32 || RISCV32.Width() != 32 {
		t.Error("bad widths")
	}
	if X86_32.Family() != "x86" || Thumb.Family() != "arm" || RISCV64.Family() != "riscv" {
		t.Error("bad families")
	}
	if _, err := For(ISA("mips")); err == nil {
		t.Error("expected error for mips")
	}
}

func TestSignExtend(t *testing.T) {
	if got := SignExtend(0x3FF, 11); got != 0x3FF {
		t.Errorf("SignExtend positive = %d", got)
	}
	if got := SignExtend(0x7FE, 11); got != -2 {
		t.Errorf("SignExtend(0x7FE) = %d, want -2", got)
	}
}

// TestAnnotateResolvesTargetKeepsOperands pins the two jobs annotate has at once:
// a direct branch must report the resolved absolute target, and it must keep the
// operands the decoder produced. Rewriting text to "op target" made x86 lose its
// displacement resolution, and rewriting only when text was empty made it keep
// ".+18" in the output. Both were regressions; this covers the pair.
func TestAnnotateResolvesTargetKeepsOperands(t *testing.T) {
	cases := []struct {
		name string
		ins  Insn
		want string
	}{
		{
			// x86 renders the displacement; annotate must swap it for the address.
			name: "x86 displacement becomes absolute",
			ins:  Insn{Op: "jmp", Text: "jmp .+18", Flow: FlowJump, Target: 0x401075, HasTarget: true},
			want: "jmp 0x401075",
		},
		{
			// Thumb already put a placeholder address at the end; swapping the
			// last field keeps the register operand intact.
			name: "thumb keeps register operand",
			ins:  Insn{Op: "cbz", Text: "cbz r0, 0x9999", Flow: FlowCond, Target: 0x104e, HasTarget: true},
			want: "cbz r0, 0x104e",
		},
		{
			name: "already resolved is left alone",
			ins:  Insn{Op: "b", Text: "b 0x103a", Flow: FlowJump, Target: 0x103a, HasTarget: true},
			want: "b 0x103a",
		},
		{
			// No target: text must survive untouched.
			name: "non-branch untouched",
			ins:  Insn{Op: "mov", Text: "mov r1, r0"},
			want: "mov r1, r0",
		},
		{
			// A decoder that built no text at all still gets a usable rendering.
			name: "empty text falls back to op target",
			ins:  Insn{Op: "bl", Flow: FlowCall, Target: 0x1012, HasTarget: true},
			want: "bl 0x1012",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := tc.ins
			ins.annotate()
			if ins.Text != tc.want {
				t.Errorf("text = %q, want %q", ins.Text, tc.want)
			}
		})
	}
}
