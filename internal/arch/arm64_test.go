package arch

import "testing"

func TestArm64ControlFlow(t *testing.T) {
	cases := []struct {
		name   string
		hex    string
		addr   uint64
		flow   Flow
		target uint64
		hasTgt bool
		cond   string
	}{
		{"b", "04000014", 0x400000, FlowJump, 0x400010, true, ""},
		{"b.eq", "80000054", 0x400000, FlowCond, 0x400010, true, "eq"},
		{"b.ne", "81000054", 0x400000, FlowCond, 0x400010, true, "ne"},
		{"bl", "04000094", 0x400000, FlowCall, 0x400010, true, ""},
		{"blr", "00013fd6", 0x400000, FlowIndCall, 0, false, ""},
		{"br", "00011fd6", 0x400000, FlowIndJump, 0, false, ""},
		{"br x30", "c0031fd6", 0x400000, FlowRet, 0, false, ""},
		{"ret", "c0035fd6", 0x400000, FlowRet, 0, false, ""},
		{"eret", "e0039fd6", 0x400000, FlowRet, 0, false, ""},
		{"cbz", "800000b4", 0x400000, FlowCond, 0x400010, true, "cbz"},
		{"cbnz", "81000035", 0x400000, FlowCond, 0x400010, true, "cbnz"},
		{"tbz", "80001836", 0x400000, FlowCond, 0x400010, true, "tbz"},
		{"tbnz", "810040b7", 0x400000, FlowCond, 0x400010, true, "tbnz"},
		{"svc", "010000d4", 0x400000, FlowSyscall, 0, false, ""},
		{"brk", "000020d4", 0x400000, FlowTrap, 0, false, ""},
		{"hlt", "000040d4", 0x400000, FlowTrap, 0, false, ""},
		{"nop", "1f2003d5", 0x400000, FlowNext, 0, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := mustDecode(t, AArch64, tc.hex, tc.addr)
			if ins.Len != 4 {
				t.Errorf("len = %d, want 4", ins.Len)
			}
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

func TestArm64PCRelRefs(t *testing.T) {
	cases := []struct {
		name string
		hex  string
		addr uint64
		kind string
		via  string
		want uint64
	}{
		// ldr x0, .+0x10 -> 0x400010
		{"ldr literal", "80000058", 0x400000, "litpool", "pc-rel", 0x400010},
		{"ldrsw literal", "80000098", 0x400000, "litpool", "pc-rel", 0x400010},
		{"prfm literal", "800000d8", 0x400000, "data", "pc-rel", 0x400010},
		{"adr", "80000010", 0x400000, "data", "adr", 0x400010},
		// adrp x0, . -> page base of the instruction, rel 0
		{"adrp", "00000090", 0x400000, "data", "adrp", 0x400000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ins := mustDecode(t, AArch64, tc.hex, tc.addr)
			if len(ins.Refs) != 1 {
				t.Fatalf("refs = %v", ins.Refs)
			}
			ref := ins.Refs[0]
			if ref.Addr != tc.want || ref.Kind != tc.kind || ref.Via != tc.via {
				t.Errorf("ref = %+v, want {%#x %s %s}", ref, tc.want, tc.kind, tc.via)
			}
		})
	}
}

func TestArm64Text(t *testing.T) {
	cases := map[string]string{
		"fd7bbfa9": "stp x29, x30, [sp,#-16]!",
		"fd030091": "mov x29, sp",
		"ff430091": "add sp, sp, #0x10",
		"80000054": "b.eq 0x400010",
		"80001836": "tbz w0, #3, 0x400010",
	}
	for h, want := range cases {
		ins := mustDecode(t, AArch64, h, 0x400000)
		if ins.Text != want {
			t.Errorf("%s text = %q, want %q", h, ins.Text, want)
		}
	}
}

// TestArm64UDF covers the reserved "permanently undefined" space 0x0000xxxx,
// which x/arch/arm64/arm64asm has no table entry for. Linkers zero-fill with
// 0x00000000, so it must decode as a 4-byte trap rather than be rejected.
func TestArm64UDF(t *testing.T) {
	cases := []struct {
		hex  string
		text string
	}{
		{"00000000", "udf #0"},
		{"01000000", "udf #1"},
		{"09000000", "udf #9"},
		{"0a000000", "udf #0xa"},
		{"ffff0000", "udf #0xffff"},
	}
	for _, tc := range cases {
		ins := mustDecode(t, AArch64, tc.hex, 0x400000)
		if ins.Len != 4 {
			t.Errorf("%s len = %d, want 4", tc.hex, ins.Len)
		}
		if ins.Op != "udf" || ins.Text != tc.text {
			t.Errorf("%s = %q (%s), want %q", tc.hex, ins.Text, ins.Op, tc.text)
		}
		if ins.Flow != FlowTrap {
			t.Errorf("%s flow = %q, want trap", tc.hex, ins.Flow)
		}
	}
}
