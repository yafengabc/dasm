package arch

import "testing"

// TestX86VEXLength pins the VEX/EVEX instruction length. x/arch v0.20 has no
// AVX tables and does not report them as errors: it treats C5/C4/62 as legacy
// prefixes and decodes the remaining bytes, so `c5 fd d7 c0` silently became
// `prefix(0xc5) prefix(0xfd) xlatb` with Len=3 instead of 4. Consuming the whole
// instruction keeps the linear sweep aligned.
func TestX86VEXLength(t *testing.T) {
	cases := []struct {
		name string
		hex  string
		mode int
		want int
	}{
		{"2-byte VEX, mod=3", "c5fdd7c0", 64, 4},
		{"2-byte VEX, mod=0 rm=5 full", "c5fd6f0500000000", 64, 8},
		{"3-byte VEX", "c4e17dc5d7", 64, 5},
		{"EVEX", "62f17c4858c0", 64, 6},
		{"vzeroupper has no ModRM", "c5f877", 64, 3},
		{"EVEX map 0F38 (no imm8)", "62f27d488dc462f3fd", 64, 6},
		{"EVEX map 0F3A (imm8)", "62f3fd48cec100", 64, 7},
		{"plain instruction is not VEX", "90909090", 64, 0},
		{"push rbp is not VEX", "55", 64, 0},
		{"legacy prefix then VEX", "66c5fdd7c0", 64, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := make([]byte, 16)
			n := 0
			for i := 0; i+1 < len(tc.hex); i += 2 {
				b[n] = hexByte(t, tc.hex[i:i+2])
				n++
			}
			if got := x86VEXLength(b[:n], tc.mode); got != tc.want {
				t.Errorf("x86VEXLength(%s) = %d, want %d", tc.hex, got, tc.want)
			}
		})
	}
}

// TestX86VEXIsSkippedAsUnit checks that a VEX-encoded instruction the library
// cannot decode is reported as one aligned data row rather than being shredded
// into plausible-looking legacy instructions.
func TestX86VEXIsSkippedAsUnit(t *testing.T) {
	ins := mustDecode(t, X86_64, "c5fdd7c0", 0x1000)
	if ins.Len != 4 {
		t.Errorf("len = %d, want 4 (%s)", ins.Len, ins.Text)
	}
	if ins.Op != ".word" || ins.Fault != "undecodable" {
		t.Errorf("op = %q fault = %q, want .word/undecodable", ins.Op, ins.Fault)
	}
	if ins.Text != ".word 0xc0d7fdc5" {
		t.Errorf("text = %q, want .word 0xc0d7fdc5", ins.Text)
	}
	if ins.Flow != FlowNext {
		t.Errorf("flow = %q, want next", ins.Flow)
	}
}

// TestX86LegacyStillDecodes guards against the VEX check swallowing ordinary
// instructions whose first byte happens to be a prefix, and against applying the
// 64-bit VEX rule in 32-bit mode where C4/C5/62 are LES/LDS/BOUND.
func TestX86LegacyStillDecodes(t *testing.T) {
	cases := []struct {
		isa  ISA
		hex  string
		want string
	}{
		{X86_64, "f00fb1cb", "cmpxchg"},
		{X86_64, "9090", "nop"},
		{X86_64, "55", "push"},
		{X86_64, "c3", "ret"},
		// C4/C5/62 are real opcodes outside 64-bit mode.
		{X86_32, "c500000000", "lds"},
		{X86_32, "c400000000", "les"},
		{X86_32, "6200000000", "bound"},
	}
	for _, tc := range cases {
		ins := mustDecode(t, tc.isa, tc.hex, 0x1000)
		if ins.Fault != "" {
			t.Errorf("%s %s = %q (fault %q), want decoded as %q",
				tc.isa, tc.hex, ins.Text, ins.Fault, tc.want)
			continue
		}
		if ins.Op != tc.want {
			t.Errorf("%s %s op = %q, want %q", tc.isa, tc.hex, ins.Op, tc.want)
		}
	}
}

func hexByte(t *testing.T, s string) byte {
	t.Helper()
	var v byte
	for i := 0; i < 2; i++ {
		c := s[i]
		var n byte
		switch {
		case c >= '0' && c <= '9':
			n = c - '0'
		case c >= 'a' && c <= 'f':
			n = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			n = c - 'A' + 10
		default:
			t.Fatalf("bad hex %q", s)
		}
		v = v<<4 | n
	}
	return v
}
