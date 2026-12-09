package arch

import "testing"

// TestThumb1ITBlocks checks the IT block headers. The mask in bits [3:0] encodes
// both the block length (lowest set bit) and the T/E pattern of the instructions
// it covers. All encodings come from GNU as (armv7-none-eabi).
func TestThumb1ITBlocks(t *testing.T) {
	cases := []struct{ hex, text string }{
		{"08bf", "it eq"},
		{"04bf", "itt eq"},
		{"0cbf", "ite eq"},
		{"02bf", "ittt eq"},
		{"0abf", "itet eq"},
		{"0ebf", "itee eq"},
		{"01bf", "itttt eq"},
		{"03bf", "ittte eq"},
		{"06bf", "itte eq"},
		{"05bf", "ittet eq"},
		{"0dbf", "iteet eq"},
		{"09bf", "itett eq"},
		{"0bbf", "itete eq"},
		{"0fbf", "iteee eq"},
		{"1cbf", "itt ne"},
		{"14bf", "ite ne"},
		{"1ebf", "ittt ne"},
		{"12bf", "itee ne"},
		{"1fbf", "itttt ne"},
		// cond 0b1111 is the permanently-undefined space, spelled Al. Its
		// parity is Al's (0), not the low bit of 0xf: comparing against 1
		// inverts every T/E letter of the block (0xf1bf printed iteee).
		{"f4bf", "itt al"},
		{"f1bf", "itttt al"},
		{"fcbf", "ite al"},
		{"f9bf", "itett al"},
	}
	for _, tc := range cases {
		ins := mustDecode(t, Thumb, tc.hex, 0x1000)
		if ins.Text != tc.text {
			t.Errorf("%s: text = %q, want %q", tc.hex, ins.Text, tc.text)
		}
		if ins.Op != tc.text[:len(tc.text)-3] {
			t.Errorf("%s: op = %q, want %q", tc.hex, ins.Op, tc.text[:len(tc.text)-3])
		}
		if ins.Fault != "" {
			t.Errorf("%s: unexpected fault %q", tc.hex, ins.Fault)
		}
	}
}

// TestThumb1ExtendAndReverse covers the extend (with and without rotate) and byte
// reversal families, plus CPS and SETEND.
func TestThumb1ExtendAndReverse(t *testing.T) {
	cases := []struct{ hex, text string }{
		{"11b2", "sxth r1, r2"},
		{"51b2", "sxtb r1, r2"},
		{"91b2", "uxth r1, r2"},
		{"d1b2", "uxtb r1, r2"},
		{"0ffa92f1", "sxth r1, r2, ror #8"},
		{"0ffaa2f1", "sxth r1, r2, ror #16"},
		{"0ffab2f1", "sxth r1, r2, ror #24"},
		{"4ffa92f1", "sxtb r1, r2, ror #8"},
		{"4ffaa2f1", "sxtb r1, r2, ror #16"},
		{"4ffab2f1", "sxtb r1, r2, ror #24"},
		{"1ffa92f1", "uxth r1, r2, ror #8"},
		{"1ffaa2f1", "uxth r1, r2, ror #16"},
		{"1ffab2f1", "uxth r1, r2, ror #24"},
		{"5ffa92f1", "uxtb r1, r2, ror #8"},
		{"5ffaa2f1", "uxtb r1, r2, ror #16"},
		{"5ffab2f1", "uxtb r1, r2, ror #24"},
		{"11ba", "rev r1, r2"},
		{"63ba", "rev16 r3, r4"},
		{"f5ba", "revsh r5, r6"},
		{"62b6", "cpsie i"},
		{"72b6", "cpsid i"},
		{"61b6", "cpsie f"},
		{"71b6", "cpsid f"},
		{"63b6", "cpsie if"},
		{"73b6", "cpsid if"},
		{"67b6", "cpsie aif"},
		{"77b6", "cpsid aif"},
		{"50b6", "setend le"},
		{"58b6", "setend be"},
	}
	for _, tc := range cases {
		ins := mustDecode(t, Thumb, tc.hex, 0x1000)
		if ins.Text != tc.text {
			t.Errorf("%s: text = %q, want %q", tc.hex, ins.Text, tc.text)
		}
		if ins.Fault != "" {
			t.Errorf("%s: unexpected fault %q", tc.hex, ins.Fault)
		}
	}
}

// TestThumb1MultiTransfer covers STM/LDM writeback, the PC in LDM lists (which
// makes the instruction an indirect jump) and the PUSH/POP LR/PC aliases.
func TestThumb1MultiTransfer(t *testing.T) {
	cases := []struct {
		hex, text string
		flow      Flow
	}{
		{"0ec0", "stmia r0!, {r1, r2, r3}", FlowNext},
		{"06c8", "ldmia r0!, {r1, r2}", FlowNext},
		{"03c8", "ldmia r0!, {r0, r1}", FlowNext},
		{"06c0", "stmia r0!, {r1, r2}", FlowNext},
	}
	for _, tc := range cases {
		ins := mustDecode(t, Thumb, tc.hex, 0x1000)
		if ins.Text != tc.text {
			t.Errorf("%s: text = %q, want %q", tc.hex, ins.Text, tc.text)
		}
		if ins.Flow != tc.flow {
			t.Errorf("%s: flow = %v, want %v", tc.hex, ins.Flow, tc.flow)
		}
	}
}

// TestThumb1LDMWithPC checks that an LDM whose list includes PC is reported as an
// indirect jump, so recursive descent follows the loaded value instead of falling
// through the function epilogue. The 16-bit T1 form can only list r0-r7, so the
// encoding here is the 32-bit `ldmia r1!, {r2, pc}`.
func TestThumb1LDMWithPC(t *testing.T) {
	ins := mustDecode(t, Thumb, "b1e80480", 0x1000)
	if ins.Flow != FlowIndJump {
		t.Fatalf("flow = %v, want %v (text %q)", ins.Flow, FlowIndJump, ins.Text)
	}
}

// TestThumb1AddressForms covers ADR alignment (PC reads addr+4 then aligns down)
// and the ADD Rd, SP, #imm*4 (T2) form that shares the same space.
func TestThumb1AddressForms(t *testing.T) {
	ins := mustDecode(t, Thumb, "03a0", 0x1000)
	if ins.Op != "adr" {
		t.Fatalf("op = %q, want adr (text %q)", ins.Op, ins.Text)
	}
	// PC = 0x1004, aligned down to 0x1004, plus 3*4.
	if len(ins.Refs) != 1 || ins.Refs[0].Addr != 0x1010 {
		t.Fatalf("refs = %+v, want [{Addr:0x1010}]", ins.Refs)
	}

	add := mustDecode(t, Thumb, "04a8", 0x1000)
	if add.Text != "add r0, sp, #16" {
		t.Errorf("text = %q, want %q", add.Text, "add r0, sp, #16")
	}
	if len(add.Refs) != 0 {
		t.Errorf("ADD Rd, SP must not carry a reference: %+v", add.Refs)
	}
}

// TestThumb1HighRegisters checks the special data processing forms where Rm is
// the full 4-bit field and Rdn takes its high bit from bit 7.
func TestThumb1HighRegisters(t *testing.T) {
	cases := []struct{ hex, text string }{
		{"4146", "mov r1, r8"},
		{"4047", "bx r8"},
	}
	for _, tc := range cases {
		ins := mustDecode(t, Thumb, tc.hex, 0x1000)
		if ins.Text != tc.text {
			t.Errorf("%s: text = %q, want %q", tc.hex, ins.Text, tc.text)
		}
	}
}
