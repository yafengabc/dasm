package arch

import "testing"

// TestThumb2DataProcessing covers the Thumb-2 data processing families: shifted
// register, modified immediate, plain binary immediate and bitfield. Every hex
// value in the tables below was produced by GNU as (armv7-none-eabi), so the
// expectations double as an encoding check rather than a guess.
func TestThumb2DataProcessing(t *testing.T) {
	cases := []struct {
		hex, text string
	}{
		{"02eb0301", "add.w r1, r2, r3"},
		{"12eb0301", "adds.w r1, r2, r3"},
		{"42eb0301", "adc.w r1, r2, r3"},
		{"62eb0301", "sbc.w r1, r2, r3"},
		{"a2eb0301", "sub.w r1, r2, r3"},
		{"c2eb0301", "rsb.w r1, r2, r3"},
		{"02ea0301", "and.w r1, r2, r3"},
		{"22ea0301", "bic.w r1, r2, r3"},
		{"42ea0301", "orr.w r1, r2, r3"},
		{"62ea0301", "orn.w r1, r2, r3"},
		{"82ea0301", "eor.w r1, r2, r3"},
		{"4fea0201", "mov.w r1, r2"},
		{"6fea0201", "mvn.w r1, r2"},
		{"4fea4211", "mov.w r1, r2, lsl #5"},
		{"a2eb0311", "sub.w r1, r2, r3, lsl #4"},
		{"02ebf311", "add.w r1, r2, r3, ror #7"},
		{"11ea020f", "tst.w r1, r2"},
		{"91ea020f", "teq.w r1, r2"},
		{"b1eb020f", "cmp.w r1, r2"},
		{"11eb020f", "cmn.w r1, r2"},
		{"02f0ff01", "and.w r1, r2, #0xff"},
		{"02f00101", "and.w r1, r2, #0x1"},
		{"02f00111", "and.w r1, r2, #0x10001"},
		{"02f00121", "and.w r1, r2, #0x1000100"},
		{"02f48031", "and.w r1, r2, #0x10000"},
		{"02f47f41", "and.w r1, r2, #0xff00"},
		{"02f47f01", "and.w r1, r2, #0xff0000"},
		{"02f07f41", "and.w r1, r2, #0xff000000"},
		{"52f0ff01", "orrs.w r1, r2, #0xff"},
		{"4ff0ff01", "mov.w r1, #0xff"},
		{"4ff02101", "mov.w r1, #0x21"},
		{"b1f1ff0f", "cmp.w r1, #0xff"},
		{"11f0ff0f", "tst.w r1, #0xff"},
		{"11f1ff0f", "cmn.w r1, #0xff"},
		{"02f2ff01", "addw r1, r2, #0xff"},
		{"a2f2ff01", "subw r1, r2, #0xff"},
		{"0df2ff01", "addw r1, sp, #0xff"},
		{"46f6ef71", "movw r1, #0x6fef"},
		{"c6f6ef71", "movt r1, #0x6fef"},
		{"c2f34d11", "ubfx r1, r2, #5, #14"},
		{"42f34d11", "sbfx r1, r2, #5, #14"},
		{"62f35211", "bfi r1, r2, #5, #14"},
		{"6ff35211", "bfc r1, #5, #14"},
	}
	for _, tc := range cases {
		ins := mustDecode(t, Thumb, tc.hex, 0x1000)
		if ins.Len != 4 {
			t.Errorf("%s: len = %d, want 4", tc.hex, ins.Len)
		}
		if ins.Text != tc.text {
			t.Errorf("%s: text = %q, want %q", tc.hex, ins.Text, tc.text)
		}
		if ins.Fault != "" {
			t.Errorf("%s: unexpected fault %q", tc.hex, ins.Fault)
		}
	}
}

// TestThumb2LoadStore covers the imm12, register offset, indexed and PC relative
// literal forms.
func TestThumb2LoadStore(t *testing.T) {
	cases := []struct {
		hex, text string
	}{
		{"d2f8ff0f", "ldr.w r0, [r2, #0xfff]"},
		{"c2f8ff0f", "str.w r0, [r2, #0xfff]"},
		{"92f8ff0f", "ldrb.w r0, [r2, #0xfff]"},
		{"82f8ff0f", "strb.w r0, [r2, #0xfff]"},
		{"b2f8ff0f", "ldrh.w r0, [r2, #0xfff]"},
		{"92f9ff0f", "ldrsb.w r0, [r2, #0xfff]"},
		{"b2f9ff0f", "ldrsh.w r0, [r2, #0xfff]"},
		{"52f82300", "ldr.w r0, [r2, r3, lsl #2]"},
		{"5df8044b", "ldr.w r4, [sp], #4"},
		{"5df80449", "ldr.w r4, [sp], #-4"},
		{"5df8044d", "ldr.w r4, [sp, #-4]!"},
		{"21f8085c", "strh.w r5, [r1, #-8]"},
		{"92f800f0", "pld [r2, #0]"},
	}
	for _, tc := range cases {
		ins := mustDecode(t, Thumb, tc.hex, 0x1000)
		if ins.Text != tc.text {
			t.Errorf("%s: text = %q, want %q", tc.hex, ins.Text, tc.text)
		}
	}
}

// TestThumb2LiteralPool checks that the PC relative literal load carries an
// absolute Ref. The PC bias is 4 (aligned down) so a load at 0x1000 sees 0x1004.
func TestThumb2LiteralPool(t *testing.T) {
	ins := mustDecode(t, Thumb, "dff86400", 0x1000)
	if len(ins.Refs) != 1 || ins.Refs[0].Addr != 0x1068 {
		t.Fatalf("refs = %+v, want [{Addr:0x1068}]", ins.Refs)
	}
	if ins.Refs[0].Kind != "litpool" || ins.Refs[0].Via != "pc-rel" {
		t.Errorf("ref kind/via = %q/%q", ins.Refs[0].Kind, ins.Refs[0].Via)
	}
}

// TestThumb2ADR checks that ADR carries the absolute PC relative reference.
func TestThumb2ADR(t *testing.T) {
	ins := mustDecode(t, Thumb, "0ff26000", 0x1000)
	if ins.Op != "adr.w" {
		t.Fatalf("op = %q, want adr.w (text %q)", ins.Op, ins.Text)
	}
	if len(ins.Refs) != 1 || ins.Refs[0].Addr != 0x1064 {
		t.Fatalf("refs = %+v, want [{Addr:0x1064}]", ins.Refs)
	}
	if ins.Refs[0].Kind != "data" || ins.Refs[0].Via != "pc-rel" {
		t.Errorf("ref kind/via = %q/%q", ins.Refs[0].Kind, ins.Refs[0].Via)
	}
}

// TestThumb2Misc covers the multiple transfer, table branch, multiply, unary and
// system spaces.
func TestThumb2Misc(t *testing.T) {
	cases := []struct {
		hex, text string
		flow      Flow
	}{
		{"80e80e00", "stmia r0, {r1, r2, r3}", FlowNext},
		{"00e90e00", "stmdb.w r0, {r1, r2, r3}", FlowNext},
		{"2de90e00", "push.w {r1, r2, r3}", FlowNext},
		{"bde80e00", "pop.w {r1, r2, r3}", FlowNext},
		{"d2e803f0", "tbb [r2, r3]", FlowIndJump},
		{"d2e813f0", "tbh [r2, r3, lsl #1]", FlowIndJump},
		{"d2e90201", "ldrd r0, r1, [r2, #8]", FlowNext},
		{"c2e90201", "strd r0, r1, [r2, #8]", FlowNext},
		{"51e8000f", "ldrex r0, [r1]", FlowNext},
		{"42e80010", "strex r0, r1, [r2]", FlowNext},
		{"02fb03f1", "mul r1, r2, r3", FlowNext},
		{"02fb0341", "mla r1, r2, r3, r4", FlowNext},
		{"02fb1341", "mls r1, r2, r3, r4", FlowNext},
		{"83fb0412", "smull r1, r2, r3, r4", FlowNext},
		{"a3fb0412", "umull r1, r2, r3, r4", FlowNext},
		{"02fa03f1", "lsl.w r1, r2, r3", FlowNext},
		{"92fa82f1", "rev.w r1, r2", FlowNext},
		{"92fa92f1", "rev16.w r1, r2", FlowNext},
		{"92fab2f1", "revsh.w r1, r2", FlowNext},
		{"92faa2f1", "rbit r1, r2", FlowNext},
		{"b2fa82f1", "clz r1, r2", FlowNext},
		{"2ffa82f1", "sxtb16 r1, r2", FlowNext},
		{"3ffa81f0", "uxtb16 r0, r1", FlowNext},
		{"eff30081", "mrs r1, apsr", FlowNext},
		{"81f30088", "msr apsr, r1", FlowNext},
		{"aff30080", "nop.w", FlowNext},
		{"aff30480", "sev.w", FlowNext},
		{"bff34f8f", "dsb sy", FlowNext},
		{"bff35f8f", "dmb sy", FlowNext},
		{"bff36f8f", "isb sy", FlowNext},
		{"bff32f8f", "clrex", FlowNext},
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

// TestThumb2WordFallback checks that unknown encodings keep the 4-byte length so a
// linear sweep stays aligned with the real instruction stream.
func TestThumb2WordFallback(t *testing.T) {
	ins := mustDecode(t, Thumb, "f7ffffff", 0x1000)
	if ins.Len != 4 {
		t.Fatalf("len = %d, want 4", ins.Len)
	}
	if ins.Op != "word" {
		t.Errorf("op = %q, want word (text %q)", ins.Op, ins.Text)
	}
}

// TestThumb2BranchText pins the 32-bit branch families: they must report their
// own mnemonic and keep their operands instead of falling through to the
// unknown `word` fallback. Two bugs stacked here. First, the BL/BLX/B.W/CBZ
// cases assigned the text without returning, so the shared thumb2Unknown tail
// overwrote op and text with `word 0x...` while leaving the flow field correct -
// a mismatch that only showed up in the disassembly text. Second, Insn.annotate
// unconditionally rewrote text to "op target", dropping the register operands.
//
// The encodings and targets below come from GNU as plus capstone: br.s is
// assembled to br.o and disassembled to fill the table, so this doubles as an
// encoding check rather than a hand-derived guess.
func TestThumb2BranchText(t *testing.T) {
	cases := []struct {
		hex          string
		op, text     string
		addr, target uint64
		flow         Flow
	}{
		{"00f016f8", "bl", "bl 0x1030", 0x1000, 0x1030, FlowCall},
		{"00f019b8", "b", "b.w 0x103a", 0x1004, 0x103a, FlowJump},
		{"00f01c80", "beq", "beq.w 0x1044", 0x1008, 0x1044, FlowCond},
		{"f8b1", "cbz", "cbz r0, 0x104e", 0x100c, 0x104e, FlowCond},
		{"18bb", "cbnz", "cbnz r0, 0x1058", 0x100e, 0x1058, FlowCond},
	}
	for _, tc := range cases {
		ins := mustDecode(t, Thumb, tc.hex, tc.addr)
		if ins.Op != tc.op {
			t.Errorf("%s: op = %q, want %q", tc.hex, ins.Op, tc.op)
		}
		if ins.Text != tc.text {
			t.Errorf("%s: text = %q, want %q", tc.hex, ins.Text, tc.text)
		}
		if ins.Flow != tc.flow {
			t.Errorf("%s: flow = %v, want %v", tc.hex, ins.Flow, tc.flow)
		}
		if !ins.HasTarget || ins.Target != tc.target {
			t.Errorf("%s: target = %#x (has=%v), want %#x", tc.hex, ins.Target, ins.HasTarget, tc.target)
		}
	}
}
