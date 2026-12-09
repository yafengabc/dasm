package arch

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Thumb / Thumb-2 decoding.
//
// golang.org/x/arch has no Thumb decoder, so both Thumb-1 (all 16-bit forms) and
// Thumb-2 (the 32-bit data processing, load/store, multiple transfer, multiply
// and system spaces) are decoded here. Encodings outside the modelled subset are
// reported as `.word` but keep their 4-byte length, which keeps linear sweeps and
// recursive descent aligned with the real instruction stream.

func (_ *armDecoder) decodeThumb(buf []byte, addr uint64) (Insn, error) {
	if len(buf) < 2 {
		return Insn{}, fmt.Errorf("thumb: short buffer")
	}
	hw1 := binary.LittleEndian.Uint16(buf)
	if isThumb32Prefix(hw1) {
		if len(buf) < 4 {
			return Insn{}, fmt.Errorf("thumb: short buffer")
		}
		return decodeThumb32(binary.LittleEndian.Uint32(buf), addr)
	}
	return decodeThumb16(hw1, addr)
}

// isThumb32Prefix reports whether hw starts a 32-bit Thumb-2 instruction. All
// 32-bit encodings have bits [15:11] in {0b11101, 0b11110, 0b11111}.
func isThumb32Prefix(hw uint16) bool {
	return hw&0xF800 == 0xE800 || hw&0xF800 == 0xF000 || hw&0xF800 == 0xF800
}

// thumbCond names the 4-bit condition field. Index 15 is the "permanently
// undefined" encoding, which assemblers spell Al.
var thumbCond = [16]string{"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
	"hi", "ls", "ge", "lt", "gt", "le", "", "al"}

func decodeThumb16(hw uint16, addr uint64) (Insn, error) {
	out := Insn{
		Addr:  addr,
		Len:   2,
		Bytes: []byte{byte(hw), byte(hw >> 8)},
		ISA:   Thumb,
		Flow:  FlowNext,
	}
	next := addr + 2
	setText := func(op, text string) { out.Op, out.Text = op, text }

	rd3 := hw & 7
	rn3 := hw >> 3 & 7
	low := uint8(hw & 0xFF)
	litBase := uint64((next + 2) &^ 3) // PC reads addr+4, aligned down

	switch {
	case hw&0xE000 == 0x0000 && hw&0x1800 == 0x1800:
		// ADD/SUB register or 3-bit immediate.
		op := "add"
		if hw&0x0200 != 0 {
			op = "sub"
		}
		if hw&0x0400 != 0 {
			setText(op, fmt.Sprintf("%s r%d, r%d, #%d", op, rd3, rn3, hw>>6&7))
		} else {
			setText(op, fmt.Sprintf("%s r%d, r%d, r%d", op, rd3, rn3, hw>>6&7))
		}

	case hw&0xE000 == 0x0000:
		// LSL/LSR/ASR by immediate.
		op := [3]string{"lsl", "lsr", "asr"}[hw>>11&3]
		setText(op, fmt.Sprintf("%s r%d, r%d, #%d", op, rd3, rn3, hw>>6&0x1F))

	case hw&0xE000 == 0x2000:
		// MOV/CMP/ADD/SUB 8-bit immediate.
		op := [4]string{"mov", "cmp", "add", "sub"}[hw>>11&3]
		setText(op, fmt.Sprintf("%s r%d, #%d", op, hw>>8&7, low))

	case hw&0xFC00 == 0x4000:
		// Data processing (register).
		ops := [16]string{"and", "eor", "lsl", "lsr", "asr", "adc", "sbc", "ror",
			"tst", "neg", "cmp", "cmn", "orr", "mul", "bic", "mvn"}
		op := ops[hw>>6&0xF]
		setText(op, fmt.Sprintf("%s r%d, r%d", op, rd3, rn3))

	case hw&0xFC00 == 0x4400:
		// Special data processing / branch exchange.
		op := hw >> 8 & 3
		rdn := (hw & 7) | (hw >> 4 & 8) // Rdn: low 3 bits plus H1 (bit 7)
		rm := (hw >> 3) & 0xF           // Rm is the full 4-bit field [6:3]
		switch op {
		case 0:
			setText("add", fmt.Sprintf("add r%d, r%d", rdn, rm))
		case 1:
			setText("cmp", fmt.Sprintf("cmp r%d, r%d", rdn, rm))
		case 2:
			setText("mov", fmt.Sprintf("mov r%d, r%d", rdn, rm))
			if rdn == 15 {
				if rm == 14 {
					out.Flow = FlowRet
				} else {
					out.Flow = FlowIndJump
				}
			}
		case 3:
			if hw&0x0080 != 0 {
				setText("blx", fmt.Sprintf("blx r%d", rm))
				out.Flow = FlowIndCall
			} else {
				setText("bx", fmt.Sprintf("bx r%d", rm))
				if rm == 14 {
					out.Flow = FlowRet
				} else {
					out.Flow = FlowIndJump
				}
			}
		}

	case hw&0xF800 == 0x4800:
		// LDR Rt, [PC, #imm*4] - literal pool.
		target := litBase + uint64(low)*4
		setText("ldr", fmt.Sprintf("ldr r%d, [pc, #%d]", hw>>8&7, uint32(low)*4))
		out.Refs = append(out.Refs, Ref{Addr: target, Kind: "litpool", Via: "pc-rel"})

	case hw&0xF000 == 0x5000:
		// Load/store with register offset.
		ops := [8]string{"str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh"}
		op := ops[hw>>9&7]
		setText(op, fmt.Sprintf("%s r%d, [r%d, r%d]", op, rd3, rn3, hw>>6&7))

	case hw&0xE000 == 0x6000:
		// Load/store word/byte, immediate offset.
		op := [4]string{"str", "ldr", "strb", "ldrb"}[hw>>11&3]
		off := uint32(hw>>6) & 0x1F
		if hw&0x1000 == 0 {
			off *= 4
		}
		setText(op, fmt.Sprintf("%s r%d, [r%d, #%d]", op, rd3, rn3, off))

	case hw&0xF000 == 0x8000:
		// Load/store halfword, immediate offset.
		op := "strh"
		if hw&0x0800 != 0 {
			op = "ldrh"
		}
		setText(op, fmt.Sprintf("%s r%d, [r%d, #%d]", op, rd3, rn3, (uint32(hw>>6)&0x1F)*2))

	case hw&0xF000 == 0x9000:
		// SP relative load/store.
		op := "str"
		if hw&0x0800 != 0 {
			op = "ldr"
		}
		setText(op, fmt.Sprintf("%s r%d, [sp, #%d]", op, hw>>8&7, uint32(low)*4))

	case hw&0xF000 == 0xA000:
		// Bit 11 splits the space: ADR below, ADD Rd, SP, #imm*4 above.
		if hw&0x0800 != 0 {
			// ADD Rd, SP, #imm*4 (T2).
			setText("add", fmt.Sprintf("add r%d, sp, #%d", hw>>8&7, uint32(low)*4))
			break
		}
		// ADR: PC relative, aligned down first.
		target := litBase + uint64(low)*4
		setText("adr", fmt.Sprintf("adr r%d, %#x", hw>>8&7, target))
		out.Refs = append(out.Refs, Ref{Addr: target, Kind: "data", Via: "pc-rel"})

	case hw&0xFF80 == 0xB000:
		setText("add", fmt.Sprintf("add sp, #%d", uint32(low)*4))

	case hw&0xFF80 == 0xB080:
		setText("sub", fmt.Sprintf("sub sp, #%d", uint32(low&0x7F)*4))

	case hw&0xF500 == 0xB100:
		// CBZ / CBNZ.
		op := "cbz"
		if hw&0x0800 != 0 {
			op = "cbnz"
		}
		imm := uint64(hw>>9&1)<<6 | uint64(hw>>3&0x1F)<<1
		target := next + 2 + imm
		setText(op, fmt.Sprintf("%s r%d, %#x", op, rd3, target))
		out.Flow, out.Target, out.HasTarget, out.Cond = FlowCond, target, true, op

	case hw&0xFF00 == 0xB200:
		// Extend instructions.
		op := [4]string{"sxth", "sxtb", "uxth", "uxtb"}[hw>>6&3]
		setText(op, fmt.Sprintf("%s r%d, r%d", op, rd3, rn3))

	case hw&0xFF00 == 0xBA00:
		// Byte reversal: REV, REV16 and REVSH.
		op := [4]string{"rev", "rev16", "", "revsh"}[hw>>6&3]
		setText(op, fmt.Sprintf("%s r%d, r%d", op, rd3, rn3))

	case hw&0xFFE0 == 0xB660:
		// CPS: bit4 selects disable, the low bits name the maskable interrupts.
		op := "cpsie"
		if hw&0x0010 != 0 {
			op = "cpsid"
		}
		setText(op, fmt.Sprintf("%s %s", op, thumbCPSMask(uint32(hw&7))))

	case hw&0xFFF7 == 0xB650:
		// SETEND: bit3 selects the big endian state.
		if hw&0x0008 != 0 {
			setText("setend", "setend be")
		} else {
			setText("setend", "setend le")
		}

	case hw&0xFE00 == 0xB400:
		// PUSH: bit 8 = LR.
		setText("push", fmt.Sprintf("push %s", shortRegList(low, hw&(1<<8) != 0, false)))

	case hw&0xFE00 == 0xBC00:
		// POP: bit 8 = PC.
		hasPC := hw&(1<<8) != 0
		setText("pop", fmt.Sprintf("pop %s", shortRegList(low, false, hasPC)))
		if hasPC {
			out.Flow = FlowIndJump
		}

	case hw&0xFF00 == 0xBE00:
		setText("bkpt", fmt.Sprintf("bkpt #%d", uint32(low)))
		out.Flow = FlowTrap

	case hw&0xFF00 == 0xBF00:
		switch {
		case hw&0x000F != 0:
			// IT block header: cond in bits [7:4], mask in [3:0]. The lowest set
			// bit gives the block length, the remaining bits the T/E pattern of
			// the following instructions, last instruction first.
			setText(thumbITName(uint8(low&0xF), uint8(hw>>4&0xF)), "")
			out.Text = out.Op + " " + thumbCond[hw>>4&0xF]
		case hw&0x00F0 == 0x0000:
			setText("nop", "nop")
		case hw&0x00F0 == 0x0010:
			setText("yield", "yield")
		case hw&0x00F0 == 0x0020:
			setText("wfe", "wfe")
		case hw&0x00F0 == 0x0030:
			setText("wfi", "wfi")
		case hw&0x00F0 == 0x0040:
			setText("sev", "sev")
		default:
			setText("hint", fmt.Sprintf("hint #%d", uint32(low&0xF)))
		}

	case hw&0xF000 == 0xC000:
		// STM/LDM (T1): 1100 L Rn list. Bit 11 selects load; the 16-bit forms
		// always write the base back.
		load := hw&0x0800 != 0
		rn := hw >> 8 & 7
		op := "stmia"
		if load {
			op = "ldmia"
		}
		text := fmt.Sprintf("%s r%d!, %s", op, rn, shortRegList(low, false, false))
		setText(op, text)

	case hw&0xF000 == 0xD000:
		cond := hw >> 8 & 0xF
		switch {
		case cond < 0xE:
			target := next + 2 + uint64(int64(int8(low))*2)
			suffix := thumbCond[cond]
			setText("b"+suffix, fmt.Sprintf("b%s %#x", suffix, target))
			out.Flow, out.Target, out.HasTarget, out.Cond = FlowCond, target, true, suffix
		case cond == 0xE:
			setText("udf", fmt.Sprintf("udf #%d", uint32(low)))
			out.Flow = FlowTrap
		default:
			setText("svc", fmt.Sprintf("svc #%d", uint32(low)))
			out.Flow = FlowSyscall
		}

	case hw&0xF800 == 0xE000:
		target := next + 2 + uint64(SignExtend(uint64(hw&0x7FF), 11)*2)
		setText("b", fmt.Sprintf("b %#x", target))
		out.Flow, out.Target, out.HasTarget = FlowJump, target, true

	default:
		setText("udf.w", fmt.Sprintf("udf.w %#04x", hw))
		out.Fault = fmt.Sprintf("undecodable thumb16 %#04x", hw)
	}
	out.annotate()
	return out, nil
}

func shortRegList(list uint8, lr, pc bool) string {
	var parts []string
	for i := 0; i < 8; i++ {
		if list&(1<<uint(i)) != 0 {
			parts = append(parts, fmt.Sprintf("r%d", i))
		}
	}
	if lr {
		parts = append(parts, "lr")
	}
	if pc {
		parts = append(parts, "pc")
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// thumbITName derives the IT mnemonic from the 4-bit mask and the condition.
// The lowest set bit encodes the block length (4 - index instructions); the bits
// above it, read from bit 3 downwards, give the T/E letter of each following
// instruction: "t" when the bit equals the low bit of the condition, "e"
// otherwise. So eq/mask 0x4 is `itt`, ne/mask 0xc is also `itt`, and ne/mask 0x2
// is `itee`.
//
// cond 0b1111 is not a real condition (it is the "permanently undefined" space,
// which assemblers spell Al). Its parity is the parity of Al, 0, not the low bit
// of 0xf: using 1 there inverts every T/E letter of the block.
func thumbITName(mask, cond uint8) string {
	lowest := 0
	for n := 0; n < 4; n++ {
		if mask&(1<<uint(n)) != 0 {
			lowest = n
			break
		}
	}
	parity := cond & 1
	if cond == 0xF {
		parity = 0
	}
	name := "it"
	for n := 3; n > lowest; n-- {
		if mask>>uint(n)&1 == parity {
			name += "t"
		} else {
			name += "e"
		}
	}
	return name
}

// thumbCPSMask renders the AIF bitmask of the CPS instruction.
func thumbCPSMask(mask uint32) string {
	m := ""
	if mask&4 != 0 {
		m += "a"
	}
	if mask&2 != 0 {
		m += "i"
	}
	if mask&1 != 0 {
		m += "f"
	}
	if m == "" {
		return "#0"
	}
	return m
}

// decodeThumb32 decodes a 32-bit Thumb-2 instruction, focusing on control flow
// and PC relative data access.
func decodeThumb32(x uint32, addr uint64) (Insn, error) {
	hw1 := uint16(x & 0xFFFF)
	hw2 := uint16(x >> 16)
	out := Insn{
		Addr:  addr,
		Len:   4,
		Bytes: []byte{byte(x), byte(x >> 8), byte(x >> 16), byte(x >> 24)},
		ISA:   Thumb,
		Flow:  FlowNext,
	}
	next := addr + 4
	setText := func(op, text string) { out.Op, out.Text = op, text }

	switch {
	case hw1&0xF800 == 0xF000 && hw2&0xD000 == 0xD000:
		// BL / BLX immediate (T1). Both derive the target from a spliced
		// S:J1:J2:imm10:imm11:'0' field, but BL folds Jx into Ix first:
		// I1 = NOT(J1 XOR S), I2 = NOT(J2 XOR S). Dropping the XOR with S
		// flipped the two bits and sent every call to a wild address.
		s := uint64(hw1 >> 10 & 1)
		j1 := uint64(hw2 >> 13 & 1)
		j2 := uint64(hw2 >> 11 & 1)
		if hw2&0x1000 != 0 {
			i1 := (j1 ^ s) ^ 1
			i2 := (j2 ^ s) ^ 1
			imm := s<<24 | i1<<23 | i2<<22 | uint64(hw1&0x3FF)<<12 | uint64(hw2&0x7FF)<<1
			target := uint64(int64(next) + SignExtend(imm, 25))
			setText("bl", fmt.Sprintf("bl %#x", target))
			out.Flow, out.Target, out.HasTarget = FlowCall, target, true
		} else {
			// BLX takes J1/J2 directly (no S folding).
			imm := s<<24 | j1<<23 | j2<<22 | uint64(hw1&0x3FF)<<12 | (uint64(hw2&0x7FF)<<1 | 0)
			target := uint64(int64(next)+SignExtend(imm, 25)) &^ 3
			setText("blx", fmt.Sprintf("blx %#x", target))
			out.Flow, out.Target, out.HasTarget = FlowCall, target, true
		}
		return out, nil

	case hw1&0xF800 == 0xF000 && hw2&0xD000 == 0x8000 && hw1>>6&0xF != 0xE && hw1>>6&0xF != 0xF:
		// B.W T3: conditional. The discriminating field is the condition in
		// hw1: T3 only uses cond 0..0xD, while the system instructions that
		// share this hw2 shape (mrs, msr, nop.w, sev.w, dmb, dsb, isb) carry
		// cond 0xE or 0xF. Masking on hw2 bits instead rejected every real
		// conditional branch (F000 801C fell through to `word`) while letting
		// the system instructions keep their own decoders.
		s := uint64(hw1 >> 10 & 1)
		cond := hw1 >> 6 & 0xF
		j1 := uint64(hw2 >> 13 & 1)
		j2 := uint64(hw2 >> 11 & 1)
		imm := s<<20 | j2<<19 | j1<<18 | uint64(hw1&0x3F)<<12 | uint64(hw2&0x7FF)<<1
		target := uint64(int64(next) + SignExtend(imm, 21))
		suffix := thumbCond[cond]
		setText("b"+suffix, fmt.Sprintf("b%s.w %#x", suffix, target))
		out.Flow, out.Target, out.HasTarget, out.Cond = FlowCond, target, true, suffix
		return out, nil

	case hw1&0xF800 == 0xF000 && hw2&0xD000 == 0x9000:
		// B.W T4: unconditional. Same I1/I2 folding as BL: Ix = NOT(Jx XOR S).
		s := uint64(hw1 >> 10 & 1)
		j1 := uint64(hw2 >> 13 & 1)
		j2 := uint64(hw2 >> 11 & 1)
		i1 := (j1 ^ s) ^ 1
		i2 := (j2 ^ s) ^ 1
		imm := s<<24 | i1<<23 | i2<<22 | uint64(hw1&0x3FF)<<12 | uint64(hw2&0x7FF)<<1
		target := uint64(int64(next) + SignExtend(imm, 25))
		setText("b", fmt.Sprintf("b.w %#x", target))
		out.Flow, out.Target, out.HasTarget = FlowJump, target, true
		return out, nil

	case hw1&0xF500 == 0xB100:
		// CBZ / CBNZ (T1).
		op := "cbz"
		if hw1&0x0800 != 0 {
			op = "cbnz"
		}
		imm := uint64(hw1>>9&1)<<6 | uint64(hw1>>3&0x1F)<<1 | uint64(hw2>>10&1)<<7
		target := next + imm
		setText(op, fmt.Sprintf("%s r%d, %#x", op, hw1&7, target))
		out.Flow, out.Target, out.HasTarget, out.Cond = FlowCond, target, true, op
		return out, nil

	case hw1&0xFFEF == 0xF84F, hw1&0xFFEF == 0xF85F:
		// LDR.W Rt, [PC, #imm] - literal pool.
		imm := int32(hw2 & 0xFFF)
		if hw1&0x0080 == 0 {
			imm = -imm
		}
		target := uint64(int64((next+4)&^3) + int64(imm))
		setText("ldr.w", fmt.Sprintf("ldr.w r%d, [pc, #%d]", hw2>>12&0xF, imm))
		out.Refs = append(out.Refs, Ref{Addr: target, Kind: "litpool", Via: "pc-rel"})
		return out, nil

	case hw1&0xFFF0 == 0xF7F0:
		// SVC / UDF (32-bit form): 11110 111 1 0000 imm8 | 0 imm12.
		imm := uint32(hw1&0xF)<<12 | uint32(hw2&0xFFF)
		if hw1 == 0xF7FF {
			setText("udf.w", fmt.Sprintf("udf.w #%d", imm))
			out.Flow = FlowTrap
		} else {
			setText("svc.w", fmt.Sprintf("svc.w #%d", imm))
			out.Flow = FlowSyscall
		}
		return out, nil

	case hw1&0xFE00 == 0xE800:
		// Multiple transfers, exclusive/dual transfers and table branches.
		if decodeThumb32Multi(x, &out) || decodeThumb32Extra(x, &out) {
			out.annotate()
			return out, nil
		}

	case hw1&0xFE00 == 0xF800:
		// Load/store word/byte/halfword: imm12, register offset, imm8 indexed.
		if decodeThumb32LoadStore(x, addr, &out) {
			out.annotate()
			return out, nil
		}

	case hw1&0xFE00 == 0xEA00, hw1&0xFA00 == 0xF000, hw1&0xFB00 == 0xF200,
		hw1&0xFF00 == 0xF300:
		// Data processing: shifted register, modified immediate, plain binary
		// immediate and bitfield. The F3 space also holds the system
		// instructions, so fall through to the extra decoder.
		if decodeThumb32Data(x, addr, &out) || decodeThumb32Extra(x, &out) {
			out.annotate()
			return out, nil
		}

	default:
		// Everything else lives in the FA/FB/F3 spaces or is unallocated.
		if decodeThumb32Extra(x, &out) {
			out.annotate()
			return out, nil
		}
	}
	thumb2Unknown(x, &out)
	out.annotate()
	return out, nil
}
