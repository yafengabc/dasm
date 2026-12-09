package arch

import "fmt"

// Thumb-2 load/store, multiple-transfer, table branch, multiply and system
// instruction decoding. Each function fills the instruction it is given and
// returns false when the encoding is not modelled here, so the caller emits
// `.word` with the correct 4-byte length.

func decodeThumb32Multi(x uint32, out *Insn) bool {
	hw1 := uint16(x & 0xFFFF)
	hw2 := uint16(x >> 16)
	setText := func(op, text string) bool { out.Op, out.Text = op, text; return true }

	// Only STM/LDM reach here: bit6 must be clear, otherwise the encoding
	// belongs to the exclusive/dual-transfer/table-branch space.
	if hw1&0x0040 != 0 {
		return false
	}
	rn := thumbRegName(int(hw1 & 0xF))
	load := hw1&0x0010 != 0
	wback := hw1&0x0020 != 0
	inc := hw1&0x0080 != 0

	// PUSH.W/POP.W are the STMDB SP! / LDMIA SP! aliases.
	if hw1 == 0xE92D {
		return setText("push.w", fmt.Sprintf("push.w %s", thumb2RegList(hw2)))
	}
	if hw1 == 0xE8BD {
		if hw2&(1<<15) != 0 {
			out.Flow = FlowIndJump
		}
		return setText("pop.w", fmt.Sprintf("pop.w %s", thumb2RegList(hw2)))
	}

	name := "stmia"
	if load {
		name = "ldmia"
	}
	if !inc {
		name = "stmdb"
		if load {
			name = "ldmdb"
		}
	}
	text := name + " " + rn
	if wback {
		text += "!"
	}
	text += ", " + thumb2RegList(hw2)
	// Only the update forms of STM/LDM take the .w suffix.
	op := name
	if !inc && !wback {
		op = name + ".w"
		text = op + text[len(name):]
	}
	if load && hw2&(1<<15) != 0 {
		out.Flow = FlowIndJump
	}
	return setText(op, text)
}

// decodeThumb32LoadStore handles the imm12 family (T3), the register offset form
// (T2) and the imm8 indexed forms (T4), plus the PC relative literal load.
func decodeThumb32LoadStore(x uint32, addr uint64, out *Insn) bool {
	hw1 := uint16(x & 0xFFFF)
	hw2 := uint16(x >> 16)
	setText := func(op, text string) bool { out.Op, out.Text = op, text; return true }

	rn := uint32(hw1 & 0xF)
	rt := uint32(hw2 >> 12 & 0xF)
	size := uint32(hw1 >> 5 & 3)
	signed := uint32(hw1 >> 8 & 1)
	load := hw1&0x0010 != 0
	rnName := thumbRegName(int(rn))
	rtName := thumbRegName(int(rt))
	imm12 := uint32(hw2 & 0xFFF)

	// Prefetch hints are encoded with Rt == PC.
	if rt == 15 {
		switch {
		case size == 0 && signed == 1:
			return setText("pli", fmt.Sprintf("pli [%s, #%d]", rnName, imm12))
		case size == 0 && load:
			return setText("pld", fmt.Sprintf("pld [%s, #%d]", rnName, imm12))
		}
	}

	var op string
	switch {
	case size == 0 && signed == 1:
		op = "ldrsb.w"
	case size == 1 && signed == 1:
		op = "ldrsh.w"
	case size == 2 && load:
		op = "ldr.w"
	case size == 2:
		op = "str.w"
	case size == 0 && load:
		op = "ldrb.w"
	case size == 0:
		op = "strb.w"
	case size == 1 && load:
		op = "ldrh.w"
	default:
		op = "strh.w"
	}

	switch {
	case hw1&0x0080 != 0:
		// T3: [Rn, #imm12], and the PC relative literal load.
		if rn == 15 {
			if load && size == 2 {
				target := ((addr + 4) &^ 3) + uint64(imm12)
				out.Refs = append(out.Refs, Ref{Addr: target, Kind: "litpool", Via: "pc-rel"})
				return setText(op, fmt.Sprintf("%s %s, [pc, #%#x]\t; %#x", op, rtName, imm12, target))
			}
			return setText(op, fmt.Sprintf("%s %s, [pc, #%d]", op, rtName, imm12))
		}
		return setText(op, fmt.Sprintf("%s %s, [%s, #%#x]", op, rtName, rnName, imm12))

	case hw2&0x0800 != 0:
		// T4: [Rn, #imm8]. bit10 pre-index, bit9 add, bit8 writeback.
		imm := uint32(hw2 & 0xFF)
		sign := "-"
		if hw2&0x0200 != 0 {
			sign = "+"
		}
		pre := hw2&0x0400 != 0
		wback := hw2&0x0100 != 0
		if sign == "+" {
			sign = ""
		}
		switch {
		case pre && wback:
			return setText(op, fmt.Sprintf("%s %s, [%s, #%s%d]!", op, rtName, rnName, sign, imm))
		case pre:
			return setText(op, fmt.Sprintf("%s %s, [%s, #%s%d]", op, rtName, rnName, sign, imm))
		default:
			return setText(op, fmt.Sprintf("%s %s, [%s], #%s%d", op, rtName, rnName, sign, imm))
		}

	default:
		// T2: [Rn, Rm, LSL #imm2].
		rm := thumbRegName(int(hw2 & 0xF))
		if imm2 := uint32(hw2 >> 4 & 3); imm2 != 0 {
			return setText(op, fmt.Sprintf("%s %s, [%s, %s, lsl #%d]", op, rtName, rnName, rm, imm2))
		}
		return setText(op, fmt.Sprintf("%s %s, [%s, %s]", op, rtName, rnName, rm))
	}
}

// decodeThumb32Extra covers the table branch, exclusive/dual transfers, the
// multiply and unary-data-processing spaces, plus MRS/MSR, hints and barriers.
func decodeThumb32Extra(x uint32, out *Insn) bool {
	hw1 := uint16(x & 0xFFFF)
	hw2 := uint16(x >> 16)
	setText := func(op, text string) bool { out.Op, out.Text = op, text; return true }

	rnName := thumbRegName(int(hw1 & 0xF))
	rdName := thumbRegName(int(hw2 >> 8 & 0xF))

	switch {
	case hw1&0xFFF0 == 0xE8D0 && hw2&0xFFE0 == 0xF000:
		// TBB/TBH: computed jump through a table of offsets.
		rm := thumbRegName(int(hw2 & 0xF))
		out.Flow = FlowIndJump
		if hw2&0x0010 != 0 {
			return setText("tbh", fmt.Sprintf("tbh [%s, %s, lsl #1]", rnName, rm))
		}
		return setText("tbb", fmt.Sprintf("tbb [%s, %s]", rnName, rm))

	case hw1&0xFFF0 == 0xE9D0: // LDRD (immediate)
		return setText("ldrd", fmt.Sprintf("ldrd %s, %s, [%s, #%d]",
			thumbRegName(int(hw2>>12&0xF)), thumbRegName(int(hw2>>8&0xF)),
			rnName, uint32(hw2&0xFF)*4))

	case hw1&0xFFF0 == 0xE9C0: // STRD (immediate)
		return setText("strd", fmt.Sprintf("strd %s, %s, [%s, #%d]",
			thumbRegName(int(hw2>>12&0xF)), thumbRegName(int(hw2>>8&0xF)),
			rnName, uint32(hw2&0xFF)*4))

	case hw1&0xFFF0 == 0xE850:
		// LDREX
		if off := uint32(hw2&0xFF) * 4; off != 0 {
			return setText("ldrex", fmt.Sprintf("ldrex %s, [%s, #%#x]",
				thumbRegName(int(hw2>>12&0xF)), rnName, off))
		}
		return setText("ldrex", fmt.Sprintf("ldrex %s, [%s]", thumbRegName(int(hw2>>12&0xF)), rnName))

	case hw1&0xFFF0 == 0xE840:
		// STREX
		if off := uint32(hw2>>4&0xFF) * 4; off != 0 {
			return setText("strex", fmt.Sprintf("strex %s, %s, [%s, #%#x]",
				thumbRegName(int(hw2&0xF)), thumbRegName(int(hw2>>12&0xF)), rnName, off))
		}
		return setText("strex", fmt.Sprintf("strex %s, %s, [%s]",
			thumbRegName(int(hw2&0xF)), thumbRegName(int(hw2>>12&0xF)), rnName))

	case hw1&0xFFF0 == 0xFA00 && hw2&0xF0F0 == 0xF000:
		// Shift by register.
		op := [4]string{"lsl.w", "lsr.w", "asr.w", "ror.w"}[hw1>>5&3]
		return setText(op, fmt.Sprintf("%s %s, %s, %s", op, rdName, rnName,
			thumbRegName(int(hw2&0xF))))

	case hw1&0xFF00 == 0xFA00 && hw2&0xF000 == 0xF000 && hw2&0x00C0 == 0x0080 && hw1&0x00A0 == 0:
		// Extend with rotate: SXTH/UXTH/SXTB/UXTB with ROR #8, #16 or #24.
		// bits [7:6] of hw2 are the constant 0b10, [5:4] the rotate, and the
		// hw1 nibble selects signed/unsigned (bit 0) and halfword/byte (bit 2).
		nib := hw1 >> 4 & 0xF
		op := "sxth"
		if nib&1 != 0 {
			op = "uxth"
		}
		if nib&4 != 0 {
			if nib&1 != 0 {
				op = "uxtb"
			} else {
				op = "sxtb"
			}
		}
		if rot := uint32(hw2 >> 4 & 3); rot != 0 {
			return setText(op, fmt.Sprintf("%s %s, %s, ror #%d", op, rdName,
				thumbRegName(int(hw2&0xF)), rot*8))
		}
		return setText(op, fmt.Sprintf("%s %s, %s", op, rdName, thumbRegName(int(hw2&0xF))))

	case hw1&0xFF00 == 0xFA00 && hw2&0xF000 == 0xF000:
		// Unary data processing: REV*, RBIT, CLZ, SXTB16/UXTB16 and the
		// extend-with-rotate forms, whose bits [5:4] select ROR #8/#16/#24.
		var op string
		switch uint32(hw1>>4&0xF)<<8 | uint32(hw2>>4&0xF) {
		case 0x908:
			op = "rev.w"
		case 0x909:
			op = "rev16.w"
		case 0x90B:
			op = "revsh.w"
		case 0x90A:
			op = "rbit"
		case 0xB08:
			op = "clz"
		case 0x208:
			op = "sxtb16"
		case 0x308:
			op = "uxtb16"
		}
		if op == "" {
			return false
		}
		return setText(op, fmt.Sprintf("%s %s, %s", op, rdName, thumbRegName(int(hw2&0xF))))

	case hw1&0xFF00 == 0xFB00 && hw1&0x0040 == 0:
		// MUL/MLA/MLS and the 32x32 -> 64 long multiplies.
		rm := thumbRegName(int(hw2 & 0xF))
		rd := thumbRegName(int(hw2 >> 8 & 0xF))
		switch hw1 >> 4 & 0xF {
		case 0x0:
			ra := uint32(hw2 >> 12 & 0xF)
			switch {
			case ra == 15:
				return setText("mul", fmt.Sprintf("mul %s, %s, %s", rd, rnName, rm))
			case hw2&0x0010 != 0:
				return setText("mls", fmt.Sprintf("mls %s, %s, %s, %s", rd, rnName, rm, thumbRegName(int(ra))))
			default:
				return setText("mla", fmt.Sprintf("mla %s, %s, %s, %s", rd, rnName, rm, thumbRegName(int(ra))))
			}
		case 0x8, 0xA:
			op := "smull"
			if hw1>>4&0xF == 0xA {
				op = "umull"
			}
			return setText(op, fmt.Sprintf("%s %s, %s, %s, %s", op,
				thumbRegName(int(hw2>>12&0xF)), rd, rnName, rm))
		}
		return false

	case hw1 == 0xF3EF && hw2&0xF000 == 0x8000:
		return setText("mrs", fmt.Sprintf("mrs %s, %s", rdName, thumbSpecialReg(uint32(hw2&0xFF))))

	case hw1&0xFFF0 == 0xF380 && hw2&0xFF00 == 0x8800:
		return setText("msr", fmt.Sprintf("msr %s, %s", thumbSpecialReg(uint32(hw2&0xFF)), rnName))

	case hw1 == 0xF3AF && hw2&0xF000 == 0x8000:
		switch hw2 & 0x00FF {
		case 0x00:
			return setText("nop.w", "nop.w")
		case 0x01:
			return setText("yield.w", "yield.w")
		case 0x02:
			return setText("wfe.w", "wfe.w")
		case 0x03:
			return setText("wfi.w", "wfi.w")
		case 0x04:
			return setText("sev.w", "sev.w")
		}
		return setText("hint.w", fmt.Sprintf("hint.w #%d", uint32(hw2&0xFF)))

	case hw1 == 0xF3BF && hw2&0xFF00 == 0x8F00:
		opt := thumbBarrierOpt(uint32(hw2 & 0xF))
		switch hw2 & 0x00F0 {
		case 0x20:
			return setText("clrex", "clrex")
		case 0x40:
			return setText("dsb", "dsb "+opt)
		case 0x50:
			return setText("dmb", "dmb "+opt)
		case 0x60:
			return setText("isb", "isb "+opt)
		}
		return false
	}
	return false
}

func thumbSpecialReg(n uint32) string {
	switch n {
	case 0:
		return "apsr"
	case 1:
		return "iapsr"
	case 2:
		return "eapsr"
	case 3:
		return "xpsr"
	case 5:
		return "ipsr"
	case 6:
		return "epsr"
	case 7:
		return "iepsr"
	case 8:
		return "msp"
	case 9:
		return "psp"
	case 16:
		return "primask"
	case 19:
		return "basepri"
	case 20:
		return "basepri_max"
	case 22:
		return "faultmask"
	case 23:
		return "control"
	}
	return fmt.Sprintf("#%d", n)
}

func thumbBarrierOpt(n uint32) string {
	switch n {
	case 0xF:
		return "sy"
	case 0xE:
		return "st"
	case 0xB:
		return "ish"
	case 0xA:
		return "ishst"
	case 0x7:
		return "nsh"
	case 0x6:
		return "nshst"
	case 0x3:
		return "osh"
	case 0x2:
		return "oshst"
	}
	return fmt.Sprintf("#%d", n)
}
