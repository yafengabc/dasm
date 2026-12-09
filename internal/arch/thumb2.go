package arch

import "fmt"

// Thumb-2 data processing decoding: shifted register, modified immediate, plain
// binary immediate and bitfield. Each decoder takes the instruction being built,
// returns true when it recognised the encoding, and leaves Op empty when it did
// not so the caller can fall back to `.word` (which keeps the 4-byte length and
// therefore the alignment of a linear sweep).

func thumbRegName(i int) string {
	switch i {
	case 13:
		return "sp"
	case 14:
		return "lr"
	case 15:
		return "pc"
	}
	return fmt.Sprintf("r%d", i)
}

func thumb2RegList(list uint16) string {
	var parts []string
	for i := 0; i < 16; i++ {
		if list&(1<<uint(i)) != 0 {
			parts = append(parts, thumbRegName(i))
		}
	}
	return "{" + joinComma(parts) + "}"
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

// thumb2Shift renders the register shift suffix of the shifted-register forms.
func thumb2Shift(typ, imm uint32) string {
	names := [4]string{"lsl", "lsr", "asr", "ror"}
	if imm == 0 && typ != 3 {
		return ""
	}
	return fmt.Sprintf(", %s #%d", names[typ&3], imm)
}

// thumb2DPOp maps the 4-bit op field shared by the shifted-register and modified
// immediate families. The caller adds the ".w"/"s.w" suffix.
func thumb2DPOp(op4 uint32) string {
	switch op4 {
	case 0x0:
		return "and"
	case 0x1:
		return "bic"
	case 0x2:
		return "orr"
	case 0x3:
		return "orn"
	case 0x4:
		return "eor"
	case 0x8:
		return "add"
	case 0xA:
		return "adc"
	case 0xB:
		return "sbc"
	case 0xD:
		return "sub"
	case 0xE:
		return "rsb"
	}
	return ""
}

// thumb2CmpOp maps the compare aliases, which are encoded with Rd == PC.
func thumb2CmpOp(op4 uint32) string {
	switch op4 {
	case 0x0:
		return "tst.w"
	case 0x4:
		return "teq.w"
	case 0x8:
		return "cmn.w"
	case 0xD:
		return "cmp.w"
	}
	return ""
}

// thumb2DPName builds the mnemonic for a data processing op, honouring the
// flag-setting bit. RSB has no S variant in this encoding.
func thumb2DPName(op4, s uint32) string {
	op := thumb2DPOp(op4)
	if op == "" {
		return ""
	}
	if s == 1 && op4 != 0xE {
		return op + "s.w"
	}
	return op + ".w"
}

// thumb2MovName builds MOV/MVN, which are encoded as ORR/ORN with Rn == PC.
func thumb2MovName(base string, s uint32) string {
	if s == 1 {
		return base + "s.w"
	}
	return base + ".w"
}

func decodeThumb32Data(x uint32, addr uint64, out *Insn) bool {
	hw1 := uint16(x & 0xFFFF)
	hw2 := uint16(x >> 16)
	setText := func(op, text string) bool { out.Op, out.Text = op, text; return true }

	rn := uint32(hw1 & 0xF)
	rd := uint32(hw2 >> 8 & 0xF)
	s := uint32(hw1 >> 4 & 1)
	op4 := uint32(hw1 >> 5 & 0xF)
	rnName := thumbRegName(int(rn))
	rdName := thumbRegName(int(rd))

	// Shifted register: 1110 101 op S Rn | 0 imm3 Rd imm2 type Rm
	if hw1&0xFE00 == 0xEA00 && hw2&0x8000 == 0 {
		rm := thumbRegName(int(hw2&0xF)) +
			thumb2Shift(uint32(hw2>>4&3), uint32(hw2>>12&7)<<2|uint32(hw2>>6&3))

		if rd == 15 && s == 1 {
			op := thumb2CmpOp(op4)
			if op == "" {
				return false
			}
			return setText(op, fmt.Sprintf("%s %s, %s", op, rnName, rm))
		}
		if rn == 15 {
			switch op4 {
			case 0x2:
				op := thumb2MovName("mov", s)
				return setText(op, fmt.Sprintf("%s %s, %s", op, rdName, rm))
			case 0x3:
				op := thumb2MovName("mvn", s)
				return setText(op, fmt.Sprintf("%s %s, %s", op, rdName, rm))
			}
			return false
		}
		op := thumb2DPName(op4, s)
		if op == "" {
			return false
		}
		return setText(op, fmt.Sprintf("%s %s, %s, %s", op, rdName, rnName, rm))
	}

	// Modified immediate: 1111 0 i 0 op S Rn | 0 imm3 Rd imm8
	if hw1&0xFA00 == 0xF000 && hw2&0x8000 == 0 {
		imm := thumbExpandImm(uint32(hw1>>10&1)<<11 | uint32(hw2>>12&7)<<8 | uint32(hw2&0xFF))

		if rd == 15 && s == 1 {
			op := thumb2CmpOp(op4)
			if op == "" {
				return false
			}
			return setText(op, fmt.Sprintf("%s %s, #%#x", op, rnName, imm))
		}
		if rn == 15 {
			switch op4 {
			case 0x2:
				op := thumb2MovName("mov", s)
				return setText(op, fmt.Sprintf("%s %s, #%#x", op, rdName, imm))
			case 0x3:
				op := thumb2MovName("mvn", s)
				return setText(op, fmt.Sprintf("%s %s, #%#x", op, rdName, imm))
			}
			return false
		}
		op := thumb2DPName(op4, s)
		if op == "" {
			return false
		}
		return setText(op, fmt.Sprintf("%s %s, %s, #%#x", op, rdName, rnName, imm))
	}

	// Plain binary immediate: ADDW/SUBW/ADR and MOVW/MOVT.
	if hw1&0xFB00 == 0xF200 && hw2&0x8000 == 0 {
		imm := uint32(hw1>>10&1)<<11 | uint32(hw2>>12&7)<<8 | uint32(hw2&0xFF)
		switch {
		case hw1&0x0040 != 0:
			// MOVW/MOVT carry imm4 in the Rn field: imm16 = imm4:i:imm3:imm8.
			imm16 := uint32(hw1&0xF)<<12 | imm
			op := "movw"
			if hw1&0x0080 != 0 {
				op = "movt"
			}
			return setText(op, fmt.Sprintf("%s %s, #%#x", op, rdName, imm16))
		case hw1&0x0020 != 0: // SUBW
			return setText("subw", fmt.Sprintf("subw %s, %s, #%#x", rdName, rnName, imm))
		case rn == 15: // ADR: PC relative, aligned down first.
			base := (addr + 4) &^ 3
			target := uint64(int64(base) + int64(imm))
			if hw1&0x0080 != 0 {
				target = uint64(int64(base) - int64(imm))
			}
			out.Refs = append(out.Refs, Ref{Addr: target, Kind: "data", Via: "pc-rel"})
			return setText("adr.w", fmt.Sprintf("adr.w %s, %#x", rdName, target))
		default: // ADDW
			return setText("addw", fmt.Sprintf("addw %s, %s, #%#x", rdName, rnName, imm))
		}
	}

	// Bitfield: UBFX/SBFX encode width-1, BFI/BFC encode the msb.
	if hw1&0xFF00 == 0xF300 && hw2&0x8000 == 0 {
		lsb := uint32(hw2>>12&7)<<2 | uint32(hw2>>6&3)
		field := uint32(hw2 & 0x1F)
		// BFI/BFC are selected by bit5, UBFX by bit7 (SBFX has neither).
		switch {
		case hw1&0x0020 != 0:
			if field < lsb {
				return false
			}
			width := field - lsb + 1
			if rn == 15 {
				return setText("bfc", fmt.Sprintf("bfc %s, #%d, #%d", rdName, lsb, width))
			}
			return setText("bfi", fmt.Sprintf("bfi %s, %s, #%d, #%d", rdName, rnName, lsb, width))
		case hw1&0x0080 != 0:
			return setText("ubfx", fmt.Sprintf("ubfx %s, %s, #%d, #%d", rdName, rnName, lsb, field+1))
		default:
			return setText("sbfx", fmt.Sprintf("sbfx %s, %s, #%d, #%d", rdName, rnName, lsb, field+1))
		}
	}

	return false
}

// thumbExpandImm expands the 12-bit Thumb-2 modified immediate: a rotated 8-bit
// value with an implicit top bit, plus the four special encodings.
func thumbExpandImm(imm12 uint32) uint32 {
	if imm12&0xC00 == 0 {
		// Byte replication patterns (no rotation).
		imm8 := imm12 & 0xFF
		switch imm12 >> 8 & 3 {
		case 0:
			return imm8
		case 1:
			return imm8<<16 | imm8
		case 2:
			return imm8<<24 | imm8<<8
		default:
			return imm8<<24 | imm8<<16 | imm8<<8 | imm8
		}
	}
	return thumbROR(0x80|imm12&0x7F, imm12>>7)
}

func thumbROR(v, n uint32) uint32 {
	n &= 0x1F
	if n == 0 {
		return v
	}
	return v>>n | v<<(32-n)
}

// thumb2Unknown marks an encoding that this decoder does not model. Len is already
// 4, so `.word` keeps a linear sweep aligned with the real instruction stream.
func thumb2Unknown(x uint32, out *Insn) {
	out.Op = "word"
	out.Text = fmt.Sprintf(".word %#08x", x)
}
