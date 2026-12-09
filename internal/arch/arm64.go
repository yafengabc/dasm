package arch

import (
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/arch/arm64/arm64asm"
)

// arm64Decoder decodes AArch64 (ARMv8-A) instructions.
//
// Everything is 4 bytes and always aligned. Decoding is delegated to
// golang.org/x/arch/arm64/arm64asm; this file adds the two things a model needs
// on top of the mnemonic: a control flow classification with absolute branch
// targets, and PC relative references (literal loads, ADR/ADRP).
type arm64Decoder struct {
	isa ISA
}

func (d *arm64Decoder) ISA() ISA { return d.isa }

func (d *arm64Decoder) Decode(buf []byte, addr uint64) (Insn, error) {
	if len(buf) < 4 {
		return Insn{}, fmt.Errorf("arm64: short buffer")
	}
	inst, err := arm64asm.Decode(buf)
	if err != nil {
		// x/arch/arm64/arm64asm has no table entry for UDF #imm16, but the
		// encoding is the reserved "permanently undefined" space: 0x0000xxxx
		// (bits 31..16 clear). Compilers and linkers emit 0x00000000 as
		// padding, so leaving it undecodable would shred every zero-filled
		// region into one-byte `db` rows.
		if w := binary.LittleEndian.Uint32(buf); w&0xFFFF0000 == 0 {
			out := Insn{
				Addr:  addr,
				Len:   4,
				Bytes: append([]byte(nil), buf[:4]...),
				ISA:   d.isa,
				Op:    "udf",
				Text:  "udf #" + FormatImm(uint64(w)),
				Flow:  FlowTrap,
			}
			return out, nil
		}
		return Insn{}, fmt.Errorf("arm64 decode: %w", err)
	}

	// GNUSyntax is the canonical objdump form ("b.eq 0x1234", "ldr x0, [x1]");
	// arm64asm.Inst.String() uses plan9 operand syntax which no other tool
	// output agrees with.
	text := strings.Join(strings.Fields(strings.ToLower(arm64asm.GNUSyntax(inst))), " ")
	op := strings.ToLower(inst.Op.String())
	if i := strings.IndexByte(text, ' '); i > 0 {
		op = text[:i]
	}

	out := Insn{
		Addr:  addr,
		Len:   4,
		Bytes: append([]byte(nil), buf[:4]...),
		ISA:   d.isa,
		Op:    op,
		Text:  text,
		Flow:  FlowNext,
	}

	// arm64 displacements are relative to the instruction address itself.
	var rel int64
	hasRel := false
	var cond string
	var regs []string
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		switch v := a.(type) {
		case arm64asm.PCRel:
			rel, hasRel = int64(v), true
		case arm64asm.Cond:
			cond = strings.ToLower(v.String())
		case arm64asm.Reg:
			regs = append(regs, strings.ToLower(v.String()))
		case arm64asm.RegSP:
			regs = append(regs, strings.ToLower(arm64asm.Reg(v).String()))
		}
	}
	target := uint64(int64(addr) + rel)
	firstReg := ""
	if len(regs) > 0 {
		firstReg = regs[0]
	}

	switch strings.ToUpper(inst.Op.String()) {
	case "B":
		if cond != "" {
			out.Flow, out.Cond = FlowCond, cond
		} else {
			out.Flow = FlowJump
		}
		if hasRel {
			out.Target, out.HasTarget = target, true
		}
	case "BL":
		out.Flow = FlowCall
		if hasRel {
			out.Target, out.HasTarget = target, true
		}
	case "CBZ", "CBNZ", "TBZ", "TBNZ":
		out.Flow, out.Cond = FlowCond, strings.ToLower(inst.Op.String())
		if hasRel {
			out.Target, out.HasTarget = target, true
		}
	case "BR", "BRAA", "BRAAZ", "BRAB", "BRABZ":
		if firstReg == "x30" {
			out.Flow = FlowRet
		} else {
			out.Flow = FlowIndJump
		}
	case "BLR", "BLRAA", "BLRAAZ", "BLRAB", "BLRABZ":
		out.Flow = FlowIndCall
	case "RET", "RETAA", "RETAB":
		out.Flow = FlowRet
	case "ERET", "ERETAA", "ERETAB":
		out.Flow = FlowRet
	case "SVC", "HVC", "SMC":
		out.Flow = FlowSyscall
	case "BRK", "HLT", "UDF", "DCPS1", "DCPS2", "DCPS3":
		out.Flow = FlowTrap
	}

	// PC relative data access. The literal forms ("ldr x0, .+0x8") carry a
	// PCRel argument; ADR/ADRP compute an address from a page base.
	if hasRel {
		switch strings.ToUpper(inst.Op.String()) {
		case "LDR", "LDRB", "LDRH", "LDRSB", "LDRSH", "LDRSW":
			out.Refs = append(out.Refs, Ref{Addr: target, Kind: "litpool", Via: "pc-rel"})
		case "PRFM", "PRFUM":
			out.Refs = append(out.Refs, Ref{Addr: target, Kind: "data", Via: "pc-rel"})
		case "ADR":
			out.Refs = append(out.Refs, Ref{Addr: target, Kind: "data", Via: "adr"})
		case "ADRP":
			page := addr&^0xFFF + uint64(rel)
			out.Refs = append(out.Refs, Ref{Addr: page, Kind: "data", Via: "adrp"})
		}
	}

	out.annotate()
	// annotate replaces the whole text for direct branches; keep the operands
	// and only swap the displacement for the absolute address.
	if out.HasTarget && (out.Flow == FlowJump || out.Flow == FlowCond || out.Flow == FlowCall) {
		out.Text = withAbsTarget(text, out.Target)
	}
	return out, nil
}

// withAbsTarget rewrites the trailing displacement of decoded branch text
// (".+0x10") to the absolute target address.
func withAbsTarget(text string, target uint64) string {
	if i := strings.LastIndex(text, ", ."); i >= 0 {
		return text[:i] + ", " + FormatAddr(target)
	}
	if i := strings.LastIndex(text, " ."); i >= 0 {
		return text[:i] + " " + FormatAddr(target)
	}
	return text + " " + FormatAddr(target)
}
