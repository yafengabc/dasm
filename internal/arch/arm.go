package arch

import (
	"fmt"
	"strings"

	"golang.org/x/arch/arm/armasm"
)

// armDecoder decodes ARM32.
//
// A32 is decoded with golang.org/x/arch/arm/armasm. Thumb (which armasm does
// not support) is decoded in thumb.go.
type armDecoder struct {
	isa ISA
}

func (d *armDecoder) ISA() ISA { return d.isa }

func (d *armDecoder) Decode(buf []byte, addr uint64) (Insn, error) {
	if d.isa == Thumb {
		return d.decodeThumb(buf, addr)
	}
	return d.decodeARM(buf, addr)
}

// decodeARM decodes a 32-bit A32 instruction.
func (d *armDecoder) decodeARM(buf []byte, addr uint64) (Insn, error) {
	if len(buf) < 4 {
		return Insn{}, fmt.Errorf("arm: short buffer")
	}
	inst, err := armasm.Decode(buf, armasm.ModeARM)
	if err != nil {
		return Insn{}, fmt.Errorf("arm decode: %w", err)
	}

	out := Insn{
		Addr:  addr,
		Len:   4,
		Bytes: append([]byte(nil), buf[:4]...),
		ISA:   d.isa,
		Op:    strings.ToLower(inst.Op.String()),
		Text:  strings.ToLower(inst.String()),
		Flow:  FlowNext,
	}

	base, cond := splitCond(inst.Op.String())
	next := addr + 4

	var pcRel int32
	hasPCRel := false
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		if r, ok := a.(armasm.PCRel); ok {
			pcRel = int32(r)
			hasPCRel = true
		}
	}
	// A32 branch targets are relative to PC+8.
	branchTarget := func() uint64 { return uint64(int64(next) + 4 + int64(pcRel)) }

	switch base {
	case "B":
		if cond == "" {
			out.Flow = FlowJump
		} else {
			out.Flow, out.Cond = FlowCond, strings.ToLower(cond)
		}
		if hasPCRel {
			out.Target, out.HasTarget = branchTarget(), true
		}
	case "BL":
		out.Flow = FlowCall
		if hasPCRel {
			out.Target, out.HasTarget = branchTarget(), true
		}
	case "CBZ", "CBNZ":
		out.Flow, out.Cond = FlowCond, strings.ToLower(base)
		if hasPCRel {
			out.Target, out.HasTarget = branchTarget(), true
		}
	case "BX", "BLX":
		if r, ok := firstReg(inst.Args); ok {
			switch {
			case r == armasm.LR:
				out.Flow = FlowRet
			case base == "BLX":
				out.Flow = FlowIndCall
			default:
				out.Flow = FlowIndJump
			}
		} else if base == "BLX" && hasPCRel {
			// BLX immed encodes the H bit in the instruction, and armasm folds it
			// into PCRel: 0x1c63c+8+0xc5920a lands on 0xc7584e, not ...4c.
			// Clearing bit 1 here would shift the target by 2 bytes.
			out.Flow, out.Target, out.HasTarget = FlowCall, branchTarget(), true
		}
	case "MOV", "MOVW", "MOVT":
		if writesPC(inst.Args) {
			if isLRSrc(inst.Args) {
				out.Flow = FlowRet
			} else {
				out.Flow = FlowIndJump
			}
		}
	case "LDR", "LDM", "LDMIA", "LDMIB", "LDMDA", "LDMDB", "POP",
		"RFEDM", "RFEDA", "RFEDB", "RFEIA":
		if writesPC(inst.Args) || regListHasPC(inst.Args) {
			out.Flow = FlowIndJump
		}
	case "SVC", "SWI", "BKPT", "HVC":
		out.Flow = FlowSyscall
	case "UDF":
		out.Flow = FlowTrap
	}

	// PC relative literal pool access: ldr rX, [pc, #off]
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		m, ok := a.(armasm.Mem)
		if !ok || m.Base != armasm.PC {
			continue
		}
		aligned := uint64((next + 4) &^ 3)
		off := int64(m.Offset)
		if m.Sign < 0 {
			off = -off
		}
		out.Refs = append(out.Refs, Ref{Addr: uint64(int64(aligned) + off), Kind: "litpool", Via: "pc-rel"})
	}

	out.annotate()
	return out, nil
}

func splitCond(op string) (base, cond string) {
	if i := strings.IndexByte(op, '.'); i >= 0 {
		return op[:i], op[i+1:]
	}
	return op, ""
}

func firstReg(args armasm.Args) (armasm.Reg, bool) {
	for _, a := range args {
		if a == nil {
			break
		}
		if r, ok := a.(armasm.Reg); ok {
			return r, true
		}
	}
	return 0, false
}

func writesPC(args armasm.Args) bool {
	if len(args) == 0 || args[0] == nil {
		return false
	}
	r, ok := args[0].(armasm.Reg)
	return ok && r == armasm.PC
}

func isLRSrc(args armasm.Args) bool {
	for _, a := range args {
		if a == nil {
			break
		}
		if r, ok := a.(armasm.Reg); ok {
			return r == armasm.LR
		}
	}
	return false
}

func regListHasPC(args armasm.Args) bool {
	for _, a := range args {
		if a == nil {
			break
		}
		if l, ok := a.(armasm.RegList); ok && l&(1<<15) != 0 {
			return true
		}
	}
	return false
}
