package arch

import (
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/arch/riscv64/riscv64asm"
)

// jalWritesLink reports whether a JAL writes a return address (rd != x0), which
// makes it a call rather than a jump.
func jalWritesLink(inst riscv64asm.Inst) bool {
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		if reg, ok := a.(riscv64asm.Reg); ok {
			return reg != riscv64asm.X0
		}
	}
	return false
}

// riscvCJOffset extracts the signed 12-bit displacement of a compressed jump
// (C.J / C.JAL). Both use the same scattered immediate layout; only the written
// register differs, which is why RV32 and RV64 share this decoder path.
func riscvCJOffset(hw uint16) int64 {
	var imm int64
	imm |= int64((hw >> 12) & 1 << 11)
	imm |= int64((hw >> 11) & 1 << 4)
	imm |= int64((hw >> 9) & 3 << 8)
	imm |= int64((hw >> 8) & 1 << 10)
	imm |= int64((hw >> 7) & 1 << 6)
	imm |= int64((hw >> 6) & 1 << 7)
	imm |= int64((hw >> 3) & 7 << 1)
	imm |= int64((hw >> 2) & 1 << 5)
	if imm&0x800 != 0 {
		imm -= 0x1000
	}
	return imm
}

// riscvDecoder decodes RV32I/RV64I (including the compressed extension) using
// golang.org/x/arch/riscv64/riscv64asm. RV32 shares the encoding of RV64 for
// every instruction dasm cares about (control flow + PC relative data access).
type riscvDecoder struct {
	isa ISA
}

func (d *riscvDecoder) ISA() ISA { return d.isa }

func (d *riscvDecoder) Decode(buf []byte, addr uint64) (Insn, error) {
	// 0x0000 is the architectural "permanently undefined" encoding (c.unimp),
	// but riscv64asm decodes it as `csrrw x0, cycle, x0`. Linkers and padding
	// fill with zero bytes, so trusting the library here would turn every
	// padding run into a stream of plausible-looking CSR accesses.
	if len(buf) >= 2 && buf[0] == 0 && buf[1] == 0 {
		return Insn{
			Addr:  addr,
			Len:   2,
			Bytes: append([]byte(nil), buf[:2]...),
			ISA:   d.isa,
			Op:    "unimp",
			Text:  "unimp",
			Flow:  FlowTrap,
		}, nil
	}
	// RV32 and RV64 agree on nearly every encoding, but not here: in the C1
	// quadrant with funct3=001 and inst[12]=0, RV32 encodes C.JAL (jump, rd=ra)
	// while RV64 encodes C.ADDIW. riscv64asm only knows the RV64 meaning, so
	// RV32 was decoding 0x2501 as `addiw` and 0x2001 as undecodable.
	// The length check is part of the same condition on purpose: buf can be a
	// short tail slice from a section end (Read returns fewer than the 16 bytes
	// it asked for), and indexing buf[:2] unguarded panics on a 1-byte tail.
	if d.isa == RISCV32 && len(buf) >= 2 {
		if hw := binary.LittleEndian.Uint16(buf[:2]); hw&0xE003 == 0x2001 {
			off := riscvCJOffset(hw)
			return Insn{
				Addr:      addr,
				Len:       2,
				Bytes:     append([]byte(nil), buf[:2]...),
				ISA:       d.isa,
				Op:        "c.jal",
				Text:      fmt.Sprintf("c.jal %#x", uint64(int64(addr)+off)),
				Flow:      FlowCall,
				Target:    uint64(int64(addr) + off),
				HasTarget: true,
			}, nil
		}
	}
	inst, err := riscv64asm.Decode(buf)
	if err != nil {
		return Insn{}, fmt.Errorf("riscv decode: %w", err)
	}
	if inst.Len <= 0 || inst.Len > len(buf) {
		return Insn{}, fmt.Errorf("riscv decode: bad length %d", inst.Len)
	}

	out := Insn{
		Addr:  addr,
		Len:   inst.Len,
		Bytes: append([]byte(nil), buf[:inst.Len]...),
		ISA:   d.isa,
		Op:    strings.ToLower(inst.Op.String()),
		Text:  strings.ToLower(inst.String()),
		Flow:  FlowNext,
	}
	op := inst.Op.String()

	// Pull out the trailing immediate (branch/jump displacement) if present.
	var imm int64
	hasImm := false
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		if s, ok := a.(riscv64asm.Simm); ok {
			imm, hasImm = int64(s.Imm), true
		}
	}
	// RISC-V branch and jump offsets are relative to the instruction itself.
	targetImm := func() uint64 { return uint64(int64(addr) + imm) }

	switch op {
	case "BEQ", "BNE", "BLT", "BGE", "BLTU", "BGEU", "C_BNEZ", "C_BEQZ":
		out.Flow = FlowCond
		out.Cond = strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(op, "C_"), "C_", ""))
		if hasImm {
			out.Target, out.HasTarget = targetImm(), true
		}
	case "JAL", "C_JAL", "C_J":
		// riscv64asm renders the 2-byte C.J as `JAL x0, 8` and reports a Simm
		// that is already the byte displacement doubled (the encoder stores it
		// in units of 2). Taking its Imm at face value put every c.j target 4
		// bytes past the real one. Recompute from the encoding instead; the
		// scattered-immediate layout is the same one C.JAL uses above.
		if inst.Len == 2 && len(buf) >= 2 {
			hw := binary.LittleEndian.Uint16(buf[:2])
			if hw&0xE003 == 0xA001 && hw&0x1000 == 0 {
				imm = riscvCJOffset(hw)
				hasImm = true
				out.Op = "c.j"
				out.Text = fmt.Sprintf("c.j %#x", uint64(int64(addr)+imm))
			}
		}
		// JAL writes the return address into rd: rd=x0 discards it (a plain
		// jump), any other rd (conventionally x1/x5) makes it a call. C_JAL is
		// always a call because it hardwires rd=ra; C_J never writes rd.
		// Treating every JAL as FlowJump hid four of the five calls in a real
		// clang-compiled RV32 binary, so the call graph only saw the first one.
		if op == "C_JAL" || (op == "JAL" && jalWritesLink(inst)) {
			out.Flow = FlowCall
		} else {
			out.Flow = FlowJump
		}
		if hasImm {
			out.Target, out.HasTarget = targetImm(), true
		}
	case "JALR", "C_JALR", "C_JR":
		rd, rs1, ok := jalrRegs(inst)
		switch {
		case ok && rs1 == "x1" && rd == "x0":
			out.Flow = FlowRet
		case op == "C_JR" && ok && rs1 == "x1":
			out.Flow = FlowRet
		case op == "C_JALR" || (ok && (rd == "x1" || rd == "x5")):
			out.Flow = FlowIndCall
		default:
			out.Flow = FlowIndJump
		}
	case "ECALL", "EBREAK", "C_EBREAK":
		out.Flow = FlowSyscall
	case "UNIMP", "C_UNIMP":
		out.Flow = FlowTrap
	case "C_NOP", "NOP":
		out.Flow = FlowNext
	}

	// PC relative data access: auipc/ lui/addi style literal loads are hard to
	// resolve without tracking register state, but a PC relative load with an
	// offset argument (lw a0, off(gp) is not PC relative) is skipped. AUIPC is
	// recorded since the following instruction usually folds the offset in.
	if op == "AUIPC" {
		if hasImm {
			out.Refs = append(out.Refs, Ref{Addr: uint64(int64(addr) + imm), Kind: "data", Via: "auipc"})
		}
	}

	out.annotate()
	return out, nil
}

func jalrRegs(inst riscv64asm.Inst) (rd, rs1 string, ok bool) {
	for _, a := range inst.Args {
		switch v := a.(type) {
		case nil:
			return rd, rs1, rd != "" && rs1 != ""
		case riscv64asm.Reg:
			if rd == "" {
				rd = v.String()
			}
		case riscv64asm.RegOffset:
			rs1 = v.OfsReg.String()
		}
	}
	return rd, rs1, rd != "" && rs1 != ""
}

// DecodeWord decodes a 32-bit RISC-V encoding without a backing buffer.
func DecodeWord(x uint32, addr uint64) (Insn, error) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], x)
	d := &riscvDecoder{isa: RISCV32}
	return d.Decode(b[:], addr)
}
