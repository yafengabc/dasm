package arch

import (
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// x86Decoder decodes 16/32/64-bit x86 using golang.org/x/arch/x86/x86asm.
type x86Decoder struct {
	isa ISA
}

func (d *x86Decoder) ISA() ISA { return d.isa }

func (d *x86Decoder) mode() int {
	switch d.isa {
	case X86_16:
		return 16
	case X86_64:
		return 64
	}
	return 32
}

func (d *x86Decoder) Decode(buf []byte, addr uint64) (Insn, error) {
	// x/arch/x86/x86asm v0.20 has no VEX/EVEX tables and does not report them as
	// errors: it treats C5/C4/62 as ordinary legacy prefixes and happily decodes
	// the remaining bytes, so `c5 fd d7` becomes `prefix(0xc5) prefix(0xfd)
	// xlatb`. That is silently wrong and desynchronises the whole stream, so the
	// prefix is recognised up front and the instruction skipped as one unit.
	// In 16/32-bit mode C4, C5 and 62 are ordinary opcodes (LES, LDS, BOUND),
	// not VEX/EVEX prefixes, so the check only applies in 64-bit mode where
	// those encodings were repurposed.
	if d.mode() == 64 {
		if n := x86VEXLength(buf, d.mode()); n > 0 {
			return Insn{
				Addr:  addr,
				Len:   n,
				Bytes: append([]byte(nil), buf[:n]...),
				ISA:   d.isa,
				Op:    ".word",
				Text:  wordBytesText(buf[:n]),
				Flow:  FlowNext,
				Fault: "undecodable",
			}, nil
		}
	}

	inst, err := x86asm.Decode(buf, d.mode())
	if err != nil {
		return Insn{}, fmt.Errorf("x86 decode: %w", err)
	}
	if inst.Len <= 0 {
		return Insn{}, fmt.Errorf("x86 decode: empty instruction")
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

	opName := inst.Op.String()
	next := addr + uint64(inst.Len)

	// Direct branch displacement, if any.
	var rel int32
	hasRel := false
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		if r, ok := a.(x86asm.Rel); ok {
			rel = int32(r)
			hasRel = true
		}
	}

	switch {
	case opName == "JMP" || opName == "LJMP":
		if hasRel {
			out.Flow, out.Target, out.HasTarget = FlowJump, uint64(int64(next)+int64(rel)), true
		} else {
			out.Flow = FlowIndJump
		}
	case x86CondJumps[opName]:
		out.Flow = FlowCond
		out.Cond = strings.ToLower(opName)
		if hasRel {
			out.Target, out.HasTarget = uint64(int64(next)+int64(rel)), true
		}
	case opName == "CALL" || opName == "LCALL":
		if hasRel {
			out.Flow, out.Target, out.HasTarget = FlowCall, uint64(int64(next)+int64(rel)), true
		} else {
			out.Flow = FlowIndCall
		}
	case x86Ret[opName]:
		out.Flow = FlowRet
	case opName == "XBEGIN":
		out.Flow = FlowCond
		if hasRel {
			out.Target, out.HasTarget = uint64(int64(next)+int64(rel)), true
		}
	case x86Syscall[opName]:
		out.Flow = FlowSyscall
	case x86Trap[opName]:
		out.Flow = FlowTrap
	}

	// PC-relative memory operands address data (or a vtable/import slot).
	for _, a := range inst.Args {
		if a == nil {
			break
		}
		m, ok := a.(x86asm.Mem)
		if !ok {
			continue
		}
		if m.Base == x86asm.RIP || m.Base == x86asm.EIP {
			if t := uint64(int64(next) + m.Disp); t != 0 {
				out.Refs = append(out.Refs, Ref{Addr: t, Kind: "data", Via: "rip-rel"})
			}
		}
	}

	// Render direct branches as absolute targets so that callers do not have to
	// redo the displacement arithmetic.
	out.annotate()

	return out, nil
}

var x86CondJumps = map[string]bool{
	"JA": true, "JAE": true, "JB": true, "JBE": true, "JE": true, "JG": true, "JGE": true,
	"JL": true, "JLE": true, "JNE": true, "JNO": true, "JNP": true, "JNS": true, "JO": true,
	"JP": true, "JS": true, "JCXZ": true, "JECXZ": true, "JRCXZ": true,
	"LOOP": true, "LOOPE": true, "LOOPNE": true,
}

var x86Ret = map[string]bool{
	"RET": true, "RETF": true, "LRET": true, "IRET": true, "IRETD": true, "IRETQ": true,
}

var x86Syscall = map[string]bool{
	"SYSCALL": true, "SYSENTER": true, "SYSRET": true, "SYSEXIT": true,
	"INT": true, "INTO": true,
}

var x86Trap = map[string]bool{
	"UD0": true, "UD1": true, "UD2": true, "HLT": true, "ICEBP": true,
}

// x86VEXLength returns the full byte length of a VEX/EVEX encoded instruction
// starting at buf, or 0 when the bytes do not begin with such a prefix.
//
// The decoder library has no AVX tables, but the length is fully determined by
// the prefix and the addressing form of the ModRM byte, so the stream can still
// stay in sync. Segment/operand/address-size prefixes may precede the VEX prefix.
func x86VEXLength(buf []byte, mode int) int {
	i := 0
	// Legacy prefixes that may legally precede a VEX prefix.
	for i < len(buf) && i < 4 {
		switch buf[i] {
		case 0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65:
			i++
			continue
		}
		break
	}
	if i >= len(buf) {
		return 0
	}
	switch buf[i] {
	case 0xC5: // two-byte VEX: C5 <RvvvvLpp> <opcode> <modrm...>
		if i+3 > len(buf) {
			return 0
		}
		i += 2
	case 0xC4: // three-byte VEX: C4 <RvvvvLpp> <opcode_map> <opcode> <modrm...>
		if i+4 > len(buf) {
			return 0
		}
		i += 3
	case 0x62: // EVEX: 62 <P0> <P1> <P2> <opcode> <modrm...>
		// The EVEX prefix is four bytes, not three: advancing by three would
		// treat the last prefix byte as the opcode and mis-size the instruction.
		if i+5 > len(buf) {
			return 0
		}
		i += 4
	default:
		return 0
	}
	// Skip the opcode, then walk ModRM/SIB/displacement/immediate.
	op := buf[i]
	// VZEROUPPER/VZEROALL (opcode 77) take no ModRM byte, so the instruction
	// ends right after the opcode. Treating 77 as a ModRM would consume one
	// byte too many and desynchronise the following instruction.
	if op == 0x77 {
		return i + 1
	}
	n := i + 1 + modrmTail(buf[i+1:], mode)
	// Every VEX/EVEX instruction from the 0F3A map carries an extra imm8 after
	// ModRM (three-source permutes, compares with predicate, gf2p8affine...).
	// Without it the instruction is one byte short.
	if vexMap(buf, i) == 3 && n < len(buf) {
		n++
	}
	return n
}

// vexMap returns the opcode map (1 = 0F, 2 = 0F38, 3 = 0F3A) of the VEX/EVEX
// prefix whose opcode byte is at index i.
func vexMap(buf []byte, i int) int {
	// i points at the opcode; walk back to the prefix byte.
	for j := i - 1; j >= 0 && j >= i-4; j-- {
		switch buf[j] {
		case 0xC5:
			if j >= i-2 {
				return 1 // two-byte VEX only encodes map 0F
			}
		case 0xC4:
			if j == i-3 {
				return int(buf[j+1] & 0x1F)
			}
		case 0x62:
			if j == i-4 {
				return int(buf[j+1] & 0x07)
			}
		}
	}
	return 0
}

// modrmTail returns the number of bytes following the opcode before the end of
// the instruction, based on ModRM/SIB/displacement. It cannot know about an
// immediate, so callers only use it to keep the stream aligned when the length
// is otherwise unknown.
func modrmTail(buf []byte, mode int) int {
	if len(buf) == 0 {
		return 0
	}
	modrm := buf[0]
	mod, rm := modrm>>6, modrm&7
	n := 1 // the ModRM byte itself
	if mod == 3 {
		return n
	}
	// 16-bit addressing has its own mod/rm table.
	if mode == 16 {
		switch {
		case mod == 0 && rm == 6:
			return n + 2
		case mod == 1:
			return n + 1
		case mod == 2:
			return n + 2
		}
		return n
	}
	if rm == 4 { // SIB
		n++
		if len(buf) > 1 && mod == 0 && buf[1]&7 == 5 {
			n += 4
		}
	}
	switch mod {
	case 0:
		if rm == 5 {
			n += 4 // RIP-relative (or disp32)
		}
	case 1:
		n++
	case 2:
		n += 4
	}
	return n
}

// wordBytesText renders an undecodable byte run as `N bytes`, matching the way
// the rest of the disassembler reports data it cannot decode.
func wordBytesText(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2+9)
	out = append(out, ".word 0x"...)
	for i := len(b) - 1; i >= 0; i-- {
		out = append(out, hex[b[i]>>4], hex[b[i]&0xF])
	}
	return string(out)
}
