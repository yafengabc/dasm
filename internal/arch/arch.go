// Package arch defines dasm's architecture independent instruction model and a
// decoder for every supported instruction set.
//
// The model is deliberately small: an instruction knows where it lives, how it
// is encoded, what it prints as and - most important for automated analysis -
// which kind of control transfer it performs and which absolute address it
// references.
package arch

import (
	"fmt"
	"strconv"
	"strings"
)

// ISA identifies an instruction set variant.
type ISA string

// Supported instruction sets.
const (
	X86_16  ISA = "x86_16"
	X86_32  ISA = "x86_32"
	X86_64  ISA = "x86_64"
	ARM32   ISA = "arm32"
	Thumb   ISA = "thumb"
	AArch64 ISA = "arm64"
	RISCV32 ISA = "riscv32"
	RISCV64 ISA = "riscv64"
)

var isaAliases = map[string]ISA{
	"x86_16": X86_16, "x8616": X86_16, "x86-16": X86_16, "x16": X86_16, "16": X86_16,
	"x86_32": X86_32, "x8632": X86_32, "x86-32": X86_32, "x86": X86_32, "i386": X86_32,
	"ia32": X86_32, "386": X86_32, "32": X86_32,
	"x86_64": X86_64, "x8664": X86_64, "x86-64": X86_64, "amd64": X86_64, "x64": X86_64,
	"64":    X86_64,
	"arm32": ARM32, "arm": ARM32, "armv7": ARM32, "armv6": ARM32, "aarch32": ARM32, "a32": ARM32,
	"thumb": Thumb, "thumb2": Thumb, "thumb1": Thumb, "t32": Thumb,
	"arm64": AArch64, "aarch64": AArch64, "armv8": AArch64, "a64": AArch64, "arm64e": AArch64,
	"riscv32": RISCV32, "rv32": RISCV32, "riscv": RISCV32,
	"riscv64": RISCV64, "rv64": RISCV64,
}

// ParseISA maps a user supplied name to an ISA.
func ParseISA(s string) (ISA, error) {
	key := strings.ToLower(strings.TrimSpace(s))
	if isa, ok := isaAliases[key]; ok {
		return isa, nil
	}
	return "", fmt.Errorf("unknown architecture %q (want one of x86_16, x86_32, x86_64, arm32, thumb, arm64, riscv32, riscv64)", s)
}

// Valid reports whether isa is a supported instruction set.
func (isa ISA) Valid() bool {
	return isa.Width() != 0
}

// Width returns the address width in bits (0 for unknown ISAs).
func (isa ISA) Width() int {
	switch isa {
	case X86_16:
		return 16
	case X86_32, ARM32, Thumb, RISCV32:
		return 32
	case X86_64, AArch64, RISCV64:
		return 64
	}
	return 0
}

// Family groups ISAs that share an encoding.
func (isa ISA) Family() string {
	switch isa {
	case X86_16, X86_32, X86_64:
		return "x86"
	case ARM32, Thumb, AArch64:
		return "arm"
	case RISCV32, RISCV64:
		return "riscv"
	}
	return "unknown"
}

func (isa ISA) String() string { return string(isa) }

// Flow classifies the control flow effect of an instruction.
type Flow string

// Flow classes. The zero value FlowNext is a plain sequential instruction.
const (
	FlowNext    Flow = ""        // falls through to the next instruction
	FlowJump    Flow = "jump"    // unconditional direct branch
	FlowCond    Flow = "cond"    // conditional direct branch (may fall through)
	FlowCall    Flow = "call"    // direct call
	FlowIndJump Flow = "ijmp"    // indirect branch
	FlowIndCall Flow = "icall"   // indirect call
	FlowRet     Flow = "ret"     // function return
	FlowTrap    Flow = "trap"    // stops execution (invalid opcode, halt, ...)
	FlowSyscall Flow = "syscall" // kernel transition, returns to next instruction
)

// IsCall reports whether the flow class transfers control to a callee.
func (f Flow) IsCall() bool { return f == FlowCall || f == FlowIndCall }

// IsJump reports whether the flow class transfers control inside the function.
func (f Flow) IsJump() bool { return f == FlowJump || f == FlowIndJump }

// Terminates reports whether execution cannot continue at the next instruction.
func (f Flow) Terminates() bool {
	return f == FlowJump || f == FlowIndJump || f == FlowRet || f == FlowTrap
}

// Ref describes a resolved absolute address referenced by an instruction.
type Ref struct {
	Addr uint64 // absolute target address
	Kind string // "code", "data" or "litpool"
	Via  string // how the reference was formed, e.g. "rel32", "pc-rel", "literal"
}

// Insn is a decoded instruction.
type Insn struct {
	Addr  uint64 // virtual address of the instruction
	Len   int    // encoded length in bytes
	Bytes []byte // raw encoding
	ISA   ISA

	Text string // disassembly text without address prefix
	Op   string // mnemonic

	Flow Flow
	// Target is the absolute destination of a direct branch or call. It is only
	// meaningful when Flow is FlowJump, FlowCond or FlowCall.
	Target    uint64
	HasTarget bool

	// Refs lists absolute addresses this instruction references (data loads,
	// PC relative addressing, computed branches).
	Refs []Ref

	// Cond is the condition code name for conditional branches ("" otherwise).
	Cond string

	// Fault marks a byte sequence that could not be decoded.
	Fault string
}

// TargetOK reports whether the instruction carries a direct branch target.
func (i Insn) TargetOK() bool { return i.HasTarget }

// annotate rewrites Text so that direct branch targets and data references are
// shown as absolute addresses. Raw decoder text uses displacement-relative
// syntax (".+199", "rip+0x1f44ef") which is useless to a model: it cannot relate
// it to any other address in the output.
func (i *Insn) annotate() {
	// Render direct branches as absolute targets so that callers do not have to
	// redo the displacement arithmetic: x86 renders "jmp .+18", Thumb renders
	// "cbz r0, 0x104e" - both want the resolved address and not the raw operand.
	//
	// The operand list must survive though. Rewriting text to "op target"
	// unconditionally dropped everything before the address, so `cbz r0, 0x104e`
	// collapsed to `cbz 0x104e` and conditional branches lost their register
	// entirely. Swap only the trailing operand.
	if i.HasTarget && (i.Flow == FlowJump || i.Flow == FlowCond || i.Flow == FlowCall) {
		i.Text = withResolvedTarget(i.Text, i.Op, i.Target)
	}
	if len(i.Refs) == 0 {
		return
	}
	seen := map[string]bool{}
	for _, ref := range i.Refs {
		s := FormatAddr(ref.Addr)
		if seen[s] {
			continue
		}
		seen[s] = true
		i.Text += " ; -> " + s
	}
}

// withResolvedTarget replaces the final operand of text with the resolved branch
// target, keeping everything before it. Decoders render a direct branch as a
// displacement (x86: "jmp .+18") or already put a placeholder address at the end
// (Thumb: "cbz r0, 0x104e"), so only that last field is swapped. Rewriting the
// whole text to "op target" is what used to drop the operands.
func withResolvedTarget(text, op string, target uint64) string {
	if text == "" {
		return op + " " + FormatAddr(target)
	}
	abs := FormatAddr(target)
	if i := strings.LastIndexAny(text, " \t,"); i >= 0 && i+1 < len(text) {
		if strings.TrimSpace(text[i+1:]) == abs {
			return text // already resolved by the decoder
		}
		return text[:i+1] + abs
	}
	return text + " " + abs
}

// String renders "addr: text".
func (i Insn) String() string {
	return fmt.Sprintf("%#x: %s", i.Addr, i.Text)
}

// Decoder decodes instructions for a single ISA.
type Decoder interface {
	// ISA returns the instruction set handled by the decoder.
	ISA() ISA
	// Decode decodes one instruction at addr from buf (the bytes starting at
	// addr). It returns the decoded instruction; a non-nil error means the bytes
	// could not be decoded.
	Decode(buf []byte, addr uint64) (Insn, error)
}

// For returns the decoder for isa.
func For(isa ISA) (Decoder, error) {
	switch isa.Family() {
	case "x86":
		return &x86Decoder{isa: isa}, nil
	case "arm":
		if isa == AArch64 {
			return &arm64Decoder{isa: isa}, nil
		}
		return &armDecoder{isa: isa}, nil
	case "riscv":
		return &riscvDecoder{isa: isa}, nil
	}
	return nil, fmt.Errorf("unsupported architecture %q", isa)
}

// FormatAddr renders an address as a canonical 0x hex string.
func FormatAddr(a uint64) string { return "0x" + strconv.FormatUint(a, 16) }

// FormatImm renders an immediate the way GNU objdump and Capstone do: values
// below ten in decimal, everything else in hex with a 0x prefix.
func FormatImm(v uint64) string {
	if v < 10 {
		return strconv.FormatUint(v, 10)
	}
	return "0x" + strconv.FormatUint(v, 16)
}

// ParseAddr parses "0x1234", "1234h" or decimal addresses.
func ParseAddr(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty address")
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	if strings.HasSuffix(s, "h") || strings.HasSuffix(s, "H") {
		return strconv.ParseUint(strings.TrimSuffix(strings.TrimSuffix(s, "h"), "H"), 16, 64)
	}
	if v, err := strconv.ParseUint(s, 0, 64); err == nil {
		return v, nil
	}
	return strconv.ParseUint(s, 16, 64)
}

// SignExtend sign extends a value of the given bit width.
func SignExtend(v uint64, bits int) int64 {
	shift := 64 - uint(bits)
	return int64(v<<shift) >> shift
}
