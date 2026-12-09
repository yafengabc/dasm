package analyzer

import (
	"sort"

	"github.com/tinyagent/dasm/internal/arch"
	"github.com/tinyagent/dasm/internal/loader"
)

// discover seeds the function worklist.
//
// Seeds come from, in order of trust: function symbols, exported/thunk
// symbols, the entry point, and — unless disabled — a heuristic scan of the
// executable sections for prologues and code pointers.
func (r *Result) discover() {
	im := r.Image

	// 1. Symbols.
	for _, s := range im.FunctionSymbols {
		addr := s.Addr
		if im.Arch == arch.ARM32 && addr&1 == 1 {
			addr &^= 1
		}
		if !im.Mapped(addr) {
			continue
		}
		r.addSeed(addr, "symbol", s.Name)
	}

	// 2. Object symbols that point into code (common for vtables/handlers).
	for _, s := range im.Symbols {
		if s.Kind != "object" || !im.IsCode(s.Addr) {
			continue
		}
		if _, ok := r.FuncByAddr[s.Addr]; ok {
			continue
		}
		if r.looksLikeFunction(s.Addr) {
			r.addSeed(s.Addr, "data-pointer", s.Name)
		}
	}

	// 3. Entry point.
	if im.HasEntry {
		r.addSeed(r.Entry, "entry", "")
	}

	if r.opts.NoHeuristics {
		return
	}

	// 4. Heuristic scan of executable sections.
	for _, sec := range im.CodeSections() {
		r.scanSection(sec)
	}

	// 5. Code pointers found in read-only data (jump tables, vtables).
	r.scanDataPointers()
}

func (r *Result) addSeed(addr uint64, source, name string) {
	if addr == 0 || !r.Image.Mapped(addr) {
		return
	}
	if _, ok := r.FuncByAddr[addr]; ok {
		if name != "" {
			if _, exists := r.named[addr]; !exists {
				r.named[addr] = name
			}
		}
		return
	}
	if len(r.Functions) >= r.opts.MaxFunctions {
		return
	}
	f := &Function{Addr: addr, End: addr, Source: source}
	r.FuncByAddr[addr] = f
	r.Functions = append(r.Functions, f)
	if name != "" {
		if _, exists := r.named[addr]; !exists {
			r.named[addr] = name
		}
	}
}

// scanSection walks an executable section linearly, seeding a function at every
// address that looks like a prologue and every function boundary discovered
// implicitly by alignment padding.
func (r *Result) scanSection(sec loader.Section) {
	im := r.Image
	addr := sec.Addr
	end := sec.Addr + sec.Size

	// A section that is a precise symbol range starts a function, so always seed
	// the section start.
	r.addSeed(addr, "section-start", "")

	// Nop padding runs (x86 alignment) are a strong hint that a function starts
	// right after them.
	prevPadding := false
	for addr < end {
		b, ok := im.Read(addr, 16)
		if !ok || len(b) == 0 {
			break
		}
		ins, err := r.dec.Decode(b, addr)
		if err != nil || ins.Len <= 0 {
			// Undecodable: skip exactly one instruction unit, never a byte
			// inside a wider instruction. Same rule the disassembler uses.
			addr += instructionUnit(r.Image.Arch, b)
			prevPadding = false
			continue
		}

		if prevPadding && addr%alignment(r.Image.Arch) == 0 {
			if r.looksLikeFunction(addr) {
				r.addSeed(addr, "alignment", "")
			}
		}
		prevPadding = isPadding(ins)

		if _, ok := r.FuncByAddr[addr]; !ok && r.looksLikeFunction(addr) {
			r.addSeed(addr, "prologue", "")
		}

		addr += uint64(ins.Len)
	}
}

func alignment(isa arch.ISA) uint64 {
	switch isa {
	case arch.X86_32, arch.ARM32, arch.AArch64, arch.RISCV32, arch.RISCV64:
		return 4
	case arch.X86_64:
		return 4
	}
	return 2
}

// resyncStep is the granularity to advance by after an undecodable encoding.
//
// It is the ISA's minimum instruction size, not its alignment: x86 is genuinely
// byte granular, Thumb and RVC allow 2-byte units, and AArch32/AArch64 are
// strictly 4. Skipping by the alignment on x86 would discard three valid
// instructions per bad byte.
func resyncStep(isa arch.ISA) uint64 {
	switch isa {
	case arch.ARM32, arch.AArch64:
		return 4
	case arch.Thumb, arch.RISCV32, arch.RISCV64:
		return 2
	}
	return 1
}

// isPadding reports whether ins is an alignment filler (nop/int3 variants).
func isPadding(ins arch.Insn) bool {
	if ins.Flow != arch.FlowNext {
		return false
	}
	switch ins.Op {
	case "nop", "int3", "mov", "xchg", "lea", "udf", "ud2":
	default:
		return false
	}
	if ins.Op == "nop" || ins.Op == "int3" || ins.Op == "ud2" || ins.Op == "udf" {
		return true
	}
	// Multi-byte x86 nops appear as `xchg ax, ax` / `lea esi, [esi+0]` / zero
	// displacements encoded via `mov` with identical operands.
	if ins.ISA == arch.X86_64 || ins.ISA == arch.X86_32 || ins.ISA == arch.X86_16 {
		switch ins.Op {
		case "xchg":
			return true
		case "lea", "mov":
			return len(ins.Bytes) >= 3 && allZero(ins.Bytes[1:])
		}
	}
	return false
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// looksLikeFunction applies per-architecture prologue heuristics.
func (r *Result) looksLikeFunction(addr uint64) bool {
	if !r.Image.IsCode(addr) {
		return false
	}
	b, ok := r.Image.Read(addr, 16)
	if !ok || len(b) < 4 {
		return false
	}
	switch r.Image.Arch {
	case arch.X86_64, arch.X86_32, arch.X86_16:
		return x86Prologue(b, r.Image.Arch)
	case arch.ARM32:
		return armPrologue(b)
	case arch.Thumb:
		return thumbPrologue(b)
	case arch.RISCV32, arch.RISCV64:
		return riscvPrologue(b)
	case arch.AArch64:
		return arm64Prologue(b)
	}
	return false
}

func x86Prologue(b []byte, isa arch.ISA) bool {
	// push rbp / mov rbp, rsp
	if b[0] == 0x55 && len(b) > 3 && b[1] == 0x48 && b[2] == 0x89 && b[3] == 0xe5 {
		return true
	}
	if b[0] == 0x55 && len(b) > 2 && b[1] == 0x89 && b[2] == 0xe5 {
		return true
	}
	// push ebp on 32-bit
	if isa == arch.X86_32 && b[0] == 0x55 && len(b) > 2 && b[1] == 0x8b && b[2] == 0xec {
		return true
	}
	// endbr64 (CET) marks a valid indirect branch target.
	if len(b) >= 4 && b[0] == 0xf3 && b[1] == 0x0f && b[2] == 0x1e && (b[3] == 0xfa || b[3] == 0xfb) {
		return true
	}
	// sub rsp, imm followed by a typical frame setup.
	if len(b) >= 4 && (b[0] == 0x48 || b[0] == 0x4c) && b[1] == 0x83 && b[2] == 0xec {
		return true
	}
	if len(b) >= 4 && (b[0] == 0x48 || b[0] == 0x4c) && b[1] == 0x81 && b[2] == 0xec {
		return true
	}
	return false
}

func armPrologue(b []byte) bool {
	// push {...} with LR (stmdb sp!, {...,lr}) = e92d4xxx style.
	if b[3] == 0xe9 && b[2] == 0x2d && b[1]&0x40 != 0 {
		return true
	}
	return false
}

func thumbPrologue(b []byte) bool {
	hw := uint16(b[0]) | uint16(b[1])<<8
	// push {...} including LR
	if hw&0xFE00 == 0xB400 && hw&0x0100 != 0 {
		return true
	}
	// push.w / stmdb sp! with LR (32-bit)
	if b[1] == 0xe9 && b[0]&0x40 != 0 {
		return true
	}
	return false
}

// arm64Prologue recognises the AArch64 frame setups emitted by GCC/Clang and by
// the Go linker: the standard frame record `stp x29, x30, [sp, #-N]!`, a bare
// `str x30, [sp, #-N]!` when no frame pointer is used, and `sub sp, sp, #N` for
// leaf functions. All three allocate stack, so they only appear at entry.
func arm64Prologue(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	w := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
	// STP (pre-index, 64-bit), Rn = SP, Rt = x29, Rt2 = x30. Mask off imm7.
	if w&0xFFC07FFF == 0xA9807BFD {
		return true
	}
	// STR (pre-index, 64-bit), Rn = SP, Rt = x30. Mask off imm9.
	if w&0xFFE00FFF == 0xF8000FFE {
		return true
	}
	// SUB sp, sp, #imm. Mask off imm12 (and LSL shift/imm6).
	return w&0xFFC003FF == 0xD10003FF
}

func riscvPrologue(b []byte) bool {
	// addi sp, sp, -N  ==  13 01 xxxx  (opcode 0x13, rd=sp(2), rs1=sp(2), funct3=0)
	if len(b) < 4 {
		return false
	}
	x := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
	if x&0x7F != 0x13 {
		return false
	}
	rd := (x >> 7) & 0x1F
	rs1 := (x >> 15) & 0x1F
	imm := int32(x) >> 20
	return rd == 2 && rs1 == 2 && imm < 0
}

// scanDataPointers looks for aligned words in read-only data that point into
// executable memory; those are jump table entries or handler tables.
func (r *Result) scanDataPointers() {
	im := r.Image
	for _, sec := range im.Sections {
		if sec.Perm.Execute || sec.Size < 4 {
			continue
		}
		if sec.Name == ".bss" {
			continue
		}
		limit := sec.Size
		if limit > 4<<20 {
			limit = 4 << 20
		}
		for off := uint64(0); off+4 <= limit; off += 4 {
			addr := sec.Addr + off
			var target uint64
			if im.Bits == 64 {
				v, ok := im.Uint64(addr)
				if !ok {
					break
				}
				target = v
				off += 4 // consumed 8 bytes
			} else {
				v, ok := im.Uint32(addr)
				if !ok {
					break
				}
				target = uint64(v)
			}
			if target == 0 || !im.IsCode(target) {
				continue
			}
			if _, ok := r.FuncByAddr[target]; ok {
				continue
			}
			if r.looksLikeFunction(target) {
				r.addSeed(target, "code-pointer", "")
			}
		}
	}
}

// seedQueue returns the unanalysed seeds in address order.
func (r *Result) pendingFunctions() []*Function {
	var out []*Function
	for _, f := range r.Functions {
		if len(f.Blocks) == 0 && !f.External {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}
