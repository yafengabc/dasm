package analyzer

import (
	"sort"

	"github.com/yafengabc/dasm/internal/arch"
)

// analyseFunctions runs recursive descent over every pending seed, expanding the
// worklist with callees as they are discovered.
func (r *Result) analyseFunctions() {
	for {
		pending := r.pendingFunctions()
		if len(pending) == 0 {
			return
		}
		for _, f := range pending {
			if len(f.Blocks) > 0 || f.External {
				continue
			}
			r.buildFunction(f)
		}
	}
}

// buildFunction performs recursive descent from f.Addr, filling f.Blocks,
// f.Edges, f.Callees and f.Refs.
func (r *Result) buildFunction(f *Function) {
	im := r.Image

	var queue []uint64
	blockStarts := map[uint64]bool{}
	visited := map[uint64]bool{}

	leader := func(addr uint64) {
		if addr == 0 || !im.IsCode(addr) || visited[addr] || blockStarts[addr] {
			return
		}
		blockStarts[addr] = true
		queue = append(queue, addr)
	}
	leader(f.Addr)

	maxInsns := r.opts.MaxInsns
	total := 0

	for len(queue) > 0 && total < maxInsns {
		start := queue[0]
		queue = queue[1:]
		if visited[start] {
			continue
		}
		visited[start] = true

		blk := Block{Start: start}
		addr := start
		terminated := false

		for !terminated && total < maxInsns {
			// The block may run into another block that was queued earlier (a
			// branch target) but not yet decoded. Keeping going would emit that
			// block's prefix twice, producing overlapping blocks and duplicate
			// instruction rows. Cut the block here and let the queue own it.
			if addr != start && (blockStarts[addr] || visited[addr]) {
				f.Edges = append(f.Edges, Edge{From: start, To: addr, Kind: EdgeFall})
				break
			}
			b, ok := im.Read(addr, 16)
			if !ok || len(b) == 0 {
				break
			}
			ins, err := r.dec.Decode(b, addr)
			if err != nil || ins.Len <= 0 {
				// Keep the stream in sync on a fixed-width ISA: one aligned
				// .word row instead of four per-byte rows.
				ins = undecodableInsn(im.Arch, b, addr)
			}
			blk.Insns = append(blk.Insns, ins)
			total++
			addr += uint64(ins.Len)
			r.recordInsn(f, ins)

			switch ins.Flow {
			case arch.FlowCond:
				if ins.HasTarget {
					r.addXref(ins.Addr, ins.Target, "cond", f.Addr)
					f.Edges = append(f.Edges, Edge{
						From: start, To: ins.Target, Kind: EdgeTaken,
						Cond: ins.Cond, Name: r.NameOrEmpty(ins.Target),
					})
					r.followTarget(f, ins.Target, leader)
				}
				// Fallthrough into the next instruction.
				leader(addr)
				f.Edges = append(f.Edges, Edge{From: start, To: addr, Kind: EdgeFall})
				terminated = true

			case arch.FlowJump:
				if ins.HasTarget {
					r.addXref(ins.Addr, ins.Target, "jump", f.Addr)
					if r.isFunctionEntry(ins.Target) && ins.Target != f.Addr && !visited[ins.Target] {
						// Tail call.
						f.Callees = append(f.Callees, Ref{Addr: ins.Target, Name: r.NameOrEmpty(ins.Target)})
						f.Edges = append(f.Edges, Edge{From: start, To: ins.Target, Kind: EdgeCall, Name: r.NameOrEmpty(ins.Target)})
						r.seedCallee(ins.Target)
					} else {
						f.Edges = append(f.Edges, Edge{From: start, To: ins.Target, Kind: EdgeTaken, Name: r.NameOrEmpty(ins.Target)})
						r.followTarget(f, ins.Target, leader)
					}
				}
				terminated = true

			case arch.FlowRet, arch.FlowTrap:
				f.Edges = append(f.Edges, Edge{From: start, Kind: EdgeRet})
				terminated = true

			case arch.FlowIndJump:
				// Computed branch: targets are resolved through jump tables when
				// possible, so record an unknown successor and stop.
				f.Edges = append(f.Edges, Edge{From: start, Kind: EdgeTaken})
				terminated = true

			case arch.FlowCall:
				if ins.HasTarget {
					r.addXref(ins.Addr, ins.Target, "call", f.Addr)
					f.Callees = append(f.Callees, Ref{Addr: ins.Target, Name: r.NameOrEmpty(ins.Target)})
					f.Edges = append(f.Edges, Edge{From: start, To: ins.Target, Kind: EdgeCall, Name: r.NameOrEmpty(ins.Target)})
					if !r.opts.NoFollowCalls {
						r.seedCallee(ins.Target)
					}
				}

			case arch.FlowIndCall:
				f.Edges = append(f.Edges, Edge{From: start, Kind: EdgeCall})
			}
		}

		if blk.End == 0 {
			blk.End = addr
		}
		f.Blocks = append(f.Blocks, blk)
	}

	sort.Slice(f.Blocks, func(i, j int) bool { return f.Blocks[i].Start < f.Blocks[j].Start })
	if len(f.Blocks) > 0 {
		end := f.Blocks[0].End
		for _, b := range f.Blocks {
			if b.End > end {
				end = b.End
			}
		}
		f.End = end
		f.Size = end - f.Addr
	} else {
		f.End = f.Addr
	}
	f.Callees = dedupeRefs(f.Callees)
	if f.Name == "" {
		f.Name = r.named[f.Addr]
	}
	for i := range f.Callees {
		if f.Callees[i].Name == "" {
			f.Callees[i].Name = r.named[f.Callees[i].Addr]
		}
	}
	for i := range f.Edges {
		if f.Edges[i].Name == "" && f.Edges[i].To != 0 {
			f.Edges[i].Name = r.named[f.Edges[i].To]
		}
	}
}

// followTarget enqueues a branch target as a new basic block. Targets that fall
// outside the executable code, or in the middle of an already decoded block of
// this function, are ignored.
func (r *Result) followTarget(f *Function, target uint64, leader func(uint64)) {
	if !r.Image.IsCode(target) {
		return
	}
	for _, b := range f.Blocks {
		if target > b.Start && target < b.End {
			return // mid-instruction target
		}
	}
	leader(target)
}

func dbText(b byte) string {
	const hex = "0123456789abcdef"
	return "db 0x" + string([]byte{hex[b>>4], hex[b&0xF]})
}

// undecodableInsn builds the pseudo instruction for bytes the decoder rejected.
//
// The row must cover exactly one instruction unit so the stream stays on the
// instruction grid: advancing one byte at a time would resynchronise past the
// next instruction and fabricate plausible-looking garbage.
func undecodableInsn(isa arch.ISA, b []byte, addr uint64) arch.Insn {
	if step := instructionUnit(isa, b); step >= 2 && uint64(len(b)) >= step {
		return arch.Insn{
			Addr:  addr,
			Len:   int(step),
			Bytes: append([]byte(nil), b[:step]...),
			ISA:   isa,
			Op:    wordOp(step),
			Text:  wordText(b[:step]),
			Flow:  arch.FlowNext,
			Fault: "undecodable",
		}
	}
	return arch.Insn{
		Addr: addr, Len: 1, Bytes: b[:1], ISA: isa,
		Op: "db", Text: dbText(b[0]), Flow: arch.FlowNext, Fault: "undecodable",
	}
}

// instructionUnit is the byte length of the instruction unit starting at b.
//
// Fixed-width ISAs answer from resyncStep. RISC-V is variable length but its
// encoding is self-describing: bits 1..0 of the first parcel are 0b11 for a
// 32-bit instruction and anything else for a 16-bit one. Deciding by ISA alone
// would emit a 2-byte row for a rejected 32-bit encoding (flq, fnmadd.h) and
// desynchronise everything after it.
func instructionUnit(isa arch.ISA, b []byte) uint64 {
	if isa == arch.RISCV32 || isa == arch.RISCV64 {
		if len(b) >= 2 && b[0]&0x3 != 0x3 {
			return 2
		}
		return 4
	}
	return resyncStep(isa)
}

// wordOp names the data pseudo instruction for an undecodable instruction unit
// of the given width, matching the objdump convention (.hword for 16-bit).
func wordOp(size uint64) string {
	if size == 2 {
		return ".hword"
	}
	return ".word"
}

// wordText renders an undecodable instruction unit, little endian, the same way
// GNU objdump prints a rejected encoding.
func wordText(b []byte) string {
	const hex = "0123456789abcdef"
	out := []byte(wordOp(uint64(len(b))) + " 0x")
	for i := len(b) - 1; i >= 0; i-- {
		out = append(out, hex[b[i]>>4], hex[b[i]&0xF])
	}
	return string(out)
}

func (r *Result) isFunctionEntry(addr uint64) bool {
	_, ok := r.FuncByAddr[addr]
	return ok
}

// seedCallee adds addr to the worklist when it is not already a known function.
func (r *Result) seedCallee(addr uint64) {
	if addr == 0 || !r.Image.IsCode(addr) {
		return
	}
	if _, ok := r.FuncByAddr[addr]; ok {
		return
	}
	r.addSeed(addr, "call", "")
}

// recordInsn captures per-instruction data references (literal pools, RIP
// relative operands) and links them to the containing function.
func (r *Result) recordInsn(f *Function, ins arch.Insn) {
	for _, ref := range ins.Refs {
		kind := ref.Kind
		if kind == "" {
			kind = "data"
		}
		if !r.Image.Mapped(ref.Addr) {
			continue
		}
		key := str(ins.Addr) + "/" + str(ref.Addr) + "/" + kind
		if r.seenData[key] {
			continue
		}
		r.seenData[key] = true
		f.Refs = append(f.Refs, DataRef{From: ins.Addr, To: ref.Addr, Kind: kind})
		r.addXref(ins.Addr, ref.Addr, kind, f.Addr)
	}
}

// addXref records a code level cross reference.
func (r *Result) addXref(from, to uint64, kind string, fn uint64) {
	if to == 0 {
		return
	}
	r.CodeXrefs[to] = append(r.CodeXrefs[to], Xref{From: from, To: to, Kind: kind, Func: fn, Name: r.named[to]})
}

func dedupeRefs(in []Ref) []Ref {
	seen := map[uint64]bool{}
	out := in[:0]
	for _, ref := range in {
		if seen[ref.Addr] {
			continue
		}
		seen[ref.Addr] = true
		out = append(out, ref)
	}
	return out
}

// str renders v as unpadded hex, used to build cheap map keys.
func str(v uint64) string {
	const hex = "0123456789abcdef"
	if v == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = hex[v&0xF]
		v >>= 4
	}
	return string(buf[i:])
}
