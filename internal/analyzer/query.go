package analyzer

import (
	"errors"
	"fmt"

	"github.com/yafengabc/dasm/internal/arch"
	"github.com/yafengabc/dasm/internal/loader"
)

// ErrNoMatch is returned when an address does not resolve to code.
var ErrNoMatch = errors.New("no matching code at address")

// ResolveAddr parses an address string and returns the function containing it.
// Accepted forms: "0x1234", "1234" (hex), and a symbol name.
func (r *Result) ResolveAddr(arg string) (uint64, error) {
	if arg == "" {
		return 0, fmt.Errorf("empty address")
	}
	if addr, err := arch.ParseAddr(arg); err == nil {
		return addr, nil
	}
	// Symbol lookup by exact name, then by suffix (Go symbols carry package
	// paths, so callers usually type just the leaf name).
	for _, s := range r.Image.Symbols {
		if s.Name == arg {
			return s.Addr, nil
		}
	}
	for _, f := range r.Functions {
		if f.Name == arg {
			return f.Addr, nil
		}
	}
	var best uint64
	found := false
	for _, s := range r.Image.Symbols {
		if hasSuffix(s.Name, arg) && s.Kind == "func" {
			if !found || s.Addr < best {
				best = s.Addr
				found = true
			}
		}
	}
	for _, f := range r.Functions {
		if hasSuffix(f.Name, arg) {
			if !found || f.Addr < best {
				best = f.Addr
				found = true
			}
		}
	}
	if found {
		return best, nil
	}
	return 0, fmt.Errorf("unknown symbol or address %q", arg)
}

func hasSuffix(s, suffix string) bool {
	if len(suffix) > len(s) {
		return false
	}
	if s[len(s)-len(suffix):] != suffix {
		return false
	}
	// Require the suffix to start at a path boundary: ".", "/", or the whole
	// string.
	if len(s) == len(suffix) {
		return true
	}
	c := s[len(s)-len(suffix)-1]
	return c == '.' || c == '/' || c == ':'
}

// Disasm decodes instructions from start up to end (exclusive) or maxInsns
// instructions, whichever comes first. end == 0 means "until undecodable".
func (r *Result) Disasm(start, end uint64, maxInsns int) ([]arch.Insn, uint64, error) {
	if maxInsns <= 0 {
		maxInsns = 256
	}
	im := r.Image
	if !im.IsCode(start) {
		// Allow disassembling any mapped read-only data too; models often want to
		// inspect a jump table or literal pool.
		if !im.Mapped(start) {
			return nil, start, fmt.Errorf("address %s is not mapped", arch.FormatAddr(start))
		}
	}
	var out []arch.Insn
	addr := start
	for len(out) < maxInsns {
		if end != 0 && addr >= end {
			break
		}
		b, ok := im.Read(addr, 16)
		if !ok || len(b) == 0 {
			if len(out) == 0 {
				return nil, start, ErrNoMatch
			}
			break
		}
		ins, err := r.dec.Decode(b, addr)
		if err != nil || ins.Len <= 0 {
			ins = undecodableInsn(im.Arch, b, addr)
		}
		out = append(out, ins)
		addr += uint64(ins.Len)
		if end == 0 && ins.Flow == arch.FlowRet {
			// Stop at the first return when no explicit range was requested.
			break
		}
	}
	return out, addr, nil
}

// Stats summarises coverage information for an image.
type Stats struct {
	Functions    int
	Analysed     int
	Instructions int
	Blocks       int
	Edges        int
	Bytes        uint64
	CodeBytes    uint64
	Coverage     float64
}

// Stats computes coverage statistics.
func (r *Result) Stats() Stats {
	s := Stats{Functions: len(r.Functions)}
	for _, f := range r.Functions {
		if len(f.Blocks) == 0 {
			continue
		}
		s.Analysed++
		s.Blocks += len(f.Blocks)
		s.Edges += len(f.Edges)
		for _, b := range f.Blocks {
			s.Instructions += len(b.Insns)
		}
		s.Bytes += f.Size
	}
	for _, sec := range r.Image.CodeSections() {
		s.CodeBytes += sec.Size
	}
	if s.CodeBytes > 0 {
		s.Coverage = float64(s.Bytes) / float64(s.CodeBytes)
	}
	return s
}

// Image returns the underlying loaded image.
func (r *Result) LoadedImage() *loader.Image { return r.Image }
