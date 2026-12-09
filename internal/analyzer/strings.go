package analyzer

import (
	"sort"
)

// buildCallers fills Function.Callers and re-derives the call graph edges.
func (r *Result) buildCallers() {
	for _, f := range r.Functions {
		f.Callers = nil
	}
	for _, f := range r.Functions {
		for _, callee := range f.Callees {
			target, ok := r.FuncByAddr[callee.Addr]
			if !ok {
				continue
			}
			target.Callers = append(target.Callers, f.Addr)
		}
	}
	for _, f := range r.Functions {
		sort.Slice(f.Callers, func(i, j int) bool { return f.Callers[i] < f.Callers[j] })
	}
	r.SortFunctions()
}

// collectXrefs finishes the xref table: it links each data reference to the
// string it points into. Packed rodata blobs (Go, Rust) place many literals in
// one printable run, so a reference usually points at the middle of a string
// and not at its start.
func (r *Result) collectXrefs() {
	sort.Slice(r.Strings, func(i, j int) bool { return r.Strings[i].Addr < r.Strings[j].Addr })
	for _, f := range r.Functions {
		for _, ref := range f.Refs {
			idx := r.stringIndex(ref.To)
			if idx < 0 {
				continue
			}
			s := &r.Strings[idx]
			if len(f.Strings) < 64 {
				f.Strings = append(f.Strings, StringRef{Addr: s.Addr, From: ref.From, Text: s.Text})
			}
			dup := false
			for _, fn := range s.Funcs {
				if fn == f.Addr {
					dup = true
					break
				}
			}
			if !dup {
				s.Funcs = append(s.Funcs, f.Addr)
			}
		}
		sort.Slice(f.Refs, func(i, j int) bool { return f.Refs[i].From < f.Refs[j].From })
		sort.Slice(f.Strings, func(i, j int) bool { return f.Strings[i].From < f.Strings[j].From })
	}
}

// stringIndex returns the index of the string containing addr, or -1.
func (r *Result) stringIndex(addr uint64) int {
	// r.Strings is sorted by address; binary search for the last string at or
	// before addr and check whether addr falls inside it.
	lo, hi := 0, len(r.Strings)
	for lo < hi {
		mid := (lo + hi) / 2
		if r.Strings[mid].Addr <= addr {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return -1
	}
	i := lo - 1
	s := r.Strings[i]
	width := uint64(len(s.Text))
	if s.Enc == "utf16le" {
		width *= 2
	}
	if addr >= s.Addr && addr < s.Addr+width {
		return i
	}
	return -1
}

// findStrings scans non-executable, file-backed sections for printable ASCII and
// UTF-16LE strings.
func (r *Result) findStrings() {
	im := r.Image
	minLen := r.opts.MinStringLen
	seen := map[uint64]bool{}

	for _, sec := range im.Sections {
		if sec.Perm.Execute || sec.Size == 0 {
			continue
		}
		limit := sec.Size
		if limit > 16<<20 {
			limit = 16 << 20
		}
		data, ok := im.Read(sec.Addr, int(limit))
		if !ok || len(data) == 0 {
			continue
		}
		r.scanStrings(data, sec.Addr, minLen, seen)
	}
	sort.Slice(r.Strings, func(i, j int) bool { return r.Strings[i].Addr < r.Strings[j].Addr })
}

func (r *Result) scanStrings(data []byte, base uint64, minLen int, seen map[uint64]bool) {
	i := 0
	for i < len(data) {
		// UTF-16LE is checked first: its bytes also look printable, so the
		// ASCII branch would otherwise consume the first character and never
		// see the interleaved zeros.
		if data[i] >= 0x20 && data[i] < 0x7f && i+1 < len(data) && data[i+1] == 0 {
			start := i
			var runes []byte
			for i+1 < len(data) && data[i] >= 0x20 && data[i] < 0x7f && data[i+1] == 0 {
				runes = append(runes, data[i])
				i += 2
			}
			if len(runes) >= minLen {
				addr := base + uint64(start)
				if !seen[addr] {
					seen[addr] = true
					r.Strings = append(r.Strings, String{Addr: addr, Text: string(runes), Enc: "utf16le"})
				}
			}
			continue
		}

		if isPrintable(data[i]) {
			start := i
			for i < len(data) && isPrintable(data[i]) {
				i++
			}
			if n := i - start; n >= minLen {
				addr := base + uint64(start)
				if !seen[addr] {
					seen[addr] = true
					r.Strings = append(r.Strings, String{Addr: addr, Text: string(data[start:i]), Enc: "ascii"})
				}
			}
			continue
		}
		i++
	}
}

func isPrintable(b byte) bool {
	return b >= 0x20 && b < 0x7f
}
