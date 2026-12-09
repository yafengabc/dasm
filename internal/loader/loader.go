// Package loader turns executables into a uniform address space image.
//
// dasm only needs a small slice of what a dynamic linker would care about: the
// executable mappings, their permissions, and everything the analyser can use
// as a function seed - the symbol tables, the exports and the entry point.
package loader

import (
	"fmt"
	"sort"

	"github.com/yafengabc/dasm/internal/arch"
)

// Section is a loaded memory region.
type Section struct {
	Name    string `json:"name"`
	Addr    uint64 `json:"addr"`
	Size    uint64 `json:"size"`
	FileOff uint64 `json:"file_offset"`
	FileSz  uint64 `json:"file_size"`
	Perm    Perm   `json:"perm"`
	Zeroed  bool   `json:"zeroed"` // occupies no file bytes (bss)
}

// Perm holds section permissions.
type Perm struct {
	Read    bool `json:"read"`
	Write   bool `json:"write"`
	Execute bool `json:"exec"`
}

// String renders "rwx".
func (p Perm) String() string {
	b := []byte{'-', '-', '-'}
	if p.Read {
		b[0] = 'r'
	}
	if p.Write {
		b[1] = 'w'
	}
	if p.Execute {
		b[2] = 'x'
	}
	return string(b)
}

// Symbol is a named address.
type Symbol struct {
	Name     string `json:"name"`
	Addr     uint64 `json:"addr"`
	Size     uint64 `json:"size,omitempty"`
	Kind     string `json:"kind"` // "func", "object", "section", "file", "notype"
	Bind     string `json:"bind"` // "local", "global", "weak"
	Imported bool   `json:"imported,omitempty"`
	Thumb    bool   `json:"thumb,omitempty"`
}

// Image is a loaded program.
type Image struct {
	Path     string    `json:"path"`
	Format   string    `json:"format"` // "elf", "pe", "macho", "raw"
	Arch     arch.ISA  `json:"arch"`
	Endian   string    `json:"endian"` // "little", "big"
	Bits     int       `json:"bits"`
	OS       string    `json:"os,omitempty"`
	Entry    uint64    `json:"entry"`
	HasEntry bool      `json:"-"`
	BaseAddr uint64    `json:"base_addr"`
	Sections []Section `json:"sections"`
	Symbols  []Symbol  `json:"-"`
	// FunctionSymbols are symbols the loader is confident are functions.
	FunctionSymbols []Symbol `json:"-"`

	data     []byte // full file contents
	segments []segment
}

type segment struct {
	vaddr   uint64
	mem     []byte
	file    []byte
	fileOff uint64
	perm    Perm
	name    string
}

// Bytes returns the raw file contents.
func (im *Image) Bytes() []byte { return im.data }

// FileSize returns the size of the backing file.
func (im *Image) FileSize() int { return len(im.data) }

// Read returns up to n bytes at addr. The returned slice may be shorter than n
// when the address range is only partially mapped; ok reports whether addr was
// mapped at all.
func (im *Image) Read(addr uint64, n int) (b []byte, ok bool) {
	if n <= 0 {
		return nil, false
	}
	// Fast path: the address falls inside a single segment.
	for _, s := range im.segments {
		end := s.vaddr + uint64(len(s.mem))
		if addr >= s.vaddr && addr < end {
			off := addr - s.vaddr
			limit := uint64(n)
			if off+limit > uint64(len(s.mem)) {
				limit = uint64(len(s.mem)) - off
			}
			return s.mem[off : off+limit], true
		}
	}
	return nil, false
}

// ReadAt is Read but returns exactly n bytes or false.
func (im *Image) ReadAt(addr uint64, n int) ([]byte, bool) {
	b, ok := im.Read(addr, n)
	if !ok || len(b) < n {
		return nil, false
	}
	return b, true
}

// Byte returns a single byte at addr.
func (im *Image) Byte(addr uint64) (byte, bool) {
	b, ok := im.Read(addr, 1)
	if !ok || len(b) == 0 {
		return 0, false
	}
	return b[0], true
}

// Uint32 returns a little-endian 32-bit word at addr.
func (im *Image) Uint32(addr uint64) (uint32, bool) {
	b, ok := im.ReadAt(addr, 4)
	if !ok {
		return 0, false
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, true
}

// Uint64 returns a little-endian 64-bit word at addr.
func (im *Image) Uint64(addr uint64) (uint64, bool) {
	b, ok := im.ReadAt(addr, 8)
	if !ok {
		return 0, false
	}
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v, true
}

// Mapped reports whether addr lies inside loaded memory.
func (im *Image) Mapped(addr uint64) bool {
	_, ok := im.Read(addr, 1)
	return ok
}

// IsCode reports whether addr lies inside an executable section.
func (im *Image) IsCode(addr uint64) bool {
	for _, s := range im.Sections {
		if s.Perm.Execute && addr >= s.Addr && addr < s.Addr+s.Size {
			return true
		}
	}
	return false
}

// SectionAt returns the section containing addr.
func (im *Image) SectionAt(addr uint64) (Section, bool) {
	for _, s := range im.Sections {
		if addr >= s.Addr && addr < s.Addr+s.Size {
			return s, true
		}
	}
	return Section{}, false
}

// CodeSections returns executable sections sorted by address.
func (im *Image) CodeSections() []Section {
	var out []Section
	for _, s := range im.Sections {
		if s.Perm.Execute && s.Size > 0 {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

// SymbolAt returns the function symbol starting exactly at addr.
func (im *Image) SymbolAt(addr uint64) (Symbol, bool) {
	for _, s := range im.FunctionSymbols {
		if s.Addr == addr {
			return s, true
		}
	}
	return Symbol{}, false
}

// SymbolContaining returns the smallest function symbol whose range covers addr.
func (im *Image) SymbolContaining(addr uint64) (Symbol, bool) {
	var best Symbol
	found := false
	for _, s := range im.FunctionSymbols {
		if addr < s.Addr {
			continue
		}
		if s.Size > 0 && addr >= s.Addr+s.Size {
			continue
		}
		if !found || s.Addr > best.Addr {
			best, found = s, true
		}
	}
	return best, found
}

// Describe renders a one line summary.
func (im *Image) Describe() string {
	return fmt.Sprintf("%s %s/%d bits, %d sections, %d symbols, entry %s",
		im.Format, im.Arch, im.Bits, len(im.Sections), len(im.Symbols), arch.FormatAddr(im.Entry))
}

// Load reads an executable from path. When isa is non-empty it forces the
// architecture (required for raw blobs, useful to override probes).
func Load(path string, isa arch.ISA) (*Image, error) {
	return load(path, isa, 0)
}

// LoadWithBase is Load with an explicit load address. base is added to every
// address and is the base of a raw code blob (default 0x1000).
func LoadWithBase(path string, isa arch.ISA, base uint64) (*Image, error) {
	return load(path, isa, base)
}
