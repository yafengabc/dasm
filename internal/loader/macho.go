package loader

import (
	"debug/macho"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/tinyagent/dasm/internal/arch"
)

func loadMachO(path string, isa arch.ISA, base uint64) (*Image, error) {
	f, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	detected, derr := machoISA(f.Cpu)
	if derr != nil && isa == "" {
		return nil, derr
	}
	if isa == "" {
		isa = detected
	}

	im := &Image{
		Path:     path,
		Format:   "macho",
		Endian:   "little",
		Arch:     isa,
		Bits:     isa.Width(),
		OS:       "darwin",
		BaseAddr: base,
		data:     data,
	}
	if f.ByteOrder == binary.BigEndian {
		im.Endian = "big"
	}

	// Segment page protections; sections only carry attribute flags.
	prot := map[string]uint32{}
	for _, l := range f.Loads {
		if seg, ok := l.(*macho.Segment); ok {
			prot[seg.Name] = seg.Prot
		}
	}

	for _, s := range f.Sections {
		if s.Size == 0 {
			continue
		}
		raw, _ := s.Data()
		mem := make([]byte, s.Size)
		copy(mem, raw)
		segProt := prot[s.Seg]
		perm := Perm{
			Read:    segProt&0x1 != 0,
			Write:   segProt&0x2 != 0,
			Execute: machoSectionIsCode(s.Name, s.Flags),
		}
		if s.Flags&0x1 != 0 { // S_ZEROFILL
			perm.Execute = false
			perm.Write = true
		}
		im.segments = append(im.segments, segment{
			vaddr: s.Addr + base,
			mem:   mem,
			perm:  perm,
			name:  s.Name,
		})
		im.Sections = append(im.Sections, Section{
			Name:   s.Seg + "," + s.Name,
			Addr:   s.Addr + base,
			Size:   s.Size,
			FileSz: uint64(len(raw)),
			Perm:   perm,
			Zeroed: s.Flags&0x1 != 0,
		})
	}
	sort.Slice(im.Sections, func(i, j int) bool { return im.Sections[i].Addr < im.Sections[j].Addr })

	if f.Symtab != nil {
		for _, s := range f.Symtab.Syms {
			if s.Name == "" || s.Sect == 0 {
				continue
			}
			kind := "notype"
			switch s.Type & 0x0e { // N_TYPE mask
			case 0x0e: // N_SECT
				kind = "func"
				if !im.IsCode(s.Value + base) {
					kind = "object"
				}
			case 0x02: // N_ABS
				kind = "func"
			}
			if kind == "notype" {
				continue
			}
			sym := Symbol{Name: s.Name, Addr: s.Value + base, Kind: kind, Bind: machoBind(s.Type)}
			im.Symbols = append(im.Symbols, sym)
			if kind == "func" && sym.Addr != 0 {
				im.FunctionSymbols = append(im.FunctionSymbols, sym)
			}
		}
	}
	sort.Slice(im.FunctionSymbols, func(i, j int) bool { return im.FunctionSymbols[i].Addr < im.FunctionSymbols[j].Addr })
	sort.Slice(im.Symbols, func(i, j int) bool { return im.Symbols[i].Addr < im.Symbols[j].Addr })

	// The LC_MAIN entry point is a file offset into __TEXT, so locate the
	// __TEXT segment base and add it.
	if seg := machoTextSegment(f); seg != nil {
		im.BaseAddr = seg.Addr + base
		if main, ok := machoMainOffset(f); ok {
			im.Entry = seg.Addr + base + main
			im.HasEntry = true
		}
	}
	// Older toolchains (and the Go linker for darwin/amd64) emit no LC_MAIN but
	// an LC_UNIXTHREAD carrying the initial PC, which is already a virtual
	// address.
	if !im.HasEntry {
		if pc, ok := machoThreadEntry(f, isa); ok {
			im.Entry = pc + base
			im.HasEntry = true
		}
	}
	return im, nil
}

// machoSectionIsCode reports whether a section holds machine code.
//
// A code section lives in an executable segment, but the reverse is not true:
// Go's darwin linker packs __rodata, __gopclntab and __typelink into the
// read-execute __TEXT segment. So the attribute flags decide, with a name
// allowlist as fallback for linkers that omit the attributes on stubs.
func machoSectionIsCode(name string, flags uint32) bool {
	if flags&0x1 != 0 { // S_ZEROFILL
		return false
	}
	if flags&0x80000000 != 0 || flags&0x400 != 0 { // PURE_INSTRUCTIONS / SOME_INSTRUCTIONS
		return true
	}
	switch {
	case name == "__text", name == "__stubs", name == "__stub_helper", name == "__text_start":
		return true
	case strings.HasPrefix(name, "__symbol_stub"), strings.HasPrefix(name, "__picsymbol_stub"):
		return true
	}
	return false
}

func machoISA(cpu macho.Cpu) (arch.ISA, error) {
	switch cpu {
	case macho.Cpu386:
		return arch.X86_32, nil
	case macho.CpuAmd64:
		return arch.X86_64, nil
	case macho.CpuArm:
		return arch.Thumb, nil
	case macho.CpuArm64:
		return arch.AArch64, nil
	}
	return "", fmt.Errorf("unsupported Mach-O CPU %v", cpu)
}

func machoBind(t uint8) string {
	// N_EXT (0x01) marks a symbol visible outside its object file; N_PEXT
	// (0x10) is a private extern, which dasm treats as global too.
	if t&0x01 != 0 || t&0x10 != 0 {
		return "global"
	}
	return "local"
}

func machoTextSegment(f *macho.File) *macho.Segment {
	for _, l := range f.Loads {
		if seg, ok := l.(*macho.Segment); ok && seg.Name == "__TEXT" {
			return seg
		}
	}
	return nil
}

func machoMainOffset(f *macho.File) (uint64, bool) {
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) < 16 {
			continue
		}
		// LC_MAIN == 0x80000028, entryoff at offset 8.
		if f.ByteOrder.Uint32(raw[0:]) == 0x80000028 {
			return uint64(f.ByteOrder.Uint64(raw[8:])), true
		}
	}
	return 0, false
}

// machoThreadEntry extracts the initial program counter from an LC_UNIXTHREAD
// load command. Binaries produced by older linkers - and Go's darwin/amd64
// linker - carry no LC_MAIN, only a thread state whose PC field is already a
// virtual address.
func machoThreadEntry(f *macho.File, isa arch.ISA) (uint64, bool) {
	for _, l := range f.Loads {
		raw := l.Raw()
		// command (4) + cmdsize (4) + flavor (4) + count (4) == 16 bytes header
		if len(raw) < 24 || f.ByteOrder.Uint32(raw[0:]) != 0x5 { // LC_UNIXTHREAD
			continue
		}
		flavor := f.ByteOrder.Uint32(raw[8:])
		words := raw[16:]
		switch {
		case isa == arch.X86_64 && flavor == 4: // x86_THREAD_STATE64
			// rax rbx rcx rdx rdi rsi rbp rsp r8-r15 rip ...
			return wordAt(f, words, 16), true
		case isa == arch.X86_32 && flavor == 1: // i386_THREAD_STATE
			// eax ebx ecx edx edi esi ebp esp ss eflags eip ...
			return wordAt(f, words, 10), true
		case (isa == arch.ARM32 || isa == arch.Thumb) && flavor == 1: // ARM_THREAD_STATE
			return wordAt(f, words, 15), true // r0-r12 sp lr pc
		}
	}
	return 0, false
}

// wordAt reads a machine word at index i from a thread state payload.
func wordAt(f *macho.File, words []byte, i int) uint64 {
	if f.Magic == macho.Magic64 {
		if off := i * 8; off+8 <= len(words) {
			return f.ByteOrder.Uint64(words[off:])
		}
		return 0
	}
	if off := i * 4; off+4 <= len(words) {
		return uint64(f.ByteOrder.Uint32(words[off:]))
	}
	return 0
}
