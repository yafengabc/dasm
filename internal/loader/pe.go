package loader

import (
	"debug/pe"
	"fmt"
	"os"
	"sort"

	"github.com/tinyagent/dasm/internal/arch"
)

func loadPE(path string, isa arch.ISA, base uint64) (*Image, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	im := &Image{
		Path:     path,
		Format:   "pe",
		Endian:   "little",
		BaseAddr: base,
		OS:       "windows",
		data:     data,
	}

	detected, err := peISA(f.Machine)
	if err != nil && isa == "" {
		return nil, err
	}
	if isa == "" {
		isa = detected
	}
	im.Arch = isa
	im.Bits = isa.Width()

	imageBase := uint64(0)
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		imageBase = uint64(oh.ImageBase)
		im.Bits = 32
		if oh.AddressOfEntryPoint != 0 {
			im.Entry = imageBase + uint64(oh.AddressOfEntryPoint) + base
			im.HasEntry = true
		}
	case *pe.OptionalHeader64:
		imageBase = oh.ImageBase
		im.Bits = 64
		if oh.AddressOfEntryPoint != 0 {
			im.Entry = imageBase + uint64(oh.AddressOfEntryPoint) + base
			im.HasEntry = true
		}
	}

	for _, s := range f.Sections {
		vaddr := imageBase + uint64(s.VirtualAddress) + base
		size := uint64(s.VirtualSize)
		if size == 0 {
			size = uint64(s.Size)
		}
		raw, rerr := s.Data()
		if rerr != nil {
			raw = nil
		}
		// PE sections are page padded; expose virtual size only.
		mem := make([]byte, size)
		copy(mem, raw)
		perm := Perm{
			Read:    true,
			Write:   s.Characteristics&pe.IMAGE_SCN_MEM_WRITE != 0,
			Execute: s.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0,
		}
		im.segments = append(im.segments, segment{
			vaddr:   vaddr,
			mem:     mem,
			fileOff: uint64(s.Offset),
			perm:    perm,
			name:    s.Name,
		})
		im.Sections = append(im.Sections, Section{
			Name:    s.Name,
			Addr:    vaddr,
			Size:    size,
			FileOff: uint64(s.Offset),
			FileSz:  uint64(s.Size),
			Perm:    perm,
			Zeroed:  uint64(s.Size) == 0,
		})
	}
	sort.Slice(im.Sections, func(i, j int) bool { return im.Sections[i].Addr < im.Sections[j].Addr })

	// COFF symbols (present in unstripped PE / object files).
	for _, s := range f.Symbols {
		if s.SectionNumber <= 0 || s.Name == "" {
			continue
		}
		idx := int(s.SectionNumber) - 1
		if idx >= len(f.Sections) {
			continue
		}
		sec := f.Sections[idx]
		kind := peSymKind(s, sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0)
		if kind == "file" || kind == "section" {
			continue
		}
		addr := imageBase + uint64(sec.VirtualAddress) + uint64(s.Value) + base
		im.Symbols = append(im.Symbols, Symbol{
			Name: s.Name,
			Addr: addr,
			Kind: kind,
			Bind: peSymBind(s),
		})
	}
	im.Symbols = append(im.Symbols, peExportSymbols(f, imageBase, base)...)

	sort.Slice(im.Symbols, func(i, j int) bool { return im.Symbols[i].Addr < im.Symbols[j].Addr })
	for _, s := range im.Symbols {
		if s.Kind == "func" && s.Addr != 0 {
			im.FunctionSymbols = append(im.FunctionSymbols, s)
		}
	}
	sort.Slice(im.FunctionSymbols, func(i, j int) bool { return im.FunctionSymbols[i].Addr < im.FunctionSymbols[j].Addr })
	return im, nil
}

func peISA(m uint16) (arch.ISA, error) {
	switch m {
	case pe.IMAGE_FILE_MACHINE_I386:
		return arch.X86_32, nil
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return arch.X86_64, nil
	case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT:
		return arch.Thumb, nil
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return arch.AArch64, nil
	case pe.IMAGE_FILE_MACHINE_RISCV32:
		return arch.RISCV32, nil
	case pe.IMAGE_FILE_MACHINE_RISCV64:
		return arch.RISCV64, nil
	}
	return "", fmt.Errorf("unsupported PE machine %#x", m)
}

// peSymKind maps a COFF symbol to dasm's symbol kind. Go and other linkers emit
// functions with a null type, so the containing section's execute flag decides
// whether an undecorated symbol is code.
func peSymKind(s *pe.Symbol, inCode bool) string {
	const (
		imageSymClassExternal = 2
		imageSymDTypeFunc     = 0x20
		imageSymDTypeSection  = 3
		imageSymDTypeFile     = 103
	)
	if s.StorageClass != imageSymClassExternal && s.StorageClass != 3 /* static */ {
		return "notype"
	}
	switch s.Type >> 4 {
	case imageSymDTypeFunc:
		return "func"
	case imageSymDTypeSection:
		return "section"
	case imageSymDTypeFile:
		return "file"
	}
	if s.SectionNumber == -2 {
		return "func" // debug/trailing record, commonly a function
	}
	if inCode {
		return "func"
	}
	return "notype"
}

func peSymBind(s *pe.Symbol) string {
	if s.StorageClass == 2 {
		return "global"
	}
	return "local"
}
