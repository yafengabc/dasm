package loader

import (
	"debug/elf"
	"fmt"
	"os"
	"sort"

	"github.com/yafengabc/dasm/internal/arch"
)

func loadELF(path string, isa arch.ISA, base uint64) (*Image, error) {
	f, err := elf.Open(path)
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
		Format:   "elf",
		Endian:   "little",
		BaseAddr: base,
		data:     data,
	}
	if f.Data == elf.ELFDATA2MSB {
		im.Endian = "big"
	}
	if f.Class == elf.ELFCLASS64 {
		im.Bits = 64
	} else {
		im.Bits = 32
	}

	detected, err := elfISA(f.Machine, f.Class)
	if err != nil && isa == "" {
		return nil, err
	}
	if isa == "" {
		isa = detected
	}
	im.Arch = isa
	// A forced architecture defines the address width; only an auto-detected
	// ISA keeps the container's class.
	if isa.Width() != 0 && isa != detected {
		im.Bits = isa.Width()
	}
	// Symbol values are not known yet, so only the entry point can be tested
	// here: a Thumb entry carries bit0 set. Switching the ISA up front lets the
	// decoder start on the 2-byte grid instead of misreading Thumb as ARM.
	if im.Arch == arch.ARM32 && f.Entry&1 == 1 {
		im.Arch = arch.Thumb
	}
	im.OS = elfOS(f.OSABI)

	// Prefer program headers: they describe what the loader actually maps.
	if len(f.Progs) > 0 {
		for _, p := range f.Progs {
			if p.Type != elf.PT_LOAD {
				continue
			}
			if p.Memsz == 0 {
				continue
			}
			mem, serr := readProg(p)
			if serr != nil {
				return nil, serr
			}
			perm := Perm{
				Read:    p.Flags&elf.PF_R != 0,
				Write:   p.Flags&elf.PF_W != 0,
				Execute: p.Flags&elf.PF_X != 0,
			}
			im.segments = append(im.segments, segment{
				vaddr:   p.Vaddr + base,
				mem:     mem,
				fileOff: p.Off,
				perm:    perm,
				name:    fmt.Sprintf("LOAD@%#x", p.Vaddr),
			})
			im.Sections = append(im.Sections, Section{
				Name:    fmt.Sprintf("LOAD@%#x", p.Vaddr),
				Addr:    p.Vaddr + base,
				Size:    p.Memsz,
				FileOff: p.Off,
				FileSz:  p.Filesz,
				Perm:    perm,
				Zeroed:  p.Filesz == 0,
			})
		}
	}

	// Section headers add names and, for object files without program headers,
	// provide the mapping itself.
	// An ET_REL object has no program headers and every sh_addr is 0 (nothing is
	// relocated yet), so the `s.Addr == 0` guard below would drop the whole
	// .text. Lay the allocated sections out at synthetic addresses instead.
	relocBase := uint64(0)
	if f.Type == elf.ET_REL && len(f.Progs) == 0 {
		relocBase = 0x1000
	}
	for _, s := range f.Sections {
		if s.Size == 0 {
			continue
		}
		if s.Addr == 0 && relocBase == 0 {
			continue
		}
		if s.Type == elf.SHT_NULL {
			continue
		}
		if s.Flags&elf.SHF_ALLOC == 0 && s.Type != elf.SHT_PROGBITS {
			continue
		}
		perm := Perm{Read: true, Write: s.Flags&elf.SHF_WRITE != 0, Execute: s.Flags&elf.SHF_EXECINSTR != 0}
		// For an ET_REL object give each allocated section its own synthetic
		// range so symbols (which hold section relative st_value) resolve.
		shAddr := s.Addr
		if relocBase != 0 {
			shAddr = relocBase
			relocBase += (s.Size + 0xFF) &^ 0xFF
		}
		im.Sections = append(im.Sections, Section{
			Name:    s.Name,
			Addr:    shAddr + base,
			Size:    s.Size,
			FileOff: s.Offset,
			FileSz:  s.FileSize,
			Perm:    perm,
			Zeroed:  s.Type == elf.SHT_NOBITS,
		})
		if len(f.Progs) > 0 || s.Type == elf.SHT_NOBITS {
			continue // program headers already mapped this range
		}
		if raw, rerr := s.Data(); rerr == nil && len(raw) > 0 {
			mem := make([]byte, s.Size)
			copy(mem, raw)
			im.segments = append(im.segments, segment{
				vaddr:   shAddr + base,
				mem:     mem,
				fileOff: s.Offset,
				perm:    perm,
				name:    s.Name,
			})
		}
	}

	sort.Slice(im.Sections, func(i, j int) bool { return im.Sections[i].Addr < im.Sections[j].Addr })

	// ET_REL symbols are section relative, so rebuild the section index to
	// synthetic base map from what we just laid out.
	var relocSec map[elf.SectionIndex]uint64
	if relocBase != 0 {
		relocSec = make(map[elf.SectionIndex]uint64, len(f.Sections))
		secBase := uint64(0x1000)
		for idx, s := range f.Sections {
			if s.Size == 0 || s.Type == elf.SHT_NULL {
				continue
			}
			if s.Flags&elf.SHF_ALLOC == 0 && s.Type != elf.SHT_PROGBITS {
				continue
			}
			relocSec[elf.SectionIndex(idx)] = secBase
			secBase += (s.Size + 0xFF) &^ 0xFF
		}
	}

	// Symbols: static first, then dynamic, de-duplicating by address+name.
	syms, fnsyms := elfSymbols(f, im.Arch, base, relocSec)
	im.Symbols = syms
	im.FunctionSymbols = fnsyms

	if f.Entry != 0 {
		im.Entry = f.Entry + base
		im.HasEntry = true
	}
	return im, nil
}

func readProg(p *elf.Prog) ([]byte, error) {
	mem := make([]byte, p.Memsz)
	if p.Filesz > 0 {
		n, err := p.ReadAt(mem[:p.Filesz], 0)
		if err != nil && n == 0 {
			return nil, fmt.Errorf("read program header %#x: %w", p.Vaddr, err)
		}
	}
	return mem, nil
}

func elfISA(m elf.Machine, class elf.Class) (arch.ISA, error) {
	switch m {
	case elf.EM_386:
		return arch.X86_32, nil
	case elf.EM_X86_64:
		return arch.X86_64, nil
	case elf.EM_ARM:
		return arch.ARM32, nil
	case elf.EM_RISCV:
		if class == elf.ELFCLASS64 {
			return arch.RISCV64, nil
		}
		return arch.RISCV32, nil
	case elf.EM_AARCH64:
		return arch.AArch64, nil
	}
	return "", fmt.Errorf("unsupported ELF machine %v", m)
}

func elfOS(abi elf.OSABI) string {
	switch abi {
	case elf.ELFOSABI_LINUX:
		return "linux"
	case elf.ELFOSABI_FREEBSD:
		return "freebsd"
	case elf.ELFOSABI_NETBSD:
		return "netbsd"
	case elf.ELFOSABI_OPENBSD:
		return "openbsd"
	case elf.ELFOSABI_SOLARIS:
		return "solaris"
	case elf.ELFOSABI_NONE:
		return "sysv"
	}
	return abi.String()
}

// normaliseThumbAddr strips the Thumb bit from a function symbol address and
// reports whether it was set. An ELF Thumb function symbol always carries bit0,
// whether the container was auto-detected as Thumb or forced to ARM32. Gating on
// ARM32 alone left Symbol.Thumb permanently false for -mthumb binaries and, worse,
// kept the odd address, which then seeded a function one byte off the real entry.
func normaliseThumbAddr(isa arch.ISA, kind string, addr uint64) (uint64, bool) {
	if (isa == arch.ARM32 || isa == arch.Thumb) && kind == "func" && addr&1 == 1 {
		return addr &^ 1, true
	}
	return addr, false
}

func elfSymbols(f *elf.File, isa arch.ISA, base uint64, relocSec map[elf.SectionIndex]uint64) (all, funcs []Symbol) {
	seen := map[string]bool{}
	add := func(list []elf.Symbol, dynamic bool) {
		for _, s := range list {
			if s.Name == "" || s.Section == elf.SHN_UNDEF {
				continue
			}
			kind := elfSymKind(s)
			if kind == "section" || kind == "file" {
				continue
			}
			addr := s.Value + base
			if relocSec != nil {
				// ET_REL: st_value is an offset into its own section.
				if secBase, ok := relocSec[s.Section]; ok {
					addr = s.Value + secBase + base
				}
			}
			thumb := false
			addr, thumb = normaliseThumbAddr(isa, kind, addr)
			if seen[fmt.Sprintf("%#x/%s", addr, s.Name)] {
				continue
			}
			seen[fmt.Sprintf("%#x/%s", addr, s.Name)] = true
			sym := Symbol{
				Name:  s.Name,
				Addr:  addr,
				Size:  s.Size,
				Kind:  kind,
				Bind:  elfSymBind(s),
				Thumb: thumb,
			}
			all = append(all, sym)
			if kind == "func" && addr != 0 {
				funcs = append(funcs, sym)
			}
		}
	}

	if syms, err := f.Symbols(); err == nil {
		add(syms, false)
	}
	if dyn, err := f.DynamicSymbols(); err == nil {
		add(dyn, true)
	}
	sort.Slice(funcs, func(i, j int) bool { return funcs[i].Addr < funcs[j].Addr })
	sort.Slice(all, func(i, j int) bool { return all[i].Addr < all[j].Addr })
	return all, funcs
}

func elfSymKind(s elf.Symbol) string {
	switch elf.ST_TYPE(s.Info) {
	case elf.STT_FUNC:
		return "func"
	case elf.STT_OBJECT:
		return "object"
	case elf.STT_SECTION:
		return "section"
	case elf.STT_FILE:
		return "file"
	case elf.STT_GNU_IFUNC:
		return "func"
	}
	return "notype"
}

func elfSymBind(s elf.Symbol) string {
	switch elf.ST_BIND(s.Info) {
	case elf.STB_GLOBAL:
		return "global"
	case elf.STB_WEAK:
		return "weak"
	}
	return "local"
}
