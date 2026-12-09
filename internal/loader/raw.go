package loader

import (
	"debug/macho"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tinyagent/dasm/internal/arch"
)

// load dispatches on the file magic. base is added to every address (useful for
// raw blobs and for relocating an image).
func load(path string, isa arch.ISA, base uint64) (*Image, error) {
	switch classify(path) {
	case "elf":
		return loadELF(path, isa, base)
	case "pe":
		return loadPE(path, isa, base)
	case "macho":
		return loadMachO(path, isa, base)
	}
	return loadRaw(path, isa, base)
}

// classify sniffs the container format from the file magic.
func classify(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "raw"
	}
	defer f.Close()

	var hdr [8]byte
	n, _ := f.Read(hdr[:])
	if n < 4 {
		return "raw"
	}
	switch {
	case hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F':
		return "elf"
	case hdr[0] == 'M' && hdr[1] == 'Z':
		return "pe"
	}
	be := uint32(hdr[0])<<24 | uint32(hdr[1])<<16 | uint32(hdr[2])<<8 | uint32(hdr[3])
	le := uint32(hdr[3])<<24 | uint32(hdr[2])<<16 | uint32(hdr[1])<<8 | uint32(hdr[0])
	for _, m := range []uint32{macho.Magic32, macho.Magic64} {
		if be == m || le == m {
			return "macho"
		}
	}
	// Fat Mach-O.
	if be == 0xcafebabe || be == 0xbebafeca {
		return "macho"
	}
	return "raw"
}

// loadRaw wraps a bare code blob. The architecture must be supplied by the
// caller; when it is missing we fall back to a byte pattern probe.
func loadRaw(path string, isa arch.ISA, base uint64) (*Image, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if isa == "" {
		isa = ProbeRaw(data, base)
		if isa == "" {
			return nil, fmt.Errorf("%s: cannot determine architecture, pass --arch (raw binary)", path)
		}
	}
	if base == 0 {
		base = 0x1000
	}
	im := &Image{
		Path:     path,
		Format:   "raw",
		Endian:   "little",
		Arch:     isa,
		Bits:     isa.Width(),
		BaseAddr: base,
		data:     data,
	}
	mem := make([]byte, len(data))
	copy(mem, data)
	perm := Perm{Read: true, Execute: true}
	im.segments = append(im.segments, segment{vaddr: base, mem: mem, perm: perm, name: ".text"})
	im.Sections = append(im.Sections, Section{
		Name:   ".text",
		Addr:   base,
		Size:   uint64(len(data)),
		FileSz: uint64(len(data)),
		Perm:   perm,
	})
	im.Entry = base
	im.HasEntry = true
	return im, nil
}

// ProbeRaw guesses the architecture of a raw code blob by scoring how many
// instructions decode from the start of each candidate ISA.
func ProbeRaw(data []byte, base uint64) arch.ISA {
	if base == 0 {
		base = 0x1000
	}
	candidates := []arch.ISA{arch.X86_64, arch.X86_32, arch.ARM32, arch.Thumb, arch.RISCV32, arch.RISCV64}
	best := arch.ISA("")
	bestScore := 0
	for _, isa := range candidates {
		score := scoreISA(isa, data, base)
		if score > bestScore {
			best, bestScore = isa, score
		}
	}
	return best
}

func scoreISA(isa arch.ISA, data []byte, base uint64) int {
	d, err := arch.For(isa)
	if err != nil {
		return 0
	}
	addr := base
	good, total := 0, 0
	for addr < base+uint64(len(data)) && total < 64 {
		b, ok := sliceAt(data, base, addr)
		if !ok || len(b) == 0 {
			break
		}
		ins, derr := d.Decode(b, addr)
		total++
		if derr != nil || ins.Len == 0 {
			break
		}
		if ins.Fault == "" {
			good++
		}
		addr += uint64(ins.Len)
	}
	return good
}

func sliceAt(data []byte, base, addr uint64) ([]byte, bool) {
	if addr < base {
		return nil, false
	}
	off := addr - base
	if off >= uint64(len(data)) {
		return nil, false
	}
	return data[off:], true
}

// FormatOf returns the container format of path without loading it.
func FormatOf(path string) string { return classify(path) }

// ExtensionOf is a small helper used by the CLI to describe inputs.
func ExtensionOf(path string) string { return filepath.Ext(path) }
