package loader

import (
	"debug/pe"
	"encoding/binary"
)

// peExportSymbols reads the PE export directory and returns one function symbol
// per exported name. Exports are the most reliable function seeds in a
// stripped DLL/EXE.
func peExportSymbols(f *pe.File, imageBase, base uint64) []Symbol {
	var dirRVA, dirSize uint32
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > 0 {
			dirRVA, dirSize = oh.DataDirectory[0].VirtualAddress, oh.DataDirectory[0].Size
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > 0 {
			dirRVA, dirSize = oh.DataDirectory[0].VirtualAddress, oh.DataDirectory[0].Size
		}
	}
	if dirRVA == 0 || dirSize < 40 {
		return nil
	}

	read := func(rva uint32, n int) ([]byte, bool) {
		buf := make([]byte, 0, n)
		addr := imageBase + uint64(rva) + base
		for len(buf) < n {
			b, ok := readRVA(f, imageBase, base, addr+uint64(len(buf)), n-len(buf))
			if !ok {
				return buf, len(buf) > 0
			}
			buf = append(buf, b...)
		}
		return buf, true
	}

	hdr, ok := read(dirRVA, 40)
	if !ok {
		return nil
	}
	numFuncs := binary.LittleEndian.Uint32(hdr[20:])
	numNames := binary.LittleEndian.Uint32(hdr[24:])
	addrFuncs := binary.LittleEndian.Uint32(hdr[28:])
	addrNames := binary.LittleEndian.Uint32(hdr[32:])
	addrOrds := binary.LittleEndian.Uint32(hdr[36:])
	if numNames == 0 || numNames > 1<<20 || numFuncs > 1<<20 {
		return nil
	}

	names, ok := read(addrNames, int(numNames)*4)
	if !ok {
		return nil
	}
	ords, ok := read(addrOrds, int(numNames)*2)
	if !ok {
		return nil
	}
	funcs, ok := read(addrFuncs, int(numFuncs)*4)
	if !ok {
		return nil
	}

	out := make([]Symbol, 0, numNames)
	for i := uint32(0); i < numNames; i++ {
		nameRVA := binary.LittleEndian.Uint32(names[i*4:])
		ord := binary.LittleEndian.Uint16(ords[i*2:])
		if int(ord) >= len(funcs)/4 {
			continue
		}
		funcRVA := binary.LittleEndian.Uint32(funcs[int(ord)*4:])
		if funcRVA == 0 {
			continue
		}
		// Forwarded exports point into the export directory itself.
		if funcRVA >= dirRVA && funcRVA < dirRVA+dirSize {
			continue
		}
		name, ok := readCString(f, imageBase, base, imageBase+uint64(nameRVA)+base)
		if !ok || name == "" {
			continue
		}
		out = append(out, Symbol{
			Name: name,
			Addr: imageBase + uint64(funcRVA) + base,
			Kind: "func",
			Bind: "global",
		})
	}
	return out
}

func readRVA(f *pe.File, imageBase, base, addr uint64, n int) ([]byte, bool) {
	rva := addr - imageBase - base
	for _, s := range f.Sections {
		size := uint64(s.VirtualSize)
		if size == 0 {
			size = uint64(s.Size)
		}
		if rva < uint64(s.VirtualAddress) || rva >= uint64(s.VirtualAddress)+size {
			continue
		}
		off := rva - uint64(s.VirtualAddress)
		data, err := s.Data()
		if err != nil {
			return nil, false
		}
		if off >= uint64(len(data)) {
			return nil, false
		}
		end := off + uint64(n)
		if end > uint64(len(data)) {
			end = uint64(len(data))
		}
		return data[off:end], true
	}
	return nil, false
}

func readCString(f *pe.File, imageBase, base, addr uint64) (string, bool) {
	var out []byte
	for len(out) < 512 {
		b, ok := readRVA(f, imageBase, base, addr+uint64(len(out)), 1)
		if !ok {
			break
		}
		if b[0] == 0 {
			return string(out), true
		}
		out = append(out, b[0])
	}
	return string(out), len(out) > 0
}
