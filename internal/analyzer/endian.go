package analyzer

import "github.com/yafengabc/dasm/internal/arch"

// byteSwapDecoder adapts a little-endian only decoder (x/arch armasm and
// arm64asm read the byte stream as little endian) to a big-endian image.
//
// BE-8 ARM stores an instruction byte-reversed inside each word, so feeding the
// file bytes straight to armasm produced plausible but wrong instructions
// (`sub.cc r2, r8, r9 ror #27` for a push). Rewriting each unit into the order
// the decoder expects fixes the text; Insn.Bytes is then restored to the file's
// own byte order so the output still matches objdump.
type byteSwapDecoder struct {
	inner arch.Decoder
	unit  int
}

func (d byteSwapDecoder) ISA() arch.ISA { return d.inner.ISA() }

func (d byteSwapDecoder) Decode(buf []byte, addr uint64) (arch.Insn, error) {
	ins, err := d.inner.Decode(swapUnits(buf, d.unit, addr), addr)
	if err == nil && ins.Len > 0 && ins.Len <= len(buf) {
		ins.Bytes = buf[:ins.Len]
	}
	return ins, err
}

// swapUnits reverses each unit-sized group inside buf. Units are aligned to the
// image address, not to the slice start, so a decode that begins mid-word (a
// short tail) still groups correctly.
func swapUnits(buf []byte, unit int, addr uint64) []byte {
	if unit < 2 || len(buf) < unit || addr&uint64(unit-1) != 0 {
		return buf
	}
	out := make([]byte, len(buf))
	for i := 0; i+unit <= len(buf); i += unit {
		for j := 0; j < unit; j++ {
			out[i+j] = buf[i+unit-1-j]
		}
	}
	copy(out[(len(buf)/unit)*unit:], buf[(len(buf)/unit)*unit:])
	return out
}
