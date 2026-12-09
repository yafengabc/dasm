package analyzer

import (
	"bytes"
	"testing"
)

// TestSwapUnits pins the BE-8 word layout: an ARM instruction is stored
// byte-reversed inside its 4-byte word, so 0xe92d4830 reads as 30 48 2d e9.
func TestSwapUnits(t *testing.T) {
	in := []byte{0xe9, 0x2d, 0x48, 0x30, 0xe1, 0xa0, 0x40, 0x00}
	got := swapUnits(in, 4, 0x2016c)
	want := []byte{0x30, 0x48, 0x2d, 0xe9, 0x00, 0x40, 0xa0, 0xe1}
	if !bytes.Equal(got, want) {
		t.Fatalf("swapUnits = % x, want % x", got, want)
	}
	if !bytes.Equal(in, []byte{0xe9, 0x2d, 0x48, 0x30, 0xe1, 0xa0, 0x40, 0x00}) {
		t.Fatal("swapUnits modified the input buffer")
	}
}

// TestSwapUnitsMisaligned leaves a buffer alone when the address is not on a
// unit boundary; regrouping would misplace the byte pairs.
func TestSwapUnitsMisaligned(t *testing.T) {
	in := []byte{0x01, 0x02, 0x03, 0x04}
	if got := swapUnits(in, 4, 0x2016d); !bytes.Equal(got, in) {
		t.Fatalf("misaligned swap = % x, want unchanged", got)
	}
}
