// Package analyzer discovers functions in a loaded image and builds the
// structural model an AI agent needs to reason about it: basic blocks, a control
// flow graph per function, a call graph, cross references and strings.
package analyzer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/yafengabc/dasm/internal/arch"
	"github.com/yafengabc/dasm/internal/loader"
)

// Options controls analysis.
type Options struct {
	// NoHeuristics disables prologue/pointer-scan function discovery, leaving
	// only symbol and entry point seeds.
	NoHeuristics bool
	// MaxFunctions caps the number of discovered functions (0 = no limit).
	MaxFunctions int
	// FollowCalls is kept for source compatibility only; use NoFollowCalls.
	//
	// Deprecated: a false value is indistinguishable from "not set", and
	// following calls is the established default, so this flag could never
	// disable anything. NoFollowCalls has the zero value doing the right thing.
	FollowCalls bool
	// NoFollowCalls stops the descent from queueing called functions, so only
	// seeds and fall-through reachable code are analysed.
	NoFollowCalls bool
	// MaxInsns caps instructions decoded per function (0 = no limit).
	MaxInsns int
	// Strings inside this length range are reported.
	MinStringLen int
}

func (o Options) withDefaults() Options {
	if o.MinStringLen <= 0 {
		o.MinStringLen = 4
	}
	if o.MaxInsns <= 0 {
		o.MaxInsns = 10000
	}
	if o.MaxFunctions <= 0 {
		o.MaxFunctions = 20000
	}
	return o
}

// EdgeKind describes a CFG edge.
type EdgeKind string

// CFG edge kinds.
const (
	EdgeFall  EdgeKind = "fallthrough"
	EdgeTaken EdgeKind = "taken"
	EdgeCall  EdgeKind = "call"
	EdgeRet   EdgeKind = "return"
)

// Edge is a CFG edge between basic blocks.
type Edge struct {
	From uint64   `json:"from"`
	To   uint64   `json:"to"`
	Kind EdgeKind `json:"kind"`
	// Cond is set for conditional taken edges.
	Cond string `json:"cond,omitempty"`
	// External marks a call whose target is outside the analysed image.
	External bool `json:"external,omitempty"`
	// Name is the resolved symbol at To, when known.
	Name string `json:"name,omitempty"`
}

// Block is a basic block.
type Block struct {
	Start uint64      `json:"start"`
	End   uint64      `json:"end"`
	Insns []arch.Insn `json:"insns"`
}

// Function is one analysed function.
type Function struct {
	Addr   uint64  `json:"addr"`
	End    uint64  `json:"end"`
	Name   string  `json:"name"`
	Size   uint64  `json:"size"`
	Blocks []Block `json:"blocks"`
	Edges  []Edge  `json:"edges"`

	// Callees are function addresses (or external symbols) this function calls.
	Callees []Ref `json:"callees"`
	// Refs are data references discovered in this function.
	Refs []DataRef `json:"refs"`
	// Strings are string literals referenced by this function.
	Strings []StringRef `json:"strings"`

	// Source records why the function was discovered.
	Source string `json:"source"`
	// External marks a callee stub without instructions.
	External bool `json:"external,omitempty"`
	// Callers is filled in after the whole image has been analysed.
	Callers []uint64 `json:"callers,omitempty"`
}

// Ref is a reference to another function.
type Ref struct {
	Addr uint64 `json:"addr"`
	Name string `json:"name,omitempty"`
}

// DataRef is a code to data cross reference.
type DataRef struct {
	From uint64 `json:"from"`
	To   uint64 `json:"to"`
	Kind string `json:"kind"` // "data", "litpool", "string"
}

// StringRef links a string literal to a referencing instruction.
type StringRef struct {
	Addr uint64 `json:"addr"`
	From uint64 `json:"from"`
	Text string `json:"text"`
}

// Xref is a cross reference between code addresses.
type Xref struct {
	From uint64 `json:"from"`
	To   uint64 `json:"to"`
	Kind string `json:"kind"` // "call", "jump", "cond", "data", "string"
	Func uint64 `json:"function,omitempty"`
	Name string `json:"name,omitempty"`
}

// Result is the full analysis of an image.
type Result struct {
	Image     *loader.Image
	Entry     uint64
	Functions []*Function
	// FuncByAddr indexes functions by entry address.
	FuncByAddr map[uint64]*Function
	// CodeXrefs maps a target address to the references pointing at it.
	CodeXrefs map[uint64][]Xref
	// Strings discovered anywhere in the image.
	Strings []String
	// Warnings collects non-fatal analysis problems.
	Warnings []string

	opts     Options
	dec      arch.Decoder
	named    map[uint64]string
	seenData map[string]bool
}

// String is a string literal found in the image.
type String struct {
	Addr uint64 `json:"addr"`
	Text string `json:"text"`
	Enc  string `json:"enc"` // "ascii" or "utf16le"
	// Funcs lists functions that reference this string.
	Funcs []uint64 `json:"functions,omitempty"`
}

// Analyze loads and analyses path.
func Analyze(path string, isa arch.ISA, opts Options) (*Result, error) {
	return AnalyzeAt(path, isa, 0, opts)
}

// AnalyzeAt is Analyze with an explicit load address for raw blobs.
func AnalyzeAt(path string, isa arch.ISA, base uint64, opts Options) (*Result, error) {
	im, err := loader.LoadWithBase(path, isa, base)
	if err != nil {
		return nil, err
	}
	return AnalyzeImage(im, opts)
}

// AnalyzeImage analyses an already loaded image.
func AnalyzeImage(im *loader.Image, opts Options) (*Result, error) {
	opts = opts.withDefaults()
	dec, err := arch.For(im.Arch)
	if err != nil {
		return nil, err
	}
	// x/arch decoders read the byte stream as little endian. A big-endian ARM
	// image therefore decoded into plausible garbage; swap the instruction
	// units on the way in instead of silently reporting wrong mnemonics.
	if im.Endian == "big" {
		switch im.Arch {
		case arch.ARM32:
			dec = byteSwapDecoder{inner: dec, unit: 4}
		case arch.Thumb:
			dec = byteSwapDecoder{inner: dec, unit: 2}
		}
	}
	res := &Result{
		Image:      im,
		Entry:      im.Entry,
		FuncByAddr: map[uint64]*Function{},
		CodeXrefs:  map[uint64][]Xref{},
		named:      map[uint64]string{},
		seenData:   map[string]bool{},
		opts:       opts,
		dec:        dec,
	}
	if im.HasEntry {
		res.Entry = im.Entry
	}

	for _, s := range im.FunctionSymbols {
		if _, ok := res.named[s.Addr]; !ok {
			res.named[s.Addr] = s.Name
		}
	}
	// Normalise ARM/Thumb entry points: symbol addresses may carry the Thumb
	// bit, which must not be used as an instruction address. e_entry carries it
	// too for -mthumb binaries, so normalise it alongside the symbols;
	// otherwise the entry seeds 0x...ab while the main symbol seeds 0x...aa and
	// two overlapping functions appear. This covers arch.Thumb as well: once the
	// loader switches the ISA on a Thumb entry the symbols still carry bit0, so
	// gating on ARM32 alone left every Thumb symbol odd.
	if im.Arch == arch.ARM32 || im.Arch == arch.Thumb {
		for addr, name := range res.named {
			if addr&1 == 1 {
				delete(res.named, addr)
				res.named[addr&^1] = name
			}
		}
		if res.Entry&1 == 1 {
			res.Entry &^= 1
		}
	}

	res.discover()
	res.analyseFunctions()
	res.pruneNested()
	res.buildCallers()
	res.findStrings()
	res.collectXrefs()
	res.dedupeXrefs()
	return res, nil
}

// pruneNested drops heuristic seeds that turned out to sit inside another
// function. The classic case is a compiler emitted prologue after a stack check
// (`cmp rsp, 0x...; jbe ...; push rbp; mov rbp, rsp`): the prologue scan seeds
// that inner address, but recursive descent from the real entry already reached
// and decoded it as a basic block of the enclosing function.
func (r *Result) pruneNested() {
	kept := r.Functions[:0]
	remap := map[uint64]uint64{}
	for _, f := range r.Functions {
		if f.Source == "symbol" || f.Source == "entry" {
			kept = append(kept, f)
			continue
		}
		var owner *Function
		for _, g := range r.Functions {
			if g == f || g.Addr >= f.Addr || f.Addr >= g.End {
				continue
			}
			if owner == nil || g.Addr > owner.Addr {
				owner = g
			}
		}
		if owner == nil {
			kept = append(kept, f)
			continue
		}
		// A function cannot start inside another function's body: fold it into
		// the enclosing one so callers and xrefs keep resolving.
		delete(r.FuncByAddr, f.Addr)
		remap[f.Addr] = owner.Addr
	}
	if len(remap) == 0 {
		r.Functions = kept
		return
	}
	for old, newAddr := range remap {
		if name, ok := r.named[old]; ok {
			if _, exists := r.named[newAddr]; !exists {
				r.named[newAddr] = name
			}
			delete(r.named, old)
		}
		refs := r.CodeXrefs[old]
		if len(refs) == 0 {
			continue
		}
		for i := range refs {
			refs[i].To = newAddr
		}
		r.CodeXrefs[newAddr] = append(r.CodeXrefs[newAddr], refs...)
		delete(r.CodeXrefs, old)
	}
	for _, f := range kept {
		for i := range f.Callees {
			if to, ok := remap[f.Callees[i].Addr]; ok {
				f.Callees[i].Addr = to
			}
		}
		for i := range f.Edges {
			if to, ok := remap[f.Edges[i].To]; ok {
				f.Edges[i].To = to
			}
		}
	}
	r.Functions = kept
}

// dedupeXrefs removes duplicate references. The same instruction can be reached
// from several overlapping functions (shared tails, aliased entry points), which
// would otherwise repeat the same xref with a different owning function.
func (r *Result) dedupeXrefs() {
	for target, list := range r.CodeXrefs {
		if len(list) < 2 {
			continue
		}
		seen := make(map[string]bool, len(list))
		out := list[:0]
		for _, x := range list {
			key := str(x.From) + "/" + x.Kind
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, x)
		}
		r.CodeXrefs[target] = out
	}
}

// Strings returns the discovered strings sorted by address.
func (r *Result) SortedStrings() []String {
	out := append([]String(nil), r.Strings...)
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

// FunctionAt returns the function starting at addr.
func (r *Result) FunctionAt(addr uint64) *Function { return r.FuncByAddr[addr] }

// FunctionContaining returns the function whose body covers addr.
func (r *Result) FunctionContaining(addr uint64) *Function {
	var best *Function
	for _, f := range r.Functions {
		if addr >= f.Addr && addr < f.End {
			if best == nil || f.Addr > best.Addr {
				best = f
			}
		}
	}
	return best
}

// Name returns the symbol name at addr, if any.
func (r *Result) Name(addr uint64) (string, bool) {
	n, ok := r.named[addr]
	return n, ok
}

// NameOrEmpty returns the name at addr or "".
func (r *Result) NameOrEmpty(addr uint64) string {
	if n, ok := r.named[addr]; ok && n != "" {
		return n
	}
	if f, ok := r.FuncByAddr[addr]; ok {
		return f.Name
	}
	return ""
}

// Summary renders a compact textual overview.
func (r *Result) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", r.Image.Describe())
	fmt.Fprintf(&b, "entry: %s", arch.FormatAddr(r.Entry))
	if n := r.NameOrEmpty(r.Entry); n != "" {
		fmt.Fprintf(&b, " (%s)", n)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "functions: %d, strings: %d, xrefs: %d\n",
		len(r.Functions), len(r.Strings), r.countXrefs())
	return b.String()
}

func (r *Result) countXrefs() int {
	n := 0
	for _, list := range r.CodeXrefs {
		n += len(list)
	}
	return n
}

// SortFunctions sorts functions by address (analysis order is discovery order).
func (r *Result) SortFunctions() {
	sort.SliceStable(r.Functions, func(i, j int) bool { return r.Functions[i].Addr < r.Functions[j].Addr })
}
