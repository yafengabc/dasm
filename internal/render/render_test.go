package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yafengabc/dasm/internal/analyzer"
	"github.com/yafengabc/dasm/internal/arch"
	"github.com/yafengabc/dasm/internal/loader"
)

// fakeResult builds a small in-memory analysis result.
func fakeResult() *analyzer.Result {
	im := &loader.Image{
		Path:     "sample.bin",
		Format:   "raw",
		Arch:     arch.X86_64,
		Endian:   "little",
		Bits:     64,
		OS:       "linux",
		Entry:    0x1000,
		HasEntry: true,
		BaseAddr: 0x1000,
		Sections: []loader.Section{
			{Name: ".text", Addr: 0x1000, Size: 0x40, Perm: loader.Perm{Read: true, Execute: true}},
			{Name: ".rodata", Addr: 0x2000, Size: 0x40, Perm: loader.Perm{Read: true}},
		},
	}
	callee := &analyzer.Function{
		Addr: 0x1010, End: 0x1014, Name: "callee", Size: 4, Source: "symbol",
		Blocks: []analyzer.Block{{
			Start: 0x1010, End: 0x1014,
			Insns: []arch.Insn{{Addr: 0x1010, Len: 1, Bytes: []byte{0xc3}, ISA: arch.X86_64, Op: "ret", Text: "ret", Flow: arch.FlowRet}},
		}},
	}
	main := &analyzer.Function{
		Addr: 0x1000, End: 0x1006, Name: "main", Size: 6, Source: "entry",
		Blocks: []analyzer.Block{{
			Start: 0x1000, End: 0x1006,
			Insns: []arch.Insn{
				{Addr: 0x1000, Len: 5, Bytes: []byte{0xe8, 0x0b, 0, 0, 0}, ISA: arch.X86_64, Op: "call", Text: "call 0x1010", Flow: arch.FlowCall, Target: 0x1010, HasTarget: true},
				{Addr: 0x1005, Len: 1, Bytes: []byte{0xc3}, ISA: arch.X86_64, Op: "ret", Text: "ret", Flow: arch.FlowRet},
			},
		}},
		Edges:   []analyzer.Edge{{From: 0x1000, To: 0x1010, Kind: analyzer.EdgeCall}},
		Callees: []analyzer.Ref{{Addr: 0x1010, Name: "callee"}},
		Refs:    []analyzer.DataRef{{From: 0x1000, To: 0x2004, Kind: "data"}},
		Strings: []analyzer.StringRef{{Addr: 0x2000, From: 0x1000, Text: "hello world"}},
	}
	callee.Callers = []uint64{0x1000}
	return &analyzer.Result{
		Image:      im,
		Entry:      0x1000,
		Functions:  []*analyzer.Function{main, callee},
		FuncByAddr: map[uint64]*analyzer.Function{0x1000: main, 0x1010: callee},
		CodeXrefs: map[uint64][]analyzer.Xref{
			0x1010: {{From: 0x1000, To: 0x1010, Kind: "call", Func: 0x1000}},
			0x2004: {{From: 0x1000, To: 0x2004, Kind: "data", Func: 0x1000}},
		},
		Strings: []analyzer.String{
			{Addr: 0x2000, Text: "hello world", Enc: "ascii", Funcs: []uint64{0x1000}},
		},
	}
}

func TestMetaAddressesAreHexStrings(t *testing.T) {
	r := fakeResult()
	m := NewMeta(r)
	if m.Entry != "0x1000" {
		t.Errorf("entry = %q", m.Entry)
	}
	if m.EntryName != "main" {
		t.Errorf("entry name = %q", m.EntryName)
	}
	if m.Functions != 2 || m.Strings != 1 {
		t.Errorf("counts = %d/%d", m.Functions, m.Strings)
	}
	if len(m.Sections) != 2 || m.Sections[0].Perm != "r-x" {
		t.Errorf("sections = %+v", m.Sections)
	}
}

func TestMetadataSectionsAreHidden(t *testing.T) {
	r := fakeResult()
	r.Image.Sections = append(r.Image.Sections, loader.Section{Name: ".zdebug_info", Addr: 0x3000, Size: 16})
	if m := NewMeta(r); len(m.Sections) != 2 {
		t.Errorf("debug section leaked into output: %+v", m.Sections)
	}
}

func TestFunctionDetail(t *testing.T) {
	r := fakeResult()
	d := NewFunctionDetail(r, r.Functions[0])
	if d.Addr != "0x1000" || d.Name != "main" || d.Size != 6 {
		t.Fatalf("detail = %+v", d)
	}
	if len(d.Blocks) != 1 || len(d.Blocks[0].Insns) != 2 {
		t.Fatalf("blocks = %+v", d.Blocks)
	}
	call := d.Blocks[0].Insns[0]
	if call.Flow != string(arch.FlowCall) || call.Target != "0x1010" {
		t.Errorf("call insn = %+v", call)
	}
	if call.Bytes != "e80b000000" {
		t.Errorf("bytes = %q", call.Bytes)
	}
	if len(d.Callees) != 1 || d.Callees[0].Name != "callee" {
		t.Errorf("callees = %+v", d.Callees)
	}
	if len(d.Strings) != 1 || d.Strings[0].Text != "hello world" {
		t.Errorf("strings = %+v", d.Strings)
	}
	if len(d.DataRefs) != 1 || d.DataRefs[0].To != "0x2004" {
		t.Errorf("refs = %+v", d.DataRefs)
	}
	if _, err := json.Marshal(d); err != nil {
		t.Fatalf("marshal: %v", err)
	}
}

func TestFunctionListLimit(t *testing.T) {
	r := fakeResult()
	list := NewFunctionList(r, "", 0)
	if list.Count != 2 || list.Functions[0].Addr != "0x1000" {
		t.Errorf("list = %+v", list)
	}
	if list.Functions[0].Insns != 2 || list.Functions[0].Blocks != 1 {
		t.Errorf("summary counts = %+v", list.Functions[0])
	}

	// A limit keeps Count at the full number of matches and marks the list.
	one := NewFunctionList(r, "", 1)
	if one.Count != 2 || len(one.Functions) != 1 || !one.Truncated {
		t.Errorf("limit: count=%d len=%d truncated=%v", one.Count, len(one.Functions), one.Truncated)
	}

	// The filter is a case-insensitive substring match.
	if got := NewFunctionList(r, "MAIN", 0); got.Count != 1 || got.Functions[0].Name != "main" {
		t.Errorf("filter: %+v", got)
	}
	if got := NewFunctionList(r, "nothing-matches", 0); got.Count != 0 || len(got.Functions) != 0 {
		t.Errorf("empty filter result: %+v", got)
	}
}

func TestStringListFilter(t *testing.T) {
	r := fakeResult()
	all := NewStringList(r, "", 0)
	if all.Count != 1 {
		t.Errorf("count = %d", all.Count)
	}
	if got := NewStringList(r, "hello", 0); got.Count != 1 {
		t.Errorf("filter match = %d", got.Count)
	}
	if got := NewStringList(r, "absent", 0); got.Count != 0 {
		t.Errorf("filter miss = %d", got.Count)
	}
}

func TestXrefsIncomingAndOutgoing(t *testing.T) {
	r := fakeResult()
	in := NewXrefs(r, 0x1010, true, 0)
	if in.Count != 1 || in.Xrefs[0].Kind != "call" || in.Xrefs[0].From != "0x1000" {
		t.Errorf("incoming = %+v", in)
	}
	out := NewXrefs(r, 0x1000, false, 0)
	if out.Count != 2 {
		t.Errorf("outgoing = %+v", out)
	}
}

func TestSearch(t *testing.T) {
	r := fakeResult()
	res := Search(r, "hello", 0)
	if res.Count != 1 || res.Hits[0].Kind != "string" {
		t.Errorf("string search = %+v", res)
	}
	res = Search(r, "MAIN", 0)
	if res.Count != 1 || res.Hits[0].Kind != "function" {
		t.Errorf("function search = %+v", res)
	}
	limited := Search(r, "e", 1)
	if !limited.Truncated {
		t.Errorf("expected truncation: %+v", limited)
	}
}

func TestCallGraph(t *testing.T) {
	r := fakeResult()
	g := NewCallGraph(r, 0x1000, 1, 0)
	if g.Root != "0x1000" || g.Count != 2 {
		t.Fatalf("graph = %+v", g)
	}
	if len(g.Nodes[0].Callees) != 1 {
		t.Errorf("callees = %+v", g.Nodes[0].Callees)
	}
	limited := NewCallGraph(r, 0x1000, 0, 1)
	// Count is the number of nodes the walk reached; the list itself is capped.
	if limited.Count != 2 || len(limited.Nodes) != 1 || !limited.Truncated {
		t.Errorf("limit ignored: count=%d nodes=%d truncated=%v",
			limited.Count, len(limited.Nodes), limited.Truncated)
	}
}

func TestDisasmRender(t *testing.T) {
	r := fakeResult()
	insns := r.Functions[0].Blocks[0].Insns
	d := NewDisasm(r, 0x1000, 0x1006, insns)
	if len(d.Instructions) != 2 || d.End != "0x1006" {
		t.Fatalf("disasm = %+v", d)
	}
	if d.Instructions[1].Flow != string(arch.FlowRet) {
		t.Errorf("ret flow = %q", d.Instructions[1].Flow)
	}
}

func TestTextRenderers(t *testing.T) {
	r := fakeResult()
	info := TextInfo(r)
	for _, want := range []string{"sample.bin", "raw", "x86_64", "0x1000"} {
		if !strings.Contains(info, want) {
			t.Errorf("TextInfo missing %q:\n%s", want, info)
		}
	}
	fn := TextFunction(r, r.Functions[0])
	for _, want := range []string{"main", "0x1000", "call 0x1010", "hello world"} {
		if !strings.Contains(fn, want) {
			t.Errorf("TextFunction missing %q:\n%s", want, fn)
		}
	}
	if s := TextFunctionList(NewFunctionList(r, "", 0)); !strings.Contains(s, "main") {
		t.Errorf("TextFunctionList = %q", s)
	}
	// Text output must reflect the same filter/limit as the JSON payload.
	if s := TextFunctionList(NewFunctionList(r, "", 1)); !strings.Contains(s, "showing 1") {
		t.Errorf("truncated TextFunctionList = %q", s)
	}
	line := Text(r.Functions[0].Blocks[0].Insns[0], 16)
	if !strings.HasPrefix(line, "0x1000 ") || !strings.Contains(line, "call 0x1010") {
		t.Errorf("Text = %q", line)
	}
}

func TestNewInfoSymbolLimit(t *testing.T) {
	r := fakeResult()
	r.Image.Symbols = []loader.Symbol{{Name: "a", Addr: 0x1000, Kind: "func"}, {Name: "b", Addr: 0x1010, Kind: "func"}}
	info := NewInfo(r, 1)
	if info.SymbolCount != 2 || len(info.Symbols) != 1 {
		t.Errorf("info = %+v", info)
	}
	if info.Symbols[0].Addr != "0x1000" {
		t.Errorf("symbol addr = %q", info.Symbols[0].Addr)
	}
	if !strings.Contains(info.Summary, "2 functions") {
		t.Errorf("summary = %q", info.Summary)
	}
}

func TestSnippetTrimsLongStrings(t *testing.T) {
	short := snippet("hello", "hello", 16)
	if short != "hello" {
		t.Errorf("short string changed: %q", short)
	}
	long := strings.Repeat("a", 500) + "NEEDLE" + strings.Repeat("b", 500)
	got := snippet(long, "NEEDLE", maxSnippetLen)
	if len(got) > maxSnippetLen+6 {
		t.Errorf("snippet too long: %d", len(got))
	}
	if !strings.Contains(got, "NEEDLE") {
		t.Errorf("snippet lost the match: %q", got)
	}
	if !strings.HasPrefix(got, "...") || !strings.HasSuffix(got, "...") {
		t.Errorf("snippet not marked as clipped: %q", got)
	}
}

func TestCallGraphCapsCallers(t *testing.T) {
	r := fakeResult()
	hub := r.Functions[1]
	hub.Callers = nil
	for i := 0; i < maxGraphCallers+5; i++ {
		hub.Callers = append(hub.Callers, 0x5000+uint64(i)*4)
	}
	g := NewCallGraph(r, 0x1000, 0, 0)
	var node *CallGraphNode
	for i := range g.Nodes {
		if g.Nodes[i].Addr == "0x1010" {
			node = &g.Nodes[i]
		}
	}
	if node == nil {
		t.Fatalf("callee node missing: %+v", g.Nodes)
	}
	if node.CallerCount != maxGraphCallers+5 {
		t.Errorf("caller_count = %d", node.CallerCount)
	}
	if len(node.Callers) != maxGraphCallers+1 {
		t.Errorf("callers = %d, want %d", len(node.Callers), maxGraphCallers+1)
	}
	if !strings.Contains(node.Callers[len(node.Callers)-1], "more") {
		t.Errorf("missing truncation marker: %v", node.Callers)
	}
}

func TestXrefsOutgoingByFunction(t *testing.T) {
	r := fakeResult()
	// Asking for the refs of a function reports every instruction it owns.
	out := NewXrefs(r, 0x1000, false, 0)
	if out.Count != 2 {
		t.Fatalf("count = %d, want 2: %+v", out.Count, out.Xrefs)
	}
	if out.Xrefs[0].From != "0x1000" || out.Xrefs[0].To != "0x1010" {
		t.Errorf("first xref = %+v", out.Xrefs[0])
	}
	// A single instruction address only reports that instruction.
	single := NewXrefs(r, 0x1005, false, 0)
	if single.Count != 0 {
		t.Errorf("instruction xrefs = %+v", single.Xrefs)
	}
}

func TestStringListLengthAndClip(t *testing.T) {
	r := fakeResult()
	r.Strings[0].Text = strings.Repeat("x", 400)
	items := NewStringList(r, "", 0)
	if items.Strings[0].Len != 400 {
		t.Errorf("length = %d", items.Strings[0].Len)
	}
	if len(items.Strings[0].Text) > maxSnippetLen+6 {
		t.Errorf("text not clipped: %d", len(items.Strings[0].Text))
	}
}

func TestSpanAddr(t *testing.T) {
	if got := hexAddr(0x1000); got != "0x1000" {
		t.Errorf("hexAddr = %q", got)
	}
}
