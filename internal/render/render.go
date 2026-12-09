// Package render converts analysis results into the JSON-first wire format used
// by both the CLI and the MCP server.
//
// Every address is rendered as a `0x`-prefixed hex string so that a model can
// read, copy and compare addresses without worrying about integer width.
package render

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/yafengabc/dasm/internal/analyzer"
	"github.com/yafengabc/dasm/internal/arch"
	"github.com/yafengabc/dasm/internal/loader"
)

// hexAddr formats an address for JSON output.
func hexAddr(a uint64) string { return arch.FormatAddr(a) }

// Meta describes the analysed binary.
type Meta struct {
	Path      string    `json:"path"`
	Format    string    `json:"format"`
	Arch      string    `json:"arch"`
	Bits      int       `json:"bits"`
	OS        string    `json:"os,omitempty"`
	Endian    string    `json:"endian"`
	Entry     string    `json:"entry,omitempty"`
	EntryName string    `json:"entry_name,omitempty"`
	Functions int       `json:"function_count"`
	Strings   int       `json:"string_count"`
	Sections  []Section `json:"sections,omitempty"`
}

// Section is a rendered section.
type Section struct {
	Name   string `json:"name"`
	Addr   string `json:"addr"`
	Size   uint64 `json:"size"`
	Perm   string `json:"perm"`
	Zeroed bool   `json:"bss,omitempty"`
}

// NewMeta builds the metadata block for a result.
func NewMeta(r *analyzer.Result) Meta {
	im := r.Image
	m := Meta{
		Path:      im.Path,
		Format:    im.Format,
		Arch:      string(im.Arch),
		Bits:      im.Bits,
		OS:        im.OS,
		Endian:    im.Endian,
		Functions: len(r.Functions),
		Strings:   len(r.Strings),
	}
	if im.HasEntry {
		m.Entry = hexAddr(r.Entry)
		m.EntryName = r.NameOrEmpty(r.Entry)
	}
	for _, s := range im.Sections {
		if isMetadataSection(s.Name) {
			continue
		}
		m.Sections = append(m.Sections, Section{
			Name: s.Name, Addr: hexAddr(s.Addr), Size: s.Size, Perm: s.Perm.String(), Zeroed: s.Zeroed,
		})
	}
	return m
}

// isMetadataSection reports whether a section holds linker/debug bookkeeping
// rather than program data. It is dropped from rendered output to keep payloads
// small; `dasm info` still reports the full list.
func isMetadataSection(name string) bool {
	for _, p := range []string{".debug", ".zdebug", ".symtab", ".strtab", ".shstrtab", ".reloc", ".comment", ".note"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// NewMetaBrief is NewMeta without the section table: used by per-function and
// per-address payloads where the section map is not what the caller asked for.
func NewMetaBrief(r *analyzer.Result) Meta {
	m := NewMeta(r)
	m.Sections = nil
	return m
}

// FunctionSummary is a compact function listing entry.
type FunctionSummary struct {
	Addr    string   `json:"addr"`
	End     string   `json:"end"`
	Name    string   `json:"name,omitempty"`
	Size    uint64   `json:"size"`
	Blocks  int      `json:"block_count"`
	Insns   int      `json:"insn_count"`
	Callees []string `json:"callees,omitempty"`
	Callers []string `json:"callers,omitempty"`
	Source  string   `json:"source"`
}

// FunctionList is the list-functions payload.
type FunctionList struct {
	Meta      Meta              `json:"binary"`
	Count     int               `json:"count"`
	Truncated bool              `json:"truncated,omitempty"`
	Functions []FunctionSummary `json:"functions"`
}

// NewFunctionList builds the listing honouring a case-insensitive name filter
// and an item limit. Count always reports the number of matches.
func NewFunctionList(r *analyzer.Result, filter string, limit int) FunctionList {
	list := FunctionList{Meta: NewMeta(r), Functions: []FunctionSummary{}}
	needle := strings.ToLower(filter)
	for _, f := range r.Functions {
		if needle != "" && !strings.Contains(strings.ToLower(f.Name), needle) {
			continue
		}
		list.Count++
		if limit > 0 && len(list.Functions) >= limit {
			list.Truncated = true
			continue
		}
		list.Functions = append(list.Functions, NewFunctionSummary(f, r))
	}
	return list
}

// NewFunctionSummary renders one function header.
func NewFunctionSummary(f *analyzer.Function, r *analyzer.Result) FunctionSummary {
	fs := FunctionSummary{
		Addr:   hexAddr(f.Addr),
		End:    hexAddr(f.End),
		Name:   f.Name,
		Size:   f.Size,
		Blocks: len(f.Blocks),
		Source: f.Source,
	}
	for _, b := range f.Blocks {
		fs.Insns += len(b.Insns)
	}
	for _, c := range f.Callees {
		if c.Name != "" {
			fs.Callees = append(fs.Callees, hexAddr(c.Addr)+" "+c.Name)
		} else {
			fs.Callees = append(fs.Callees, hexAddr(c.Addr))
		}
	}
	for _, c := range f.Callers {
		fs.Callers = append(fs.Callers, hexAddr(c))
	}
	return fs
}

// Instruction is a rendered instruction.
type Instruction struct {
	Addr   string   `json:"addr"`
	Bytes  string   `json:"bytes"`
	Text   string   `json:"text"`
	Flow   string   `json:"flow,omitempty"`
	Target string   `json:"target,omitempty"`
	Refs   []string `json:"refs,omitempty"`
}

// NewInstruction renders a decoded instruction.
func NewInstruction(in arch.Insn) Instruction {
	out := Instruction{
		Addr:  hexAddr(in.Addr),
		Bytes: hex.EncodeToString(in.Bytes),
		Text:  in.Text,
	}
	if in.Flow != arch.FlowNext {
		out.Flow = string(in.Flow)
	}
	if in.HasTarget {
		out.Target = hexAddr(in.Target)
	}
	for _, ref := range in.Refs {
		out.Refs = append(out.Refs, hexAddr(ref.Addr))
	}
	return out
}

// Block is a rendered basic block.
type Block struct {
	Start string        `json:"start"`
	End   string        `json:"end"`
	Insns []Instruction `json:"instructions"`
}

// Edge is a rendered CFG edge.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to,omitempty"`
	Kind string `json:"kind"`
	Cond string `json:"cond,omitempty"`
	Name string `json:"name,omitempty"`
}

// DataRef is a rendered data reference.
type DataRef struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// StringRef is a rendered string reference.
type StringRef struct {
	From string `json:"from"`
	Addr string `json:"string_addr"`
	Text string `json:"text"`
}

// FunctionDetail is the `function` payload.
type FunctionDetail struct {
	Meta     Meta              `json:"binary"`
	Addr     string            `json:"addr"`
	End      string            `json:"end"`
	Name     string            `json:"name,omitempty"`
	Size     uint64            `json:"size"`
	Source   string            `json:"source"`
	Blocks   []Block           `json:"blocks"`
	Edges    []Edge            `json:"edges,omitempty"`
	Callees  []FunctionSummary `json:"callees,omitempty"`
	Callers  []string          `json:"callers,omitempty"`
	DataRefs []DataRef         `json:"data_refs,omitempty"`
	Strings  []StringRef       `json:"strings,omitempty"`
	Disasm   []Instruction     `json:"-"` // populated by text renderers
}

// NewFunctionDetail renders a function with its blocks and instructions.
func NewFunctionDetail(r *analyzer.Result, f *analyzer.Function) FunctionDetail {
	d := FunctionDetail{
		Meta:   NewMetaBrief(r),
		Addr:   hexAddr(f.Addr),
		End:    hexAddr(f.End),
		Name:   f.Name,
		Size:   f.Size,
		Source: f.Source,
	}
	for _, b := range f.Blocks {
		rb := Block{Start: hexAddr(b.Start), End: hexAddr(b.End)}
		for _, in := range b.Insns {
			rb.Insns = append(rb.Insns, NewInstruction(in))
		}
		d.Blocks = append(d.Blocks, rb)
	}
	for _, e := range f.Edges {
		re := Edge{From: hexAddr(e.From), Kind: string(e.Kind), Cond: e.Cond, Name: e.Name}
		if e.To != 0 {
			re.To = hexAddr(e.To)
		}
		d.Edges = append(d.Edges, re)
	}
	for _, c := range f.Callees {
		if cf := r.FunctionAt(c.Addr); cf != nil {
			d.Callees = append(d.Callees, NewFunctionSummary(cf, r))
			continue
		}
		d.Callees = append(d.Callees, FunctionSummary{Addr: hexAddr(c.Addr), Name: c.Name})
	}
	for _, c := range f.Callers {
		d.Callers = append(d.Callers, hexAddr(c))
	}
	for _, ref := range f.Refs {
		d.DataRefs = append(d.DataRefs, DataRef{From: hexAddr(ref.From), To: hexAddr(ref.To), Kind: ref.Kind})
	}
	for _, s := range f.Strings {
		d.Strings = append(d.Strings, StringRef{From: hexAddr(s.From), Addr: hexAddr(s.Addr), Text: s.Text})
	}
	return d
}

// Disasm is the `disasm` payload.
type Disasm struct {
	Meta         Meta          `json:"binary"`
	Start        string        `json:"start"`
	End          string        `json:"end"`
	Instructions []Instruction `json:"instructions"`
}

// NewDisasm renders a decoded instruction range.
func NewDisasm(r *analyzer.Result, start, end uint64, insns []arch.Insn) Disasm {
	d := Disasm{Meta: NewMetaBrief(r), Start: hexAddr(start), End: hexAddr(end)}
	for _, in := range insns {
		d.Instructions = append(d.Instructions, NewInstruction(in))
	}
	return d
}

// Info is the `info` payload.
type Info struct {
	Meta        Meta     `json:"binary"`
	Symbols     []Symbol `json:"symbols,omitempty"`
	SymbolCount int      `json:"symbol_count"`
	Summary     string   `json:"summary"`
}

// Symbol is a rendered symbol.
type Symbol struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	Size uint64 `json:"size,omitempty"`
	Kind string `json:"kind"`
	Bind string `json:"bind,omitempty"`
}

// NewInfo renders binary metadata plus a symbol sample.
func NewInfo(r *analyzer.Result, symbolLimit int) Info {
	im := r.Image
	info := Info{Meta: NewMeta(r), SymbolCount: len(im.Symbols)}
	if symbolLimit > 0 {
		for _, s := range im.Symbols {
			if len(info.Symbols) >= symbolLimit {
				break
			}
			info.Symbols = append(info.Symbols, Symbol{Name: s.Name, Addr: hexAddr(s.Addr), Size: s.Size, Kind: s.Kind, Bind: s.Bind})
		}
	}
	info.Summary = fmt.Sprintf("%s %s %d-bit %s, %d functions, %d strings",
		im.Format, im.Arch, im.Bits, im.OS, len(r.Functions), len(r.Strings))
	return info
}

// StringItem is a rendered string.
type StringItem struct {
	Addr  string   `json:"addr"`
	Text  string   `json:"text"`
	Len   int      `json:"length"`
	Enc   string   `json:"encoding"`
	Funcs []string `json:"functions,omitempty"`
}

// StringList is the `strings` payload.
type StringList struct {
	Meta      Meta         `json:"binary"`
	Count     int          `json:"count"`
	Truncated bool         `json:"truncated,omitempty"`
	Strings   []StringItem `json:"strings"`
}

// NewStringList renders strings, optionally filtered by a substring.
func NewStringList(r *analyzer.Result, filter string, limit int) StringList {
	out := StringList{Meta: NewMetaBrief(r)}
	for _, s := range r.SortedStrings() {
		if filter != "" && !strings.Contains(s.Text, filter) {
			continue
		}
		out.Count++
		if limit > 0 && len(out.Strings) >= limit {
			out.Truncated = true
			continue
		}
		item := StringItem{Addr: hexAddr(s.Addr), Text: snippet(s.Text, filter, maxSnippetLen), Enc: s.Enc}
		item.Len = len(s.Text)
		for _, f := range s.Funcs {
			item.Funcs = append(item.Funcs, hexAddr(f))
		}
		out.Strings = append(out.Strings, item)
	}
	return out
}

// XrefItem is a rendered cross reference.
type XrefItem struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
	Func string `json:"function,omitempty"`
}

// XrefList is the `xrefs` payload.
type XrefList struct {
	Meta      Meta       `json:"binary"`
	Count     int        `json:"count"`
	Truncated bool       `json:"truncated,omitempty"`
	Xrefs     []XrefItem `json:"xrefs"`
}

// NewXrefs renders the cross references touching addr. With incoming=true the
// refs pointing at addr are returned, otherwise the refs issued by addr.
func NewXrefs(r *analyzer.Result, addr uint64, incoming bool, limit int) XrefList {
	out := XrefList{Meta: NewMetaBrief(r)}
	add := func(x analyzer.Xref) {
		out.Count++
		if limit > 0 && len(out.Xrefs) >= limit {
			out.Truncated = true
			return
		}
		item := XrefItem{From: hexAddr(x.From), To: hexAddr(x.To), Kind: x.Kind}
		if x.Func != 0 {
			item.Func = hexAddr(x.Func)
		}
		out.Xrefs = append(out.Xrefs, item)
	}
	if incoming {
		for _, x := range r.CodeXrefs[addr] {
			add(x)
		}
		return out
	}
	// Outgoing refs: when addr names a function, report every reference issued by
	// that function's instructions, which is what a caller usually means. A
	// plain instruction address falls back to an exact source match.
	owner := addr
	byFunc := false
	if f := r.FunctionAt(addr); f != nil {
		owner, byFunc = f.Addr, true
	}
	for _, list := range r.CodeXrefs {
		for _, x := range list {
			if x.From == addr || (byFunc && x.Func == owner) {
				add(x)
			}
		}
	}
	sort.SliceStable(out.Xrefs, func(i, j int) bool {
		if out.Xrefs[i].From != out.Xrefs[j].From {
			return lessHex(out.Xrefs[i].From, out.Xrefs[j].From)
		}
		return lessHex(out.Xrefs[i].To, out.Xrefs[j].To)
	})
	return out
}

// lessHex compares two "0x"-prefixed hex strings numerically.
func lessHex(a, b string) bool {
	pa, errA := strconv.ParseUint(strings.TrimPrefix(a, "0x"), 16, 64)
	pb, errB := strconv.ParseUint(strings.TrimPrefix(b, "0x"), 16, 64)
	if errA != nil || errB != nil {
		return a < b
	}
	return pa < pb
}

// SearchHit is a rendered search result.
type SearchHit struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	Addr string `json:"addr"`
	Text string `json:"text,omitempty"`
}

// SearchResult is the `search` payload.
type SearchResult struct {
	Meta      Meta        `json:"binary"`
	Query     string      `json:"query"`
	Count     int         `json:"count"`
	Truncated bool        `json:"truncated,omitempty"`
	Hits      []SearchHit `json:"hits"`
}

// snippet trims long string blobs around the matched query. Packed rodata runs
// can be tens of kilobytes; returning them verbatim wastes context.
func snippet(text, query string, maxLen int) string {
	if len(text) <= maxLen {
		return text
	}
	start := 0
	if query != "" {
		if i := strings.Index(strings.ToLower(text), strings.ToLower(query)); i >= 0 {
			start = i - (maxLen-len(query))/2
			if start < 0 {
				start = 0
			}
		}
	}
	if start+maxLen > len(text) {
		start = len(text) - maxLen
	}
	if start < 0 {
		start = 0
	}
	out := text[start : start+maxLen]
	if start > 0 {
		out = "..." + out
	}
	if start+maxLen < len(text) {
		out += "..."
	}
	return out
}

// maxSnippetLen is the longest string body included in a search hit or listing.
const maxSnippetLen = 160

// Search looks for query in function names, symbol names and strings.
func Search(r *analyzer.Result, query string, limit int) SearchResult {
	out := SearchResult{Meta: NewMetaBrief(r), Query: query}
	q := strings.ToLower(query)
	seen := map[string]bool{}
	add := func(h SearchHit) {
		key := h.Kind + "/" + h.Addr
		if seen[key] {
			return
		}
		seen[key] = true
		out.Count++
		if limit > 0 && len(out.Hits) >= limit {
			out.Truncated = true
			return
		}
		out.Hits = append(out.Hits, h)
	}
	for _, f := range r.Functions {
		if f.Name != "" && strings.Contains(strings.ToLower(f.Name), q) {
			add(SearchHit{Kind: "function", Name: f.Name, Addr: hexAddr(f.Addr)})
		}
	}
	for _, s := range r.SortedStrings() {
		if strings.Contains(strings.ToLower(s.Text), q) {
			add(SearchHit{Kind: "string", Addr: hexAddr(s.Addr), Text: snippet(s.Text, query, maxSnippetLen)})
		}
	}
	return out
}

// CallGraphNode is one node of the rendered call graph.
type CallGraphNode struct {
	Addr        string   `json:"addr"`
	Name        string   `json:"name,omitempty"`
	Callees     []string `json:"callees,omitempty"`
	Callers     []string `json:"callers,omitempty"`
	CallerCount int      `json:"caller_count,omitempty"`
}

// maxGraphCallers caps the caller list per node: hub functions such as
// runtime.morestack_noctxt are called from thousands of places and would
// otherwise dominate the payload.
const maxGraphCallers = 12

// CallGraph is the `call-graph` payload. Count is the number of nodes the walk
// reached; Nodes holds at most `limit` of them.
type CallGraph struct {
	Meta      Meta            `json:"binary"`
	Root      string          `json:"root,omitempty"`
	Depth     int             `json:"depth"`
	Count     int             `json:"count"`
	Truncated bool            `json:"truncated,omitempty"`
	Nodes     []CallGraphNode `json:"nodes"`
}

// NewCallGraph renders the call graph reachable from root (root==0 means all
// functions). depth limits how far the traversal follows callees (0 = unlimited).
func NewCallGraph(r *analyzer.Result, root uint64, depth, limit int) CallGraph {
	out := CallGraph{Meta: NewMetaBrief(r), Depth: depth}
	visited := map[uint64]bool{}
	var walk func(addr uint64, level int)
	walk = func(addr uint64, level int) {
		if visited[addr] {
			return
		}
		f := r.FunctionAt(addr)
		if f == nil {
			return
		}
		visited[addr] = true
		node := CallGraphNode{Addr: hexAddr(f.Addr), Name: f.Name}
		for _, c := range f.Callees {
			if c.Name != "" {
				node.Callees = append(node.Callees, hexAddr(c.Addr)+" "+c.Name)
			} else {
				node.Callees = append(node.Callees, hexAddr(c.Addr))
			}
		}
		for _, c := range f.Callers {
			node.Callers = append(node.Callers, hexAddr(c))
		}
		if len(node.Callers) > maxGraphCallers {
			node.CallerCount = len(node.Callers)
			node.Callers = append(node.Callers[:maxGraphCallers], fmt.Sprintf("... +%d more", node.CallerCount-maxGraphCallers))
		}
		if limit <= 0 || len(out.Nodes) < limit {
			out.Nodes = append(out.Nodes, node)
		}
		if depth > 0 && level >= depth {
			return
		}
		for _, c := range f.Callees {
			walk(c.Addr, level+1)
		}
	}
	if root != 0 {
		out.Root = hexAddr(root)
		walk(root, 0)
	} else {
		for _, f := range r.Functions {
			walk(f.Addr, 0)
		}
	}
	out.Count = len(visited)
	out.Truncated = len(out.Nodes) < out.Count
	return out
}

// Marshal renders any payload as indented JSON.
func Marshal(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

// Text renders an instruction line: "0x1000  55  push rbp".
func Text(in arch.Insn, bytesWidth int) string {
	b := hex.EncodeToString(in.Bytes)
	if len(b) > bytesWidth {
		b = b[:bytesWidth]
	}
	return fmt.Sprintf("%-14s %-*s %s", hexAddr(in.Addr), bytesWidth, b, in.Text)
}

// TextFunction disassembles a function to a readable text form.
func TextFunction(r *analyzer.Result, f *analyzer.Function) string {
	var b strings.Builder
	name := f.Name
	if name == "" {
		name = "<unnamed>"
	}
	fmt.Fprintf(&b, "function %s at %s (%d bytes, %d blocks)\n", name, hexAddr(f.Addr), f.Size, len(f.Blocks))
	for _, blk := range f.Blocks {
		fmt.Fprintf(&b, "\n  block %s..%s\n", hexAddr(blk.Start), hexAddr(blk.End))
		for _, in := range blk.Insns {
			b.WriteString("    ")
			b.WriteString(Text(in, 16))
			b.WriteByte('\n')
		}
	}
	if len(f.Callees) > 0 {
		b.WriteString("\n  callees:")
		for _, c := range f.Callees {
			if c.Name != "" {
				b.WriteString(" " + hexAddr(c.Addr) + "(" + c.Name + ")")
			} else {
				b.WriteString(" " + hexAddr(c.Addr))
			}
		}
		b.WriteByte('\n')
	}
	if len(f.Strings) > 0 {
		b.WriteString("\n  strings:\n")
		for _, s := range f.Strings {
			fmt.Fprintf(&b, "    %s %q\n", hexAddr(s.Addr), truncate(s.Text, 100))
		}
	}
	return b.String()
}

// TextInfo renders binary metadata.
func TextInfo(r *analyzer.Result) string {
	im := r.Image
	var b strings.Builder
	fmt.Fprintf(&b, "file:    %s\n", im.Path)
	fmt.Fprintf(&b, "format:  %s (%s, %d-bit, %s)\n", im.Format, im.Arch, im.Bits, im.Endian)
	if im.OS != "" {
		fmt.Fprintf(&b, "os:      %s\n", im.OS)
	}
	if im.HasEntry {
		if n := r.NameOrEmpty(r.Entry); n != "" {
			fmt.Fprintf(&b, "entry:   %s (%s)\n", hexAddr(r.Entry), n)
		} else {
			fmt.Fprintf(&b, "entry:   %s\n", hexAddr(r.Entry))
		}
	}
	fmt.Fprintf(&b, "base:    %s\n", hexAddr(im.BaseAddr))
	fmt.Fprintf(&b, "counts:  %d functions, %d symbols, %d strings\n",
		len(r.Functions), len(im.Symbols), len(r.Strings))
	b.WriteString("sections:\n")
	for _, s := range im.Sections {
		fmt.Fprintf(&b, "  %-20s %s %8d %s\n", s.Name, hexAddr(s.Addr), s.Size, s.Perm)
	}
	return b.String()
}

// TextFunctionList renders a function listing, including the effect of the
// filter and limit that produced it.
func TextFunctionList(list FunctionList) string {
	var b strings.Builder
	for _, f := range list.Functions {
		name := f.Name
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(&b, "%s %6d %s\n", f.Addr, f.Size, name)
	}
	if list.Truncated {
		fmt.Fprintf(&b, "... (%d functions, showing %d)\n", list.Count, len(list.Functions))
	}
	return b.String()
}

// TextCallGraph renders the call graph, marking truncation explicitly.
func TextCallGraph(g CallGraph) string {
	var b strings.Builder
	for _, n := range g.Nodes {
		name := n.Name
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(&b, "%s %s\n", n.Addr, name)
		for _, c := range n.Callees {
			fmt.Fprintf(&b, "             -> %s\n", c)
		}
	}
	if g.Truncated {
		fmt.Fprintf(&b, "... (%d nodes, showing %d)\n", g.Count, len(g.Nodes))
	}
	return b.String()
}

// TextXrefs renders a cross reference list.
func TextXrefs(list XrefList) string {
	var b strings.Builder
	for _, x := range list.Xrefs {
		fmt.Fprintf(&b, "%-8s %s -> %s %s\n", x.Kind, x.From, x.To, x.Func)
	}
	if list.Truncated {
		fmt.Fprintf(&b, "... (%d xrefs, showing %d)\n", list.Count, len(list.Xrefs))
	}
	return b.String()
}

// TextStringList renders strings with their encoding.
func TextStringList(list StringList) string {
	var b strings.Builder
	for _, s := range list.Strings {
		fmt.Fprintf(&b, "%-12s %-8s %q\n", s.Addr, s.Enc, s.Text)
	}
	if list.Truncated {
		fmt.Fprintf(&b, "... (%d strings, showing %d)\n", list.Count, len(list.Strings))
	}
	return b.String()
}

// TextSearch renders search hits.
func TextSearch(r SearchResult) string {
	var b strings.Builder
	for _, h := range r.Hits {
		fmt.Fprintf(&b, "%-9s %-12s %s %s\n", h.Kind, h.Addr, h.Name, h.Text)
	}
	if r.Truncated {
		fmt.Fprintf(&b, "... (%d hits, showing %d)\n", r.Count, len(r.Hits))
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// DescribeSections is a helper used by tests.
func DescribeSections(secs []loader.Section) string {
	var parts []string
	for _, s := range secs {
		parts = append(parts, s.Name+":"+s.Perm.String())
	}
	return strings.Join(parts, ",")
}
