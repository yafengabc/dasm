package mcpserver

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tinyagent/dasm/internal/analyzer"
	"github.com/tinyagent/dasm/internal/arch"
	"github.com/tinyagent/dasm/internal/render"
)

// toolDef is one entry of tools/list.
type toolDef struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	InputSchema toolSchema `json:"inputSchema"`
	// call executes the tool; it returns the text payload or an error.
	call func(s *Server, args json.RawMessage) (string, error)
}

// toolSchema is a JSON Schema object.
type toolSchema struct {
	Type       string             `json:"type"`
	Properties map[string]propDef `json:"properties"`
	Required   []string           `json:"required,omitempty"`
	// AdditionalProperties is disabled so that typos surface as errors.
	AdditionalProperties bool `json:"additionalProperties"`
}

type propDef struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	Default     any    `json:"default,omitempty"`
}

func strProp(desc string) propDef { return propDef{Type: "string", Description: desc} }
func intProp(desc string, d int) propDef {
	return propDef{Type: "integer", Description: desc, Default: d}
}
func boolProp(desc string, d bool) propDef {
	return propDef{Type: "boolean", Description: desc, Default: d}
}

var (
	propPath   = strProp("path to the binary to analyse (ELF, PE, Mach-O or raw)")
	propArch   = strProp("force the architecture: x86_16, x86_32, x86_64, arm32, thumb, arm64, riscv32, riscv64")
	propBase   = strProp("load address for raw binaries, e.g. 0x1000 (default 0x1000)")
	propAddr   = strProp("address (0x..., decimal) or symbol name such as main.main")
	propFind   = strProp("only report functions whose name contains this substring")
	propStrQ   = strProp("only report strings containing this substring")
	propFormat = strProp("output format: json (default) or text")

	propLimit  = intProp("maximum number of items to return", 200)
	propCount  = intProp("number of instructions to decode", 64)
	propEnd    = strProp("stop disassembling at this address (exclusive)")
	propDepth  = intProp("how deep to follow callees (0 = unlimited)", 1)
	propRoot   = strProp("call graph root address or symbol (omit for all functions)")
	propQuery  = strProp("case insensitive substring to look for in function names and strings")
	propMinStr = intProp("minimum string length to report", 4)
	propFrom   = boolProp("xrefs: list references issued by the address instead of references to it", false)
	propNoHeur = boolProp("only use symbols and the entry point as function seeds", false)
)

func pathSchema(extra map[string]propDef, required ...string) toolSchema {
	props := map[string]propDef{"path": propPath}
	for k, v := range extra {
		props[k] = v
	}
	if len(required) == 0 {
		required = []string{"path"}
	}
	return toolSchema{Type: "object", Properties: props, Required: required}
}

// tools is the tool registry.
var tools = []*toolDef{
	{
		Name:        "dasm_info",
		Description: "Binary overview: container format, architecture, entry point, sections, function/string counts and a symbol sample. Start here.",
		InputSchema: pathSchema(map[string]propDef{
			"limit":  propLimit,
			"format": propFormat,
		}),
		call: toolInfo,
	},
	{
		Name:        "dasm_list_functions",
		Description: "List discovered functions with address, size, block count, callees and callers. Use filter to narrow a large binary.",
		InputSchema: pathSchema(map[string]propDef{
			"filter": propFind,
			"limit":  propLimit,
			"format": propFormat,
		}),
		call: toolListFunctions,
	},
	{
		Name:        "dasm_function",
		Description: "One function in full: basic blocks with decoded instructions, CFG edges, callees, callers, data references and referenced strings.",
		InputSchema: pathSchema(map[string]propDef{
			"addr":   propAddr,
			"format": propFormat,
		}, "path", "addr"),
		call: toolFunction,
	},
	{
		Name:        "dasm_disasm",
		Description: "Decode instructions from an address or symbol, up to count instructions or an end address.",
		InputSchema: pathSchema(map[string]propDef{
			"addr":   propAddr,
			"count":  propCount,
			"end":    propEnd,
			"format": propFormat,
		}, "path", "addr"),
		call: toolDisasm,
	},
	{
		Name:        "dasm_xrefs",
		Description: "Cross references: who references this address (default), or which addresses this instruction/function references (from=true).",
		InputSchema: pathSchema(map[string]propDef{
			"addr":   propAddr,
			"from":   propFrom,
			"limit":  propLimit,
			"format": propFormat,
		}, "path", "addr"),
		call: toolXrefs,
	},
	{
		Name:        "dasm_strings",
		Description: "String literals with the functions that reference them, optionally filtered by substring.",
		InputSchema: pathSchema(map[string]propDef{
			"filter":  propStrQ,
			"limit":   propLimit,
			"min_len": propMinStr,
			"format":  propFormat,
		}),
		call: toolStrings,
	},
	{
		Name:        "dasm_search",
		Description: "Search function names and strings for a substring. Good for locating logging, errors and protocol keywords.",
		InputSchema: pathSchema(map[string]propDef{
			"query":  propQuery,
			"limit":  propLimit,
			"format": propFormat,
		}, "path", "query"),
		call: toolSearch,
	},
	{
		Name:        "dasm_call_graph",
		Description: "Call graph around a root function (or the whole binary): callees and callers per node, depth limited.",
		InputSchema: pathSchema(map[string]propDef{
			"root":   propRoot,
			"depth":  propDepth,
			"limit":  propLimit,
			"format": propFormat,
		}),
		call: toolCallGraph,
	},
}

// lookupTool finds a tool by name.
func lookupTool(name string) *toolDef {
	for _, t := range tools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// toolList returns the tools/list payload.
func toolList() []*toolDef {
	out := make([]*toolDef, len(tools))
	copy(out, tools)
	return out
}

// args is the decoded tool argument bag.
type args struct {
	Path         string `json:"path"`
	Addr         string `json:"addr"`
	Query        string `json:"query"`
	Filter       string `json:"filter"`
	Root         string `json:"root"`
	End          string `json:"end"`
	Arch         string `json:"arch"`
	Base         string `json:"base"`
	Format       string `json:"format"`
	Limit        int    `json:"limit"`
	Count        int    `json:"count"`
	Depth        int    `json:"depth"`
	MinLen       int    `json:"min_len"`
	From         bool   `json:"from"`
	NoHeuristics bool   `json:"no_heuristics"`
}

// decodeArgs parses tool arguments, rejecting unknown fields so that a
// misspelled argument is reported instead of silently ignored.
func decodeArgs(raw json.RawMessage) (args, error) {
	a := args{Limit: 200, Count: 64, Depth: 1}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return a, fmt.Errorf("missing arguments: path is required")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("invalid arguments: %v", err)
	}
	if strings.TrimSpace(a.Path) == "" {
		return a, fmt.Errorf("missing required argument: path")
	}
	return a, nil
}

// request turns parsed arguments into an analysis request.
func (a args) request() (analyzeRequest, error) {
	req := analyzeRequest{Path: a.Path, NoHeuristics: a.NoHeuristics, MinString: a.MinLen}
	if a.Arch != "" {
		isa, err := arch.ParseISA(a.Arch)
		if err != nil {
			return req, err
		}
		req.ISA = isa
	}
	if a.Base != "" {
		base, err := arch.ParseAddr(a.Base)
		if err != nil {
			return req, fmt.Errorf("invalid base %q: %v", a.Base, err)
		}
		req.Base = base
	}
	return req, nil
}

// analyze runs (or reuses) the analysis for these arguments.
func (a args) analyze(s *Server) (*analyzer.Result, error) {
	req, err := a.request()
	if err != nil {
		return nil, err
	}
	res, err := s.cache.get(req)
	if err != nil {
		return nil, fmt.Errorf("cannot analyse %s: %v", a.Path, err)
	}
	return res, nil
}

// wantsText reports whether the caller asked for the text rendering.
func (a args) wantsText() bool { return strings.EqualFold(a.Format, "text") }

// encode renders a payload as JSON (default) or text.
func encode(v any, text string, wantText bool) (string, error) {
	if wantText && text != "" {
		return text, nil
	}
	if wantText {
		return "", fmt.Errorf("text output is not available for this tool")
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode result: %v", err)
	}
	return string(data), nil
}

func toolInfo(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	return encode(render.NewInfo(res, a.Limit), render.TextInfo(res), a.wantsText())
}

func toolListFunctions(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	list := render.NewFunctionList(res, a.Filter, a.Limit)
	return encode(list, render.TextFunctionList(list), a.wantsText())
}

func toolFunction(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Addr) == "" {
		return "", fmt.Errorf("missing required argument: addr")
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	addr, err := res.ResolveAddr(a.Addr)
	if err != nil {
		return "", err
	}
	f := res.FunctionAt(addr)
	if f == nil {
		f = res.FunctionContaining(addr)
	}
	if f == nil {
		return "", fmt.Errorf("no function at %s", arch.FormatAddr(addr))
	}
	return encode(render.NewFunctionDetail(res, f), render.TextFunction(res, f), a.wantsText())
}

func toolDisasm(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Addr) == "" {
		return "", fmt.Errorf("missing required argument: addr")
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	addr, err := res.ResolveAddr(a.Addr)
	if err != nil {
		return "", err
	}
	var end uint64
	if a.End != "" {
		end, err = arch.ParseAddr(a.End)
		if err != nil {
			return "", fmt.Errorf("invalid end %q: %v", a.End, err)
		}
	}
	insns, stop, err := res.Disasm(addr, end, a.Count)
	if err != nil {
		return "", err
	}
	text := ""
	if a.wantsText() {
		lines := make([]string, 0, len(insns))
		for _, in := range insns {
			lines = append(lines, "  "+render.Text(in, 16))
		}
		text = strings.Join(lines, "\n")
	}
	return encode(render.NewDisasm(res, addr, stop, insns), text, a.wantsText())
}

func toolXrefs(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Addr) == "" {
		return "", fmt.Errorf("missing required argument: addr")
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	addr, err := res.ResolveAddr(a.Addr)
	if err != nil {
		return "", err
	}
	list := render.NewXrefs(res, addr, !a.From, a.Limit)
	return encode(list, render.TextXrefs(list), a.wantsText())
}

func toolStrings(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	list := render.NewStringList(res, a.Filter, a.Limit)
	return encode(list, render.TextStringList(list), a.wantsText())
}

func toolSearch(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Query) == "" {
		return "", fmt.Errorf("missing required argument: query")
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	result := render.Search(res, a.Query, a.Limit)
	return encode(result, render.TextSearch(result), a.wantsText())
}

func toolCallGraph(s *Server, raw json.RawMessage) (string, error) {
	a, err := decodeArgs(raw)
	if err != nil {
		return "", err
	}
	res, err := a.analyze(s)
	if err != nil {
		return "", err
	}
	var root uint64
	if strings.TrimSpace(a.Root) != "" {
		root, err = res.ResolveAddr(a.Root)
		if err != nil {
			return "", err
		}
	}
	graph := render.NewCallGraph(res, root, a.Depth, a.Limit)
	return encode(graph, render.TextCallGraph(graph), a.wantsText())
}
