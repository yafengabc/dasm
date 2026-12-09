package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"
)

// callTool invokes a tool through the JSON-RPC layer and returns the text
// content, asserting the call succeeded.
func callToolOK(t *testing.T, s *session, id int, name string, args map[string]any) string {
	t.Helper()
	resp := s.request(id, "tools/call", map[string]any{"name": name, "arguments": args})
	if resp["error"] != nil {
		t.Fatalf("%s: rpc error %s", name, resp["error"])
	}
	var res CallResult
	if err := json.Unmarshal(resp["result"], &res); err != nil {
		t.Fatalf("%s: unmarshal result: %v", name, err)
	}
	if res.IsError {
		t.Fatalf("%s returned isError: %s", name, contentText(res))
	}
	if len(res.Content) == 0 || res.Content[0].Type != "text" {
		t.Fatalf("%s: unexpected content %+v", name, res.Content)
	}
	return res.Content[0].Text
}

// callToolErr invokes a tool expecting an in-band failure.
func callToolErr(t *testing.T, s *session, id int, name string, args map[string]any) string {
	t.Helper()
	resp := s.request(id, "tools/call", map[string]any{"name": name, "arguments": args})
	if resp["error"] != nil {
		return string(resp["error"])
	}
	var res CallResult
	if err := json.Unmarshal(resp["result"], &res); err != nil {
		t.Fatalf("%s: unmarshal: %v", name, err)
	}
	if !res.IsError {
		t.Fatalf("%s: expected an error, got %s", name, contentText(res))
	}
	return contentText(res)
}

func contentText(r CallResult) string {
	if len(r.Content) == 0 {
		return ""
	}
	return r.Content[0].Text
}

func TestToolInfo(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	text := callToolOK(t, s, 1, "dasm_info", map[string]any{"path": exe, "limit": 3})

	var payload struct {
		Binary struct {
			Path      string `json:"path"`
			Format    string `json:"format"`
			Arch      string `json:"arch"`
			BitsWide  int    `json:"bits"`
			Entry     string `json:"entry"`
			Functions int    `json:"function_count"`
		} `json:"binary"`
		Symbols []struct {
			Name string `json:"name"`
			Addr string `json:"addr"`
		} `json:"symbols"`
		SymbolCount int    `json:"symbol_count"`
		Summary     string `json:"summary"`
	}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("invalid JSON payload: %v\n%s", err, text)
	}
	if payload.Binary.Path == "" || payload.Binary.Format == "" || payload.Binary.Arch == "" {
		t.Errorf("incomplete binary metadata: %+v", payload.Binary)
	}
	if payload.Binary.Entry == "" {
		t.Errorf("missing entry point")
	}
	if payload.Binary.Functions == 0 || payload.SymbolCount == 0 {
		t.Errorf("counts = %d funcs / %d symbols", payload.Binary.Functions, payload.SymbolCount)
	}
	if len(payload.Symbols) != 3 {
		t.Errorf("symbol limit ignored: %d", len(payload.Symbols))
	}
	if payload.Summary == "" {
		t.Errorf("empty summary")
	}
}

func TestToolListFunctionsAndFilter(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	text := callToolOK(t, s, 1, "dasm_list_functions", map[string]any{
		"path": exe, "filter": "main.main",
	})
	var payload struct {
		Count     int `json:"count"`
		Functions []struct {
			Addr   string `json:"addr"`
			Name   string `json:"name"`
			Blocks int    `json:"block_count"`
			Insns  int    `json:"insn_count"`
		} `json:"functions"`
	}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, text)
	}
	if payload.Count != 1 || len(payload.Functions) != 1 {
		t.Fatalf("filter ignored: count=%d\n%s", payload.Count, truncateText(text))
	}
	if payload.Functions[0].Name != "main.main" {
		t.Errorf("name = %q", payload.Functions[0].Name)
	}
	if payload.Functions[0].Blocks == 0 || payload.Functions[0].Insns == 0 {
		t.Errorf("empty function: %+v", payload.Functions[0])
	}
}

func TestToolFunction(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	text := callToolOK(t, s, 1, "dasm_function", map[string]any{"path": exe, "addr": "main.main"})
	var payload struct {
		Addr   string `json:"addr"`
		Name   string `json:"name"`
		Blocks []struct {
			Start string `json:"start"`
			Insns []struct {
				Addr string `json:"addr"`
				Text string `json:"text"`
			} `json:"instructions"`
		} `json:"blocks"`
		Callees []struct {
			Name string `json:"name"`
		} `json:"callees"`
	}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload.Name != "main.main" {
		t.Errorf("name = %q", payload.Name)
	}
	if len(payload.Blocks) == 0 {
		t.Fatal("no blocks")
	}
	found := false
	for _, b := range payload.Blocks {
		for _, in := range b.Insns {
			if strings.Contains(in.Text, "call") {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("decoded instructions look wrong: %+v", payload.Blocks[0].Insns)
	}
}

func TestToolFunctionByAddress(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	byName := callToolOK(t, s, 1, "dasm_function", map[string]any{"path": exe, "addr": "main.main"})
	var summary struct {
		Addr string `json:"addr"`
	}
	json.Unmarshal([]byte(byName), &summary)

	byAddr := callToolOK(t, s, 2, "dasm_function", map[string]any{"path": exe, "addr": summary.Addr})
	var summary2 struct {
		Addr string `json:"addr"`
		Name string `json:"name"`
	}
	json.Unmarshal([]byte(byAddr), &summary2)
	if summary2.Addr != summary.Addr {
		t.Errorf("address lookup disagrees: %s vs %s", summary2.Addr, summary.Addr)
	}
	if summary2.Name != "main.main" {
		t.Errorf("name = %q", summary2.Name)
	}
}

func TestToolDisasm(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	text := callToolOK(t, s, 1, "dasm_disasm", map[string]any{
		"path": exe, "addr": "main.main", "count": 4,
	})
	var payload struct {
		Start        string `json:"start"`
		End          string `json:"end"`
		Instructions []struct {
			Addr  string `json:"addr"`
			Bytes string `json:"bytes"`
			Text  string `json:"text"`
		} `json:"instructions"`
	}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(payload.Instructions) != 4 {
		t.Fatalf("count = %d, want 4", len(payload.Instructions))
	}
	for _, in := range payload.Instructions {
		if in.Addr == "" || in.Bytes == "" || in.Text == "" {
			t.Errorf("incomplete instruction: %+v", in)
		}
	}
	if payload.Start != payload.Instructions[0].Addr {
		t.Errorf("start = %q, first insn = %q", payload.Start, payload.Instructions[0].Addr)
	}
}

func TestToolXrefsBothDirections(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	out := callToolOK(t, s, 1, "dasm_xrefs", map[string]any{
		"path": exe, "addr": "main.main", "from": true,
	})
	var payload struct {
		Count int `json:"count"`
		Xrefs []struct {
			From string `json:"from"`
			To   string `json:"to"`
			Kind string `json:"kind"`
		} `json:"xrefs"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload.Count == 0 {
		t.Fatalf("no outgoing references for main.main")
	}
	if payload.Xrefs[0].From == "" || payload.Xrefs[0].To == "" || payload.Xrefs[0].Kind == "" {
		t.Errorf("incomplete xref: %+v", payload.Xrefs[0])
	}
}

func TestToolStringsAndSearch(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	text := callToolOK(t, s, 1, "dasm_strings", map[string]any{
		"path": exe, "filter": "dasm mcp fixture",
	})
	var strs struct {
		Count   int `json:"count"`
		Strings []struct {
			Addr string `json:"addr"`
			Text string `json:"text"`
		} `json:"strings"`
	}
	if err := json.Unmarshal([]byte(text), &strs); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if strs.Count == 0 {
		t.Fatalf("banner string missing")
	}
	if !strings.Contains(strs.Strings[0].Text, "dasm mcp fixture") {
		t.Errorf("text = %q", strs.Strings[0].Text)
	}

	hit := callToolOK(t, s, 2, "dasm_search", map[string]any{"path": exe, "query": "dasm mcp fixture"})
	if !strings.Contains(hit, "dasm mcp fixture") {
		t.Errorf("search missed the banner:\n%s", truncateText(hit))
	}
	if !strings.Contains(hit, `"kind": "string"`) {
		t.Errorf("search hit has no kind:\n%s", truncateText(hit))
	}
}

func TestToolCallGraph(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	text := callToolOK(t, s, 1, "dasm_call_graph", map[string]any{
		"path": exe, "root": "main.main", "depth": 1, "limit": 5,
	})
	var payload struct {
		Root      string `json:"root"`
		Count     int    `json:"count"`
		Truncated bool   `json:"truncated"`
		Nodes     []struct {
			Addr    string   `json:"addr"`
			Name    string   `json:"name"`
			Callees []string `json:"callees"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload.Root == "" || payload.Count == 0 {
		t.Fatalf("graph = %+v", payload)
	}
	if payload.Nodes[0].Name != "main.main" {
		t.Errorf("root node = %+v", payload.Nodes[0])
	}
	if payload.Count < len(payload.Nodes) {
		t.Errorf("count %d < returned nodes %d", payload.Count, len(payload.Nodes))
	}
	if len(payload.Nodes) > 5 || !payload.Truncated {
		t.Errorf("limit not applied to nodes: %d nodes, truncated=%v",
			len(payload.Nodes), payload.Truncated)
	}
	if len(payload.Nodes[0].Callees) == 0 {
		t.Errorf("root node has no callees")
	}
}

func TestToolTextFormat(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"dasm_info", map[string]any{"path": exe}, "format:"},
		{"dasm_list_functions", map[string]any{"path": exe, "filter": "main.main"}, "main.main"},
		{"dasm_function", map[string]any{"path": exe, "addr": "main.main"}, "block"},
		{"dasm_disasm", map[string]any{"path": exe, "addr": "main.main", "count": 2}, "0x"},
		{"dasm_search", map[string]any{"path": exe, "query": "main.main"}, "function"},
		{"dasm_call_graph", map[string]any{"path": exe, "root": "main.main", "depth": 1}, "->"},
	}
	for i, tc := range cases {
		tc.args["format"] = "text"
		out := callToolOK(t, s, i+1, tc.name, tc.args)
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s text output missing %q:\n%s", tc.name, tc.want, truncateText(out))
		}
		if strings.Contains(out, `"binary"`) {
			t.Errorf("%s returned JSON in text mode", tc.name)
		}
	}
}

func TestToolErrors(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"dasm_info", map[string]any{}, "path"},
		{"dasm_info", map[string]any{"path": exe, "bogus": 1}, "unknown field"},
		{"dasm_info", map[string]any{"path": exe + ".missing"}, "cannot analyse"},
		{"dasm_function", map[string]any{"path": exe}, "addr"},
		{"dasm_function", map[string]any{"path": exe, "addr": "no.such.symbol"}, "unknown symbol"},
		{"dasm_search", map[string]any{"path": exe}, "query"},
		{"dasm_call_graph", map[string]any{"path": exe, "root": "no.such.symbol"}, "unknown symbol"},
		{"dasm_disasm", map[string]any{"path": exe, "addr": "0x1", "end": "zzz"}, "invalid end"},
	}
	for i, tc := range cases {
		msg := callToolErr(t, s, i+1, tc.name, tc.args)
		if !strings.Contains(strings.ToLower(msg), tc.want) {
			t.Errorf("%s%v: error %q does not mention %q", tc.name, tc.args, msg, tc.want)
		}
	}
}

func TestToolsShareOneAnalysis(t *testing.T) {
	exe := fixture(t)
	s := newSession(t)
	callToolOK(t, s, 1, "dasm_info", map[string]any{"path": exe})
	callToolOK(t, s, 2, "dasm_list_functions", map[string]any{"path": exe, "limit": 1})
	callToolOK(t, s, 3, "dasm_function", map[string]any{"path": exe, "addr": "main.main"})
	if n := s.srv.cache.size(); n != 1 {
		t.Errorf("cache size = %d, want 1 (analysis reused across tools)", n)
	}
}

func truncateText(s string) string {
	if len(s) > 800 {
		return s[:800] + "..."
	}
	return s
}
