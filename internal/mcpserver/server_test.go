package mcpserver

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var (
	fixOnce sync.Once
	fixPath string
	fixErr  error
)

const fixSource = `package main

import "os"

const banner = "dasm mcp fixture"

func add(a, b int) int {
	return a + b
}

func main() {
	println(banner)
	os.Exit(add(len(os.Args), 3))
}
`

// fixture cross-compiles a small Go program so that the tests exercise a real
// container format rather than a hand written byte array.
func fixture(t *testing.T) string {
	t.Helper()
	fixOnce.Do(func() {
		dir, err := os.MkdirTemp("", "dasm-mcp")
		if err != nil {
			fixErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixture\n\ngo 1.21\n"), 0o644); err != nil {
			fixErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(fixSource), 0o644); err != nil {
			fixErr = err
			return
		}
		out := filepath.Join(dir, "fixture.exe")
		cmd := exec.Command("go", "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			fixErr = fmt.Errorf("go build: %v\n%s", err, b)
			return
		}
		fixPath = out
	})
	if fixErr != nil {
		t.Skipf("cannot build fixture: %v", fixErr)
	}
	return fixPath
}

// session drives a Server through pipes using JSON-RPC frames.
type session struct {
	t    *testing.T
	srv  *Server
	in   *os.File
	out  *bufio.Reader
	done chan error
}

func newSession(t *testing.T) *session {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	srv := New(inR, outW)
	srv.MaxAnalyzed = 4
	s := &session{t: t, srv: srv, in: inW, out: bufio.NewReader(outR), done: make(chan error, 1)}
	go func() {
		s.done <- srv.Serve()
		outW.Close()
	}()
	t.Cleanup(func() {
		inW.Close()
		inR.Close()
		outR.Close()
	})
	return s
}

// send writes one frame.
func (s *session) send(v any) {
	s.t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		s.t.Fatalf("marshal: %v", err)
	}
	if _, err := s.in.Write(append(data, '\n')); err != nil {
		s.t.Fatalf("write: %v", err)
	}
}

// recv reads one reply frame.
func (s *session) recv() map[string]json.RawMessage {
	s.t.Helper()
	line, err := s.out.ReadBytes('\n')
	if err != nil {
		s.t.Fatalf("read: %v", err)
	}
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		s.t.Fatalf("invalid response %q: %v", line, err)
	}
	return msg
}

// notify sends a notification frame regardless of id handling.
func (s *session) notify(method string, params any) {
	s.t.Helper()
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	s.send(msg)
}

// request is a convenience wrapper: send a request and return its reply.
func (s *session) request(id int, method string, params any) map[string]json.RawMessage {
	s.t.Helper()
	msg := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	s.send(msg)
	return s.recv()
}

func TestInitialize(t *testing.T) {
	s := newSession(t)
	resp := s.request(1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "test", "version": "1"},
	})
	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools struct {
				ListChanged bool `json:"listChanged"`
			} `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(resp["result"], &result); err != nil {
		t.Fatalf("unmarshal result: %v (%s)", err, resp["result"])
	}
	if result.ProtocolVersion != "2024-11-05" {
		t.Errorf("protocolVersion = %q", result.ProtocolVersion)
	}
	if result.ServerInfo.Name != "dasm" || result.ServerInfo.Version == "" {
		t.Errorf("serverInfo = %+v", result.ServerInfo)
	}
	if !strings.Contains(string(resp["result"]), `"tools"`) {
		t.Errorf("missing tools capability: %s", resp["result"])
	}
}

func TestInitializeFallsBackToDefaultProtocol(t *testing.T) {
	s := newSession(t)
	resp := s.request(1, "initialize", map[string]any{"protocolVersion": "1999-01-01"})
	if !strings.Contains(string(resp["result"]), DefaultProtocolVersion) {
		t.Errorf("expected fallback protocol: %s", resp["result"])
	}
}

func TestPingAndEmptyCapabilityLists(t *testing.T) {
	s := newSession(t)
	if resp := s.request(1, "ping", nil); len(resp["result"]) == 0 || resp["error"] != nil {
		t.Errorf("ping = %v", resp)
	}
	for _, method := range []string{"resources/list", "prompts/list"} {
		resp := s.request(2, method, nil)
		if resp["error"] != nil {
			t.Errorf("%s: %v", method, resp["error"])
		}
		if !strings.Contains(string(resp["result"]), "[]") {
			t.Errorf("%s = %s", method, resp["result"])
		}
	}
}

func TestNotificationsProduceNoReply(t *testing.T) {
	s := newSession(t)
	s.notify("notifications/initialized", nil)
	// The next frame read must be the reply to this ping, proving the
	// notification emitted nothing.
	resp := s.request(7, "ping", nil)
	var id int
	if err := json.Unmarshal(resp["id"], &id); err != nil {
		t.Fatalf("id: %v", err)
	}
	if id != 7 {
		t.Errorf("id = %d, want 7 (a reply leaked for the notification)", id)
	}
}

func TestUnknownMethodAndBadFrames(t *testing.T) {
	s := newSession(t)
	resp := s.request(1, "no/such/method", nil)
	var rpcErr RPCError
	if err := json.Unmarshal(resp["error"], &rpcErr); err != nil {
		t.Fatalf("expected error object: %v", resp)
	}
	if rpcErr.Code != CodeMethodNotFound {
		t.Errorf("code = %d", rpcErr.Code)
	}

	// A malformed line yields -32700 and the session keeps serving.
	if _, err := s.in.Write([]byte("{not json}\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	bad := s.recv()
	var parseErr RPCError
	if err := json.Unmarshal(bad["error"], &parseErr); err != nil {
		t.Fatalf("expected parse error: %v", bad)
	}
	if parseErr.Code != CodeParseError {
		t.Errorf("code = %d", parseErr.Code)
	}
	if !strings.Contains(string(bad["id"]), "null") {
		t.Errorf("id = %s, want null", bad["id"])
	}

	if resp := s.request(3, "ping", nil); string(resp["result"]) == "" {
		t.Errorf("session died after a parse error: %v", resp)
	}
}

func TestToolsList(t *testing.T) {
	s := newSession(t)
	resp := s.request(1, "tools/list", nil)
	var payload struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(resp["result"], &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := []string{
		"dasm_info", "dasm_list_functions", "dasm_function", "dasm_disasm",
		"dasm_xrefs", "dasm_strings", "dasm_search", "dasm_call_graph",
	}
	got := map[string]bool{}
	for _, tl := range payload.Tools {
		got[tl.Name] = true
		if tl.Description == "" {
			t.Errorf("%s has no description", tl.Name)
		}
		if tl.InputSchema["type"] != "object" {
			t.Errorf("%s schema type = %v", tl.Name, tl.InputSchema["type"])
		}
		if _, ok := tl.InputSchema["properties"]; !ok {
			t.Errorf("%s schema has no properties", tl.Name)
		}
		if tl.Name != "dasm_info" {
			if reqs, _ := tl.InputSchema["required"].([]any); len(reqs) == 0 {
				t.Errorf("%s should require path", tl.Name)
			}
		}
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("tool %s missing", name)
		}
	}
	if len(payload.Tools) != len(want) {
		t.Errorf("tool count = %d, want %d", len(payload.Tools), len(want))
	}
}

func TestUnknownToolIsReportedInBand(t *testing.T) {
	s := newSession(t)
	resp := s.request(1, "tools/call", map[string]any{"name": "dasm_nope", "arguments": map[string]any{}})
	if resp["error"] == nil {
		t.Fatalf("expected an error for an unknown tool: %v", resp)
	}
	var rpcErr RPCError
	json.Unmarshal(resp["error"], &rpcErr)
	if rpcErr.Code != CodeInvalidParams {
		t.Errorf("code = %d", rpcErr.Code)
	}
}

func TestCacheReusesAnalysis(t *testing.T) {
	exe := fixture(t)
	c := newAnalysisCache(2)
	req := analyzeRequest{Path: exe}
	first, err := c.get(req)
	if err != nil {
		t.Fatalf("analyse: %v", err)
	}
	second, err := c.get(req)
	if err != nil {
		t.Fatalf("analyse: %v", err)
	}
	if first != second {
		t.Errorf("analysis was not reused")
	}
	if c.size() != 1 {
		t.Errorf("cache size = %d", c.size())
	}

	// A third distinct key evicts the oldest entry.
	if _, err := c.get(analyzeRequest{Path: exe, MinString: 8}); err != nil {
		t.Fatalf("analyse: %v", err)
	}
	if _, err := c.get(analyzeRequest{Path: exe, NoHeuristics: true}); err != nil {
		t.Fatalf("analyse: %v", err)
	}
	if c.size() > 2 {
		t.Errorf("cache grew past its bound: %d", c.size())
	}
}

func TestCacheKeyTracksFileChanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(path, []byte{0x90, 0x90, 0xc3}, 0o644); err != nil {
		t.Fatal(err)
	}
	req := analyzeRequest{Path: path, ISA: "x86_64"}
	before := req.key()
	if err := os.WriteFile(path, []byte{0x90, 0x90, 0x90, 0xc3}, 0o644); err != nil {
		t.Fatal(err)
	}
	after := req.key()
	if before == after {
		t.Errorf("cache key ignored the file change: %s", before)
	}
}

// TestMain removes the temporary fixture trees created by the tests.
func TestMain(m *testing.M) {
	code := m.Run()
	matches, _ := filepath.Glob(filepath.Join(os.TempDir(), "dasm-mcp*"))
	for _, dir := range matches {
		os.RemoveAll(dir)
	}
	os.Exit(code)
}
