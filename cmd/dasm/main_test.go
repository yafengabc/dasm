package main

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tinyagent/dasm/internal/mcpserver"
)

var (
	fixOnce sync.Once
	fixExe  string
	fixErr  error
)

const fixSource = `package main

import "os"

var banner = "dasm cli fixture"

func add(a, b int) int { return a + b }

func main() {
	println(banner)
	os.Exit(add(len(os.Args), 1))
}
`

// cliFixture cross-compiles a small program for the host so that the CLI tests
// exercise a real container format.
func cliFixture(t *testing.T) string {
	t.Helper()
	fixOnce.Do(func() {
		dir, err := os.MkdirTemp("", "dasm-cli")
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
			fixErr = err
			t.Logf("build: %s", b)
			return
		}
		fixExe = out
	})
	if fixErr != nil {
		t.Skipf("cannot build fixture: %v", fixErr)
	}
	return fixExe
}

// capture runs the CLI and returns its stdout.
func capture(t *testing.T, args ...string) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	runErr := run(args)
	w.Close()
	os.Stdout = old
	out := <-done
	r.Close()
	return out, runErr
}

func TestCLIInfoJSON(t *testing.T) {
	exe := cliFixture(t)
	out, err := capture(t, "info", exe, "--quiet")
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	var payload struct {
		Binary struct {
			Path      string `json:"path"`
			Format    string `json:"format"`
			Arch      string `json:"arch"`
			Entry     string `json:"entry"`
			Functions int    `json:"function_count"`
		} `json:"binary"`
		SymbolCount int    `json:"symbol_count"`
		Summary     string `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, truncate(out))
	}
	if payload.Binary.Format == "" || payload.Binary.Arch == "" {
		t.Errorf("missing format/arch: %+v", payload.Binary)
	}
	if payload.Binary.Entry == "" {
		t.Errorf("missing entry: %+v", payload.Binary)
	}
	if payload.Binary.Functions == 0 {
		t.Errorf("no functions reported")
	}
	if payload.Summary == "" {
		t.Errorf("empty summary")
	}
}

func TestCLIListFunctions(t *testing.T) {
	exe := cliFixture(t)
	out, err := capture(t, "list-functions", exe, "--filter", "main.main", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("list-functions: %v", err)
	}
	var payload struct {
		Count     int `json:"count"`
		Functions []struct {
			Addr   string `json:"addr"`
			Name   string `json:"name"`
			Blocks int    `json:"block_count"`
			Insns  int    `json:"insn_count"`
		} `json:"functions"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, truncate(out))
	}
	if payload.Count != 1 {
		t.Fatalf("count = %d, want 1", payload.Count)
	}
	f := payload.Functions[0]
	if f.Name != "main.main" || f.Blocks == 0 || f.Insns == 0 {
		t.Errorf("function summary = %+v", f)
	}
	if len(f.Addr) < 3 || f.Addr[:2] != "0x" {
		t.Errorf("addr = %q, want 0x prefix", f.Addr)
	}

	// Text mode must list the same function.
	text, err := capture(t, "list-functions", exe, "--filter", "main.main", "--text", "--quiet")
	if err != nil {
		t.Fatalf("text list: %v", err)
	}
	if !contains(text, "main.main") {
		t.Errorf("text output missing function:\n%s", truncate(text))
	}
	if contains(text, "\n0x") && strings.Count(text, "\n") > 1 {
		t.Errorf("text listing ignores --filter:\n%s", truncate(text))
	}

	// --limit must apply to text mode too, not only to the JSON payload.
	limited, err := capture(t, "list-functions", exe, "--limit", "1", "--text", "--quiet")
	if err != nil {
		t.Fatalf("text list limit: %v", err)
	}
	if strings.Count(limited, "\n") != 2 || !contains(limited, "... (") {
		t.Errorf("text listing ignores --limit:\n%s", truncate(limited))
	}
}

func TestCLIFunctionDetail(t *testing.T) {
	exe := cliFixture(t)
	out, err := capture(t, "function", exe, "main.main", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("function: %v", err)
	}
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
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload.Name != "main.main" {
		t.Errorf("name = %q", payload.Name)
	}
	if len(payload.Blocks) == 0 || len(payload.Blocks[0].Insns) == 0 {
		t.Fatalf("no instructions: %+v", payload)
	}
	if payload.Blocks[0].Insns[0].Text == "" {
		t.Errorf("empty instruction text")
	}
}

func TestCLIDisasmAndAddressForms(t *testing.T) {
	exe := cliFixture(t)
	out, err := capture(t, "list-functions", exe, "--filter", "main.main", "--quiet", "--compact")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Functions []struct{ Addr string } `json:"functions"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatal(err)
	}
	addr := list.Functions[0].Addr

	// Byte count is honoured.
	dis, err := capture(t, "disasm", exe, addr, "--count", "3", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("disasm: %v", err)
	}
	var payload struct {
		Start        string `json:"start"`
		Instructions []struct {
			Addr  string `json:"addr"`
			Bytes string `json:"bytes"`
			Text  string `json:"text"`
		} `json:"instructions"`
	}
	if err := json.Unmarshal([]byte(dis), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(payload.Instructions) != 3 {
		t.Fatalf("got %d instructions, want 3", len(payload.Instructions))
	}
	if payload.Start != addr {
		t.Errorf("start = %q, want %q", payload.Start, addr)
	}
	for _, in := range payload.Instructions {
		if in.Bytes == "" || in.Text == "" {
			t.Errorf("incomplete instruction: %+v", in)
		}
	}

	// Symbol names and bare hex addresses resolve to the same code.
	byHex, err := capture(t, "disasm", exe, "0x"+addr[2:], "--count", "1", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("disasm by hex: %v", err)
	}
	if !contains(byHex, addr) {
		t.Errorf("hex address did not resolve:\n%s", truncate(byHex))
	}
}

func TestCLIStringsSearchXrefs(t *testing.T) {
	exe := cliFixture(t)

	out, err := capture(t, "strings", exe, "--filter", "dasm cli fixture", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("strings: %v", err)
	}
	var strs struct {
		Count   int `json:"count"`
		Strings []struct {
			Addr string `json:"addr"`
			Text string `json:"text"`
		} `json:"strings"`
	}
	if err := json.Unmarshal([]byte(out), &strs); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if strs.Count == 0 {
		t.Fatalf("fixture banner string not found")
	}

	search, err := capture(t, "search", exe, "dasm cli fixture", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if !contains(search, "dasm cli fixture") {
		t.Errorf("search missed the banner:\n%s", truncate(search))
	}

	xr, err := capture(t, "xrefs", exe, "main.main", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("xrefs: %v", err)
	}
	var xrefs struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(xr), &xrefs); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if xrefs.Count == 0 {
		t.Errorf("no xrefs recorded for main.main")
	}
}

func TestCLICallGraph(t *testing.T) {
	exe := cliFixture(t)
	out, err := capture(t, "call-graph", exe, "--root", "main.main", "--depth", "1", "--limit", "4", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("call-graph: %v", err)
	}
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
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload.Root == "" || payload.Count == 0 {
		t.Fatalf("graph = %+v", payload)
	}
	if payload.Nodes[0].Name != "main.main" {
		t.Errorf("root node = %+v", payload.Nodes[0])
	}
	// Count reports the nodes reached; the list itself is capped by --limit.
	if len(payload.Nodes) > 4 || !payload.Truncated {
		t.Errorf("limit not applied: %d nodes, truncated=%v", len(payload.Nodes), payload.Truncated)
	}
	if payload.Count < len(payload.Nodes) {
		t.Errorf("count %d < returned nodes %d", payload.Count, len(payload.Nodes))
	}
}

func TestCLITextModes(t *testing.T) {
	exe := cliFixture(t)
	cases := [][]string{
		{"info", exe, "--text", "--quiet"},
		{"function", exe, "main.main", "--text", "--quiet"},
		{"disasm", exe, "main.main", "--text", "--quiet"},
		{"strings", exe, "--filter", "fixture", "--text", "--quiet"},
		{"call-graph", exe, "--root", "main.main", "--depth", "1", "--text", "--quiet"},
	}
	for _, args := range cases {
		out, err := capture(t, args...)
		if err != nil {
			t.Errorf("%v: %v", args, err)
			continue
		}
		if contains(out, "{\n") {
			t.Errorf("%v produced JSON in text mode", args)
		}
	}
}

func TestCLIErrors(t *testing.T) {
	exe := cliFixture(t)
	if _, err := capture(t); err == nil {
		t.Error("expected error with no arguments")
	}
	if _, err := capture(t, "bogus", exe); err == nil {
		t.Error("expected error for unknown command")
	}
	if _, err := capture(t, "info", exe, "--bogus"); err == nil {
		t.Error("expected error for unknown flag")
	}
	if _, err := capture(t, "function", exe, "0xdeadbeef"); err == nil {
		t.Error("expected error for unmapped address")
	}
	if _, err := capture(t, "function", exe, "no.such.symbol"); err == nil {
		t.Error("expected error for unknown symbol")
	}
	if _, err := capture(t, "function", exe); err == nil {
		t.Error("expected error without an address argument")
	}
}

func TestCLIRawBinary(t *testing.T) {
	dir := t.TempDir()
	// push rbp; mov rbp,rsp; call +0; pop rbp; ret
	code := []byte{0x55, 0x48, 0x89, 0xe5, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	path := filepath.Join(dir, "blob.bin")
	if err := os.WriteFile(path, code, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := capture(t, "list-functions", path, "--arch", "x86_64", "--base", "0x400000", "--quiet", "--compact")
	if err != nil {
		t.Fatalf("raw list: %v", err)
	}
	if !contains(out, "0x400000") {
		t.Errorf("base address not applied:\n%s", out)
	}
}

func truncate(s string) string {
	if len(s) > 600 {
		return s[:600] + "..."
	}
	return s
}

func contains(haystack, needle string) bool { return strings.Contains(haystack, needle) }

// TestMain removes the temporary build trees left behind by the fixtures.
func TestMain(m *testing.M) {
	code := m.Run()
	for _, prefix := range []string{"dasm-cli", "dasm-bin"} {
		matches, _ := filepath.Glob(filepath.Join(os.TempDir(), prefix+"*"))
		for _, dir := range matches {
			os.RemoveAll(dir)
		}
	}
	os.Exit(code)
}

func TestCLIVersionAndHelp(t *testing.T) {
	for _, arg := range []string{"--version", "-v", "version"} {
		out, err := capture(t, arg)
		if err != nil {
			t.Fatalf("%s: %v", arg, err)
		}
		if strings.TrimSpace(out) != mcpserver.Version {
			t.Errorf("%s printed %q, want %q", arg, out, mcpserver.Version)
		}
	}
	out, err := capture(t, "--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	if !strings.Contains(out, "call-graph") || !strings.Contains(out, "--compact") || !strings.Contains(out, "mcp") {
		t.Errorf("help text is missing commands or flags:\n%s", out)
	}
}

// TestMCPSubcommandUsageChecks the argument handling that happens before the
// server touches stdin.
func TestMCPSubcommandUsageChecks(t *testing.T) {
	out, err := capture(t, "mcp", "--help")
	if err != nil {
		t.Fatalf("mcp --help: %v", err)
	}
	if !strings.Contains(out, "usage: dasm mcp") {
		t.Errorf("unexpected help text: %q", out)
	}
	out, err = capture(t, "mcp", "--version")
	if err != nil {
		t.Fatalf("mcp --version: %v", err)
	}
	if strings.TrimSpace(out) != mcpserver.Version {
		t.Errorf("mcp --version printed %q", out)
	}
	if _, err := capture(t, "mcp", "bogus"); err == nil {
		t.Errorf("expected an error for an unexpected argument")
	}
}
