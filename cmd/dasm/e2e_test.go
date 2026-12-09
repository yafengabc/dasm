package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tinyagent/dasm/internal/arch"
)

var (
	binOnce sync.Once
	binPath string
	binErr  error
)

// repoRoot is the module root; tests run with cmd/dasm as the working directory.
const repoRoot = "../.."

// buildDasm compiles the real CLI once so that the tests can drive it as a
// subprocess. The in-process tests in main_test.go cover the command logic; this
// one proves the shipped binary works end to end.
func buildDasm(t *testing.T) string {
	t.Helper()
	binOnce.Do(func() {
		dir, err := os.MkdirTemp("", "dasm-bin")
		if err != nil {
			binErr = err
			return
		}
		name := "dasm"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		out := filepath.Join(dir, name)
		cmd := exec.Command("go", "build", "-o", out, "./cmd/dasm")
		cmd.Dir = repoRoot
		if b, err := cmd.CombinedOutput(); err != nil {
			binErr = fmt.Errorf("go build: %v\n%s", err, b)
			return
		}
		binPath = out
	})
	if binErr != nil {
		t.Fatalf("cannot build dasm: %v", binErr)
	}
	return binPath
}

// crossFixtures builds the same fixture program for several targets so the
// loader and the decoders are exercised on formats the host does not produce.
func crossFixtures(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module cross\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import "os"

const banner = "dasm e2e fixture"

func sum(a, b int) int { return a + b }

func main() {
	println(banner)
	os.Exit(sum(len(os.Args), 7))
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	targets := []struct {
		name   string
		goos   string
		goarch string
	}{
		{"elf-amd64", "linux", "amd64"},
		{"pe-amd64", "windows", "amd64"},
		{"macho-amd64", "darwin", "amd64"},
		{"elf-arm64", "linux", "arm64"},
		{"pe-arm64", "windows", "arm64"},
		{"macho-arm64", "darwin", "arm64"},
	}
	out := map[string]string{}
	for _, tg := range targets {
		file := filepath.Join(dir, tg.name)
		if tg.goos == "windows" {
			file += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", file, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GOOS="+tg.goos, "GOARCH="+tg.goarch, "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", tg.name, err, b)
		}
		out[tg.name] = file
	}
	return out
}

// runCLI executes the built binary and returns stdout.
func runCLI(t *testing.T, bin string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", bin, args, err, stderr.String())
	}
	return string(out)
}

// TestE2ECLIAcrossFormats runs the CLI against an ELF and a PE build of the same
// program and checks that both produce coherent function level JSON.
func TestE2ECLIAcrossFormats(t *testing.T) {
	bin := buildDasm(t)
	exes := crossFixtures(t)

	for name, exe := range exes {
		t.Run(name, func(t *testing.T) {
			info := runCLI(t, bin, "info", exe, "--compact", "--quiet")
			var meta struct {
				Binary struct {
					Format    string `json:"format"`
					Arch      string `json:"arch"`
					Bits      int    `json:"bits"`
					Entry     string `json:"entry"`
					Functions int    `json:"function_count"`
				} `json:"binary"`
			}
			if err := json.Unmarshal([]byte(info), &meta); err != nil {
				t.Fatalf("info: %v\n%s", err, clip(info))
			}
			wantFormat := "elf"
			switch {
			case strings.HasPrefix(name, "pe-"):
				wantFormat = "pe"
			case strings.HasPrefix(name, "macho-"):
				wantFormat = "macho"
			}
			if meta.Binary.Format != wantFormat {
				t.Errorf("format = %q, want %q", meta.Binary.Format, wantFormat)
			}
			wantArch, wantBits := "x86_64", 64
			if strings.HasSuffix(name, "-arm64") {
				wantArch, wantBits = "arm64", 64
			}
			if meta.Binary.Arch != wantArch || meta.Binary.Bits != wantBits {
				t.Errorf("arch = %s/%d", meta.Binary.Arch, meta.Binary.Bits)
			}
			if meta.Binary.Entry == "" || meta.Binary.Functions == 0 {
				t.Errorf("incomplete metadata: %+v", meta.Binary)
			}

			// The fixture's own code must be discoverable and decodable.
			list := runCLI(t, bin, "list-functions", exe, "--filter", "main.main", "--compact", "--quiet")
			var funcs struct {
				Count     int `json:"count"`
				Functions []struct {
					Addr string `json:"addr"`
					Name string `json:"name"`
				} `json:"functions"`
			}
			if err := json.Unmarshal([]byte(list), &funcs); err != nil {
				t.Fatalf("list-functions: %v\n%s", err, clip(list))
			}
			if funcs.Count != 1 {
				t.Fatalf("main.main not found once: %d\n%s", funcs.Count, clip(list))
			}

			fn := runCLI(t, bin, "function", exe, "main.main", "--compact", "--quiet")
			var detail struct {
				Addr   string `json:"addr"`
				Blocks []struct {
					Insns []struct {
						Addr string `json:"addr"`
						Text string `json:"text"`
						Flow string `json:"flow"`
					} `json:"instructions"`
				} `json:"blocks"`
			}
			if err := json.Unmarshal([]byte(fn), &detail); err != nil {
				t.Fatalf("function: %v\n%s", err, clip(fn))
			}
			if detail.Addr != funcs.Functions[0].Addr {
				t.Errorf("addr = %s, want %s", detail.Addr, funcs.Functions[0].Addr)
			}
			total := 0
			calls := 0
			for _, b := range detail.Blocks {
				for _, in := range b.Insns {
					total++
					if in.Flow == string(arch.FlowCall) || strings.HasPrefix(in.Text, "call") ||
						strings.HasPrefix(in.Text, "bl ") {
						calls++
					}
				}
			}
			if total == 0 {
				t.Fatalf("no instructions decoded")
			}
			if calls == 0 {
				t.Errorf("no call instruction in main.main (os.Exit is always called)")
			}

			// A string planted in the fixture must be found and attributed.
			search := runCLI(t, bin, "search", exe, "dasm e2e fixture", "--compact", "--quiet")
			var hits struct {
				Count int `json:"count"`
			}
			if err := json.Unmarshal([]byte(search), &hits); err != nil {
				t.Fatalf("search: %v\n%s", err, clip(search))
			}
			if hits.Count == 0 {
				t.Errorf("fixture banner not found:\n%s", clip(search))
			}
		})
	}
}

// mcpClient drives the real `dasm mcp` process over newline delimited JSON-RPC.
type mcpClient struct {
	t    *testing.T
	cmd  *exec.Cmd
	in   *os.File
	out  *bufio.Reader
	next int
}

func startMCP(t *testing.T, bin string) *mcpClient {
	t.Helper()
	cmd := exec.Command(bin, "mcp")
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	outW.Close()
	inR.Close()

	c := &mcpClient{t: t, cmd: cmd, in: inW, out: bufio.NewReader(outR)}
	t.Cleanup(func() {
		inW.Close()
		if err := cmd.Wait(); err != nil {
			t.Logf("dasm mcp exited: %v\n%s", err, stderr.String())
		}
		outR.Close()
	})
	return c
}

// request sends a frame and returns the matching reply.
func (c *mcpClient) request(method string, params any) map[string]json.RawMessage {
	c.t.Helper()
	return c.doRequest(method, params, false)
}

// requestAllowError sends a frame whose RPC error is expected.
func (c *mcpClient) requestAllowError(method string, params any) map[string]json.RawMessage {
	c.t.Helper()
	return c.doRequest(method, params, true)
}

// doRequest sends one frame and reads the reply carrying the matching id.
func (c *mcpClient) doRequest(method string, params any, allowError bool) map[string]json.RawMessage {
	c.t.Helper()
	c.next++
	msg := map[string]any{"jsonrpc": "2.0", "id": c.next, "method": method}
	if params != nil {
		msg["params"] = params
	}
	c.send(msg)

	line, err := c.readLine()
	if err != nil {
		c.t.Fatalf("%s: read: %v", method, err)
	}
	var resp map[string]json.RawMessage
	if err := json.Unmarshal(line, &resp); err != nil {
		c.t.Fatalf("%s: invalid reply %q: %v", method, line, err)
	}
	var id int
	if err := json.Unmarshal(resp["id"], &id); err != nil {
		c.t.Fatalf("%s: bad id %s", method, resp["id"])
	}
	if id != c.next {
		c.t.Fatalf("%s: id = %d, want %d", method, id, c.next)
	}
	if !allowError && resp["error"] != nil {
		c.t.Fatalf("%s: rpc error %s", method, resp["error"])
	}
	return resp
}

func (c *mcpClient) send(v any) {
	c.t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.in.Write(append(data, '\n')); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

func (c *mcpClient) readLine() ([]byte, error) {
	type result struct {
		line []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := c.out.ReadBytes('\n')
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return r.line, nil
	case <-time.After(60 * time.Second):
		c.t.Fatal("timed out waiting for a reply")
		return nil, nil
	}
}

// callTool invokes a tool and returns the JSON payload of its text content.
func (c *mcpClient) callTool(name string, args map[string]any) string {
	c.t.Helper()
	resp := c.request("tools/call", map[string]any{"name": name, "arguments": args})
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(resp["result"], &res); err != nil {
		c.t.Fatalf("%s: bad result: %v", name, err)
	}
	if res.IsError {
		c.t.Fatalf("%s failed: %s", name, contentOf(res.Content))
	}
	if len(res.Content) == 0 || res.Content[0].Type != "text" {
		c.t.Fatalf("%s: unexpected content %+v", name, res.Content)
	}
	return res.Content[0].Text
}

func contentOf(c []struct {
	Type string `json:"type"`
	Text string `json:"text"`
}) string {
	if len(c) == 0 {
		return ""
	}
	return c[0].Text
}

// TestE2EMCPSession runs a full MCP conversation against the built binary: the
// handshake, tool discovery and two tool calls on a real ELF binary.
func TestE2EMCPSession(t *testing.T) {
	bin := buildDasm(t)
	exes := crossFixtures(t)
	exe := exes["elf-amd64"]

	c := startMCP(t, bin)

	// 1. initialize
	init := c.request("initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "e2e", "version": "1"},
	})
	var initRes struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		Capabilities map[string]any `json:"capabilities"`
	}
	if err := json.Unmarshal(init["result"], &initRes); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if initRes.ProtocolVersion != "2024-11-05" {
		t.Errorf("protocolVersion = %q", initRes.ProtocolVersion)
	}
	if initRes.ServerInfo.Name != "dasm" || initRes.ServerInfo.Version == "" {
		t.Errorf("serverInfo = %+v", initRes.ServerInfo)
	}
	if _, ok := initRes.Capabilities["tools"]; !ok {
		t.Errorf("missing tools capability: %+v", initRes.Capabilities)
	}

	// 2. initialized notification, then ping to prove the server is still in sync.
	c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if resp := c.request("ping", nil); len(resp["result"]) == 0 {
		t.Errorf("ping failed: %v", resp)
	}

	// 3. tools/list
	list := c.request("tools/list", nil)
	var tools struct {
		Tools []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(list["result"], &tools); err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if len(tools.Tools) != 8 {
		t.Errorf("tool count = %d, want 8", len(tools.Tools))
	}
	names := map[string]bool{}
	for _, tl := range tools.Tools {
		names[tl.Name] = true
		if tl.InputSchema["type"] != "object" {
			t.Errorf("%s: schema type = %v", tl.Name, tl.InputSchema["type"])
		}
	}

	// 4. tools/call: info
	infoText := c.callTool("dasm_info", map[string]any{"path": exe, "limit": 2})
	var info struct {
		Binary struct {
			Format string `json:"format"`
			Arch   string `json:"arch"`
			Entry  string `json:"entry"`
		} `json:"binary"`
		Symbols []struct {
			Name string `json:"name"`
		} `json:"symbols"`
	}
	if err := json.Unmarshal([]byte(infoText), &info); err != nil {
		t.Fatalf("dasm_info payload: %v\n%s", err, clip(infoText))
	}
	if info.Binary.Format != "elf" || info.Binary.Arch != "x86_64" || info.Binary.Entry == "" {
		t.Errorf("binary = %+v", info.Binary)
	}
	if len(info.Symbols) != 2 {
		t.Errorf("symbol limit ignored: %d", len(info.Symbols))
	}

	// 5. tools/call: function, on a symbol name
	fnText := c.callTool("dasm_function", map[string]any{"path": exe, "addr": "main.main"})
	var fn struct {
		Name   string `json:"name"`
		Addr   string `json:"addr"`
		Blocks []struct {
			Insns []struct {
				Text string `json:"text"`
			} `json:"instructions"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(fnText), &fn); err != nil {
		t.Fatalf("dasm_function payload: %v\n%s", err, clip(fnText))
	}
	if fn.Name != "main.main" || fn.Addr == "" {
		t.Errorf("function = %s at %s", fn.Name, fn.Addr)
	}
	if len(fn.Blocks) == 0 || len(fn.Blocks[0].Insns) == 0 {
		t.Errorf("no decoded instructions")
	}

	// 6. text format is honoured over the wire too.
	text := c.callTool("dasm_disasm", map[string]any{"path": exe, "addr": "main.main", "count": 2, "format": "text"})
	if strings.Contains(text, `"binary"`) {
		t.Errorf("text format returned JSON:\n%s", clip(text))
	}
	if !strings.Contains(text, "0x") {
		t.Errorf("text output has no addresses:\n%s", clip(text))
	}

	// 7. closing stdin must terminate the process cleanly.
	c.in.Close()
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("dasm mcp exited with %v", err)
		}
	case <-time.After(30 * time.Second):
		c.cmd.Process.Kill()
		t.Fatal("dasm mcp did not exit after stdin closed")
	}
}

// TestE2EMCPUnknownToolStaysAlive checks that a bad tool call does not kill the
// session: an agent may probe names.
func TestE2EMCPUnknownToolStaysAlive(t *testing.T) {
	bin := buildDasm(t)
	c := startMCP(t, bin)
	c.request("initialize", map[string]any{"protocolVersion": "2024-11-05"})

	resp := c.requestAllowError("tools/call", map[string]any{"name": "dasm_nope", "arguments": map[string]any{}})
	if resp["error"] == nil {
		t.Errorf("expected an error for an unknown tool")
	}
	if r := c.request("ping", nil); len(r["result"]) == 0 {
		t.Errorf("session died after a bad tool call")
	}
}

func clip(s string) string {
	if len(s) > 600 {
		return s[:600] + "..."
	}
	return s
}
