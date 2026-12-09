// Package mcpserver implements the Model Context Protocol (MCP) over stdio.
//
// The transport is newline delimited JSON-RPC 2.0: one JSON object per line, no
// Content-Length headers. Requests are processed sequentially and responses are
// written back on stdout in the same order; notifications (no id) are executed
// but produce no response.
//
// All binary analysis is delegated to internal/analyzer and every payload is
// shaped by internal/render, so the CLI and the MCP server emit the same JSON.
package mcpserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

// Version is the server version reported by initialize.
const Version = "0.1.0"

// DefaultProtocolVersion is used when the client does not propose one.
const DefaultProtocolVersion = "2024-11-05"

// supportedProtocols lists the protocol revisions this server understands.
var supportedProtocols = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

// JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// RPCError is a JSON-RPC error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e.Data == "" {
		return e.Message
	}
	return e.Message + ": " + e.Data
}

func errf(code int, format string, args ...any) *RPCError {
	return &RPCError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// request is an incoming JSON-RPC message. A message without an id is a
// notification.
type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (r *request) hasID() bool {
	id := bytes.TrimSpace(r.ID)
	return len(id) > 0 && !bytes.Equal(id, []byte("null"))
}

// response is an outgoing JSON-RPC message.
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// Server serves MCP requests from a reader and writes replies to a writer.
type Server struct {
	in  io.Reader
	out io.Writer
	err io.Writer

	// Name and Version are reported by initialize.
	Name    string
	Version string

	// Instructions is the optional usage hint returned by initialize.
	Instructions string

	// MaxAnalyzed bounds how many analysis results are cached.
	MaxAnalyzed int

	writeMu sync.Mutex
	cache   *analysisCache
}

// New returns a server reading requests from in and writing replies to out.
// Diagnostics go to err when it is non-nil.
func New(in io.Reader, out io.Writer) *Server {
	return &Server{
		in:          in,
		out:         out,
		Name:        "dasm",
		Version:     Version,
		MaxAnalyzed: 8,
	}
}

// SetErrorOutput redirects diagnostic output (nil discards it).
func (s *Server) SetErrorOutput(w io.Writer) { s.err = w }

// Serve processes requests until in is exhausted. A single malformed line
// produces a parse-error reply and does not stop the loop.
func (s *Server) Serve() error {
	if s.cache == nil {
		s.cache = newAnalysisCache(s.MaxAnalyzed)
	}
	if s.Name == "" {
		s.Name = "dasm"
	}
	if s.Version == "" {
		s.Version = Version
	}

	br := bufio.NewReaderSize(s.in, 1<<20)
	for {
		line, err := readLine(br)
		if len(bytes.TrimSpace(line)) > 0 {
			s.handleLine(line)
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// readLine reads one newline terminated frame. Long lines are returned intact;
// no maximum frame size is imposed.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf, err
	}
}

// handleLine decodes and dispatches a single frame.
func (s *Server) handleLine(line []byte) {
	var req request
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		s.write(response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   errf(CodeParseError, "parse error: %v", err),
		})
		return
	}
	if req.Method == "" {
		if req.hasID() {
			s.write(response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   errf(CodeInvalidRequest, "missing method"),
			})
		}
		return
	}

	result, rpcErr := s.dispatch(&req)
	if !req.hasID() {
		// Notification: executed for its side effects only.
		return
	}
	if rpcErr != nil {
		s.write(response{JSONRPC: "2.0", ID: req.ID, Error: rpcErr})
		return
	}
	s.write(response{JSONRPC: "2.0", ID: req.ID, Result: result})
}

func (s *Server) write(resp response) {
	if resp.Result == nil && resp.Error == nil {
		resp.Result = struct{}{}
	}
	data, err := json.Marshal(resp)
	if err != nil {
		data, _ = json.Marshal(response{
			JSONRPC: "2.0",
			ID:      resp.ID,
			Error:   errf(CodeInternalError, "encode response: %v", err),
		})
	}
	data = append(data, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if _, werr := s.out.Write(data); werr != nil && s.err != nil {
		fmt.Fprintf(s.err, "dasm: write: %v\n", werr)
	}
}

// dispatch routes a request to its handler.
func (s *Server) dispatch(req *request) (any, *RPCError) {
	switch req.Method {
	case "initialize":
		return s.initialize(req.Params), nil
	case "notifications/initialized", "initialized":
		return nil, nil
	case "ping":
		return struct{}{}, nil
	case "shutdown":
		return struct{}{}, nil
	case "tools/list":
		return map[string]any{"tools": toolList()}, nil
	case "tools/call":
		return s.callTool(req.Params)
	case "resources/list":
		return map[string]any{"resources": []any{}}, nil
	case "prompts/list":
		return map[string]any{"prompts": []any{}}, nil
	}
	return nil, errf(CodeMethodNotFound, "method not found: %s", req.Method)
}

// initializeParams is the client half of the handshake.
type initializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ClientInfo      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"clientInfo"`
}

func (s *Server) initialize(raw json.RawMessage) any {
	var p initializeParams
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	version := DefaultProtocolVersion
	if supportedProtocols[p.ProtocolVersion] {
		version = p.ProtocolVersion
	}
	name := s.Name
	if name == "" {
		name = "dasm"
	}
	ver := s.Version
	if ver == "" {
		ver = Version
	}
	out := map[string]any{
		"protocolVersion": version,
		"capabilities": map[string]any{
			"tools": map[string]any{"listChanged": false},
		},
		"serverInfo": map[string]any{"name": name, "version": ver},
	}
	if s.Instructions != "" {
		out["instructions"] = s.Instructions
	}
	return out
}

// callParams is the tools/call payload.
type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Content is one MCP content block.
type Content struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// CallResult is the tools/call result.
type CallResult struct {
	Content []Content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}

// callTool executes a tool and wraps its output as text content.
func (s *Server) callTool(raw json.RawMessage) (any, *RPCError) {
	var p callParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, errf(CodeInvalidParams, "invalid tools/call params: %v", err)
	}
	if p.Name == "" {
		return nil, errf(CodeInvalidParams, "missing tool name")
	}
	t := lookupTool(p.Name)
	if t == nil {
		return nil, errf(CodeInvalidParams, "unknown tool: %s", p.Name)
	}
	text, err := t.call(s, p.Arguments)
	if err != nil {
		// Tool failures are reported in-band so the model can react to them.
		return CallResult{
			Content: []Content{{Type: "text", Text: err.Error()}},
			IsError: true,
		}, nil
	}
	return CallResult{Content: []Content{{Type: "text", Text: text}}}, nil
}
