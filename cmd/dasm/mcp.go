package main

import (
	"fmt"
	"os"

	"github.com/tinyagent/dasm/internal/mcpserver"
)

// runMCP starts the MCP stdio server. Everything the server needs lives in
// internal/mcpserver so that the transport and the tool set can be tested
// without spawning a process.
func runMCP(args []string) error {
	for _, a := range args {
		switch a {
		case "-h", "--help":
			fmt.Print("usage: dasm mcp\n\n" +
				"Runs the MCP stdio server: newline delimited JSON-RPC 2.0 on stdin/stdout.\n" +
				"Configure it in an MCP client as: command \"dasm\", args [\"mcp\"].\n")
			return nil
		case "--version":
			fmt.Println(mcpserver.Version)
			return nil
		default:
			return fmt.Errorf("mcp: unexpected argument %q", a)
		}
	}

	srv := mcpserver.New(os.Stdin, os.Stdout)
	srv.SetErrorOutput(os.Stderr)
	srv.Instructions = "AI-native disassembler. Call dasm_info first, then " +
		"dasm_list_functions or dasm_search to locate code, and dasm_function to read it."
	return srv.Serve()
}
