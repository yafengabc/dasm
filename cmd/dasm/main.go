// Command dasm is an AI-native disassembler: it loads an executable, discovers
// functions and prints them as structured JSON (or compact text) so that an
// agent can reason about a binary without reading raw bytes.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/yafengabc/dasm/internal/analyzer"
	"github.com/yafengabc/dasm/internal/arch"
	"github.com/yafengabc/dasm/internal/mcpserver"
	"github.com/yafengabc/dasm/internal/render"
)

const usage = `dasm - AI-native disassembler

usage: dasm <command> <file> [flags]

commands:
  info <file>                 binary metadata, sections and symbol sample
  list-functions <file>       list discovered functions
  function <file> <addr|sym>  one function: blocks, CFG, callees, strings
  disasm <file> <addr|sym>    instruction listing for an address range
  strings <file>              string literals with referencing functions
  xrefs <file> <addr|sym>     cross references to (or from) an address
  search <file> <query>       search function names and strings
  call-graph <file>           call graph reachable from a root
  mcp                         run the MCP stdio server

flags (before or after the file):
  --arch <isa>       force architecture: x86_16 x86_32 x86_64 arm32 thumb arm64 riscv32 riscv64
  --base <addr>      load address for raw binaries (default 0x1000)
  --format json|text output format (default json)
  --text             shorthand for --format text
  --limit <n>        max items in a list (default 200)
  --filter <s>       substring filter for list-functions / strings
  --count <n>        instructions for disasm (default 64)
  --end <addr>       stop disasm at this address
  --depth <n>        call-graph depth (0 = unlimited)
  --root <addr|sym>  call-graph root
  --from             xrefs: list references issued by the address
  --no-heuristics    only use symbols and the entry point as function seeds
  --min-string <n>   minimum string length (default 4)
  --compact          single line JSON
  --quiet            suppress analysis warnings
  --version          print the version and exit
`

type options struct {
	file      string
	args      []string
	isa       string
	base      uint64
	format    string
	limit     int
	filter    string
	count     int
	end       uint64
	depth     int
	root      string
	outgoing  bool
	noHeur    bool
	minString int
	compact   bool
	quiet     bool
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "dasm: "+err.Error())
		os.Exit(1)
	}
}

func run(argv []string) error {
	if len(argv) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("missing command")
	}
	cmd := argv[0]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		fmt.Print(usage)
		return nil
	}
	if cmd == "-v" || cmd == "--version" || cmd == "version" {
		fmt.Println(mcpserver.Version)
		return nil
	}
	// The MCP server takes no CLI flags of its own: hand it the remaining
	// arguments before the generic flag parser sees them.
	if cmd == "mcp" {
		return runMCP(argv[1:])
	}

	opts := options{format: "json", limit: 200, count: 64, minString: 4}
	var positional []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		name, value := a, ""
		if idx := strings.IndexByte(a, '='); idx > 0 {
			name, value = a[:idx], a[idx+1:]
		}
		takeValue := func() (string, error) {
			if value != "" {
				return value, nil
			}
			if i+1 >= len(argv) {
				return "", fmt.Errorf("flag %s needs a value", name)
			}
			i++
			return argv[i], nil
		}
		switch name {
		case "--arch", "-arch":
			v, err := takeValue()
			if err != nil {
				return err
			}
			opts.isa = v
		case "--base", "-base":
			v, err := takeValue()
			if err != nil {
				return err
			}
			addr, err := arch.ParseAddr(v)
			if err != nil {
				return fmt.Errorf("--base: %w", err)
			}
			opts.base = addr
		case "--format", "-format":
			v, err := takeValue()
			if err != nil {
				return err
			}
			opts.format = v
		case "--text", "-text":
			opts.format = "text"
		case "--limit", "-limit":
			v, err := takeValue()
			if err != nil {
				return err
			}
			if _, err := fmt.Sscanf(v, "%d", &opts.limit); err != nil {
				return fmt.Errorf("--limit: %w", err)
			}
		case "--filter", "-filter":
			v, err := takeValue()
			if err != nil {
				return err
			}
			opts.filter = v
		case "--count", "-count":
			v, err := takeValue()
			if err != nil {
				return err
			}
			if _, err := fmt.Sscanf(v, "%d", &opts.count); err != nil {
				return fmt.Errorf("--count: %w", err)
			}
		case "--end", "-end":
			v, err := takeValue()
			if err != nil {
				return err
			}
			addr, err := arch.ParseAddr(v)
			if err != nil {
				return fmt.Errorf("--end: %w", err)
			}
			opts.end = addr
		case "--depth", "-depth":
			v, err := takeValue()
			if err != nil {
				return err
			}
			if _, err := fmt.Sscanf(v, "%d", &opts.depth); err != nil {
				return fmt.Errorf("--depth: %w", err)
			}
		case "--root", "-root":
			v, err := takeValue()
			if err != nil {
				return err
			}
			opts.root = v
		case "--from", "-from":
			opts.outgoing = true
		case "--no-heuristics", "-no-heuristics":
			opts.noHeur = true
		case "--min-string", "-min-string":
			v, err := takeValue()
			if err != nil {
				return err
			}
			if _, err := fmt.Sscanf(v, "%d", &opts.minString); err != nil {
				return fmt.Errorf("--min-string: %w", err)
			}
		case "--compact", "-compact":
			opts.compact = true
		case "--quiet", "-quiet":
			opts.quiet = true
		case "-h", "--help":
			fmt.Print(usage)
			return nil
		default:
			return fmt.Errorf("unknown flag %s", name)
		}
	}

	// positional[0] is the command itself.
	if len(positional) == 0 {
		return fmt.Errorf("missing file argument")
	}
	args := positional[1:]
	if len(args) < 1 {
		return fmt.Errorf("%s: missing file argument", cmd)
	}
	opts.file = args[0]
	if len(args) > 1 {
		opts.args = args[1:]
	}
	return dispatch(cmd, opts)
}

func dispatch(cmd string, opts options) error {
	switch cmd {
	case "info", "list-functions", "function", "disasm", "strings", "xrefs", "search", "call-graph":
	default:
		return fmt.Errorf("unknown command %q (see dasm --help)", cmd)
	}
	needArg := cmd == "function" || cmd == "disasm" || cmd == "xrefs" || cmd == "search"
	if needArg && len(opts.args) == 0 {
		return fmt.Errorf("%s: missing address or symbol argument", cmd)
	}

	res, err := load(opts)
	if err != nil {
		return err
	}
	text := opts.format == "text"
	if opts.format != "text" && opts.format != "json" {
		return fmt.Errorf("unknown --format %q (want json or text)", opts.format)
	}

	switch cmd {
	case "info":
		if text {
			fmt.Print(render.TextInfo(res))
			return nil
		}
		return emit(opts, render.NewInfo(res, opts.limit))

	case "list-functions":
		list := render.NewFunctionList(res, opts.filter, opts.limit)
		if text {
			fmt.Print(render.TextFunctionList(list))
			return nil
		}
		return emit(opts, list)

	case "function":
		addr, err := res.ResolveAddr(opts.args[0])
		if err != nil {
			return err
		}
		f := res.FunctionAt(addr)
		if f == nil {
			f = res.FunctionContaining(addr)
		}
		if f == nil {
			return fmt.Errorf("no function at %s", arch.FormatAddr(addr))
		}
		if text {
			fmt.Print(render.TextFunction(res, f))
			return nil
		}
		return emit(opts, render.NewFunctionDetail(res, f))

	case "disasm":
		addr, err := res.ResolveAddr(opts.args[0])
		if err != nil {
			return err
		}
		insns, end, err := res.Disasm(addr, opts.end, opts.count)
		if err != nil {
			return err
		}
		if text {
			for _, in := range insns {
				fmt.Println("  " + render.Text(in, 16))
			}
			return nil
		}
		return emit(opts, render.NewDisasm(res, addr, end, insns))

	case "strings":
		list := render.NewStringList(res, opts.filter, opts.limit)
		if text {
			fmt.Print(render.TextStringList(list))
			return nil
		}
		return emit(opts, list)

	case "xrefs":
		addr, err := res.ResolveAddr(opts.args[0])
		if err != nil {
			return err
		}
		list := render.NewXrefs(res, addr, !opts.outgoing, opts.limit)
		if text {
			fmt.Print(render.TextXrefs(list))
			return nil
		}
		return emit(opts, list)

	case "search":
		query := strings.Join(opts.args, " ")
		result := render.Search(res, query, opts.limit)
		if text {
			fmt.Print(render.TextSearch(result))
			return nil
		}
		return emit(opts, result)

	case "call-graph":
		var root uint64
		if opts.root != "" {
			addr, err := res.ResolveAddr(opts.root)
			if err != nil {
				return err
			}
			root = addr
		}
		graph := render.NewCallGraph(res, root, opts.depth, opts.limit)
		if text {
			fmt.Print(render.TextCallGraph(graph))
			return nil
		}
		return emit(opts, graph)
	}
	return nil
}

func load(opts options) (*analyzer.Result, error) {
	var isa arch.ISA
	if opts.isa != "" {
		parsed, err := arch.ParseISA(opts.isa)
		if err != nil {
			return nil, err
		}
		isa = parsed
	}
	anOpts := analyzer.Options{
		NoHeuristics: opts.noHeur,
		MinStringLen: opts.minString,
	}
	res, err := analyzer.AnalyzeAt(opts.file, isa, opts.base, anOpts)
	if err != nil {
		return nil, err
	}
	if !opts.quiet {
		for _, w := range res.Warnings {
			fmt.Fprintln(os.Stderr, "warning: "+w)
		}
	}
	return res, nil
}

func emit(opts options, v any) error {
	enc := json.NewEncoder(os.Stdout)
	if !opts.compact {
		enc.SetIndent("", "  ")
	}
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
