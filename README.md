# dasm

`dasm` 是一个 **AI 原生（AI-native）反汇编分析器**：它不只是把字节翻译成指令，而是以
**函数**为单位理解二进制——发现函数、构建基本块与 CFG、解析 call graph 与交叉引用、
提取字符串引用——把结果渲染成 **JSON-first** 的结构化数据，并通过 **MCP (stdio)**
直接暴露给 AI agent 调用。

- **多架构**：x86（16/32/64）、ARM32（ARM / Thumb）、ARM64 / AArch64、RISC-V（32/64）
- **多容器**：ELF、PE、Mach-O，以及裸二进制（`--arch` + `--base`）
- **JSON-first**：所有输出默认可被 LLM 直接消费，地址统一为 `0x` 前缀十六进制字符串
- **MCP stdio server**：`initialize` / `tools/list` / `tools/call` 全流程，8 个工具

## 安装

需要 Go 1.27+（`go.mod` 声明 `go 1.27.3`）。

```bash
git clone https://github.com/yafengabc/dasm
cd dasm
go install ./cmd/dasm
```

或本地构建：

```bash
go build -o dasm ./cmd/dasm
```

## 快速开始

```bash
# 概览：格式、架构、入口点、段表、函数/字符串数量
dasm info ./sample.exe

# 找函数
dasm list-functions ./sample.exe --filter main

# 读一个函数：基本块、指令、CFG、callee、数据引用、字符串
dasm function ./sample.exe main.main

# 从任意位置反汇编 20 条指令
dasm disasm ./sample.exe 0x401000 --count 20

# 谁调用了它 / 它引用了谁
dasm xrefs ./sample.exe main.main
dasm xrefs ./sample.exe main.main --from

# 搜函数名与字符串
dasm search ./sample.exe "unexpected EOF"

# 罗列字符串及其引用函数
dasm strings ./sample.exe --filter "http"

# 从某个函数展开调用图（深度 2）
dasm call-graph ./sample.exe --root main.main --depth 2
```

## CLI

```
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
```

参数（放在文件名前后均可）：

| 参数 | 说明 |
| --- | --- |
| `--arch <isa>` | 强制架构：`x86_16` `x86_32` `x86_64` `arm32` `thumb` `arm64` `riscv32` `riscv64`（裸二进制必需） |
| `--base <addr>` | 裸二进制的装载地址，默认 `0x1000` |
| `--format json\|text` | 输出格式，默认 `json` |
| `--text` | `--format text` 的简写 |
| `--compact` | 单行 JSON（省 token，适合喂给模型） |
| `--limit <n>` | 列表最多返回条目，默认 200 |
| `--filter <s>` | `list-functions` / `strings` 的子串过滤 |
| `--count <n>` | `disasm` 解码指令数，默认 64 |
| `--end <addr>` | `disasm` 的停止地址（不含） |
| `--root <addr\|sym>` / `--depth <n>` | `call-graph` 的根与展开深度（0 = 不限） |
| `--from` | `xrefs` 反向：列出该地址发出的引用 |
| `--no-heuristics` | 只用符号表与入口点作为函数种子 |
| `--min-string <n>` | 最短字符串长度，默认 4 |
| `--quiet` | 抑制分析告警 |
| `--version` | 打印版本号（`-v` / `version` 等价） |

`dasm --help` 打印命令与参数总览。

`<addr|sym>` 既接受 `0x401000`，也接受符号名或叶子名（`main.main`、`os.Exit`）。

### 输出示例

`dasm info`（JSON，节选）：

```json
{
  "binary": {
    "path": "./sample.exe",
    "format": "pe",
    "arch": "x86_64",
    "bits": 64,
    "os": "windows",
    "endian": "little",
    "entry": "0x14007e240",
    "entry_name": "_rt0_amd64_windows",
    "function_count": 1754,
    "string_count": 15197,
    "sections": [
      { "name": ".text", "addr": "0x140001000", "size": 594385, "perm": "r-x" },
      { "name": ".rdata", "addr": "0x140093000", "size": 810480, "perm": "r--" }
    ]
  },
  "symbols": [
    { "name": "runtime.text", "addr": "0x140001000", "kind": "func", "bind": "local" }
  ],
  "symbol_count": 2472,
  "summary": "pe x86_64 64-bit windows, 1754 functions, 15197 strings"
}
```

`dasm function --text`（节选，来自同一份 PE）：

```
function main.main at 0x140092160 (40 bytes, 3 blocks)

  block 0x140092160..0x140092166
    0x140092160    493b6610         cmp rsp, [r14+0x10]
    0x140092164    761b             jbe 0x140092181

  block 0x140092166..0x140092181
    0x140092166    55               push rbp
    0x140092167    4889e5           mov rbp, rsp
    0x14009216e    488b05631e0d00   mov rax, [rip+0xd1e63] ; -> 0x140163fd8
    0x140092175    e8e6fdffff       call 0x140091f60

  callees: 0x14007b440(runtime.morestack_noctxt.abi0) 0x140091f60(os.Exit)
```

设计约定：

- 所有地址是 `0x` 十六进制字符串，不带整数宽度歧义
- 直接分支渲染为绝对目标，PC 相对数据引用附 `; -> 0x...`
- `.debug*` / `.symtab` / `.reloc` 等链接期 section 不出现在 JSON 里
- 打包 rodata 里的超长字符串会截断为匹配窗口片段，`length` 保留原长
- `call-graph` 的 hub 函数 callers 列表限长，配 `caller_count` 给出总数
- `--limit` 对 JSON 与 `--text` 两种渲染一致生效，被裁剪时 `truncated: true` 且文本末尾追加 `... (N, showing M)`
- `call-graph` 的 `count` 是遍历到的节点总数，`nodes` 受 `--limit` 限制

## MCP server

`dasm mcp` 在 stdin/stdout 上跑 MCP：换行分隔的 JSON-RPC 2.0，无 `Content-Length` 头。
stdout 只输出协议帧，诊断信息走 stderr。

### 客户端配置

Claude Desktop / 兼容 MCP 客户端：

```json
{
  "mcpServers": {
    "dasm": {
      "command": "dasm",
      "args": ["mcp"]
    }
  }
}
```

用绝对路径更稳妥：

```json
{
  "mcpServers": {
    "dasm": {
      "command": "C:\\tools\\dasm.exe",
      "args": ["mcp"]
    }
  }
}
```

### 协议

- `initialize`：协商 `protocolVersion`（支持 `2024-11-05` / `2025-03-26` / `2025-06-18`，
  不匹配时回退到 `2024-11-05`），返回 `capabilities.tools`、`serverInfo` 与使用建议 `instructions`
- `notifications/initialized`、`ping`、`shutdown`、`resources/list`、`prompts/list`
- `tools/list` / `tools/call`
- 坏帧返回 `-32700` 且会话继续；notification 不回包；未知方法 `-32601`；
  未知工具或参数 `-32602`；工具执行失败以 `isError: true` 的内容块返回，让模型自行纠错

同一次会话内按 `path+size+mtime+arch+base+heuristics+min_string` 缓存分析结果（LRU），
对同一文件连发多个工具调用只分析一次。

### 工具

所有工具都需要 `path`；`addr` 接受地址或符号名；都支持 `format: "text"`；
`arguments` 中的未知字段会被报错而不是静默忽略。

| 工具 | 必填 | 作用 |
| --- | --- | --- |
| `dasm_info` | `path` | 容器/架构/入口点/段表/函数与字符串计数/符号样本（`limit`） |
| `dasm_list_functions` | `path` | 函数列表：地址、大小、基本块数、callee/caller（`filter`、`limit`） |
| `dasm_function` | `path`, `addr` | 单函数全量：基本块与指令、CFG 边、callee/caller、数据引用、字符串 |
| `dasm_disasm` | `path`, `addr` | 反汇编（`count`、`end`） |
| `dasm_xrefs` | `path`, `addr` | 交叉引用，`from: true` 列出该地址/函数发出的引用 |
| `dasm_strings` | `path` | 字符串及其引用函数（`filter`、`min_len`、`limit`） |
| `dasm_search` | `path`, `query` | 在函数名与字符串中做大小写不敏感子串搜索 |
| `dasm_call_graph` | `path` | 调用图（`root`、`depth`、`limit`） |

### 手工会话

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' | dasm mcp
```

```jsonc
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dasm_function","arguments":{"path":"/bin/ls","addr":"main.main","format":"text"}}}
```

典型 agent 流程：`dasm_info` 摸清目标 → `dasm_list_functions --filter` 或 `dasm_search`
定位代码 → `dasm_function` 精读 → `dasm_xrefs` / `dasm_call_graph` 追踪数据流与调用关系。

## 作用范围

- 支持：x86(16/32/64)、ARM32(ARM/Thumb)、ARM64(AArch64)、RISC-V(32/64)；ELF / PE / Mach-O / 裸二进制
- 不做：类型恢复、反编译成 C、动态执行、调试器
- 未实现：MIPS、PowerPC（架构接口已预留）

路线图见 [docs/ROADMAP.md](docs/ROADMAP.md)。

## 开发

```bash
go build ./...
go vet ./...
go test ./...
```

测试覆盖三套架构解码、四种容器 loader、函数发现与 CFG/xref、render 渲染，
以及端到端：构建真实 CLI 后交叉编译 ELF/PE/Mach-O 样本冒烟，并以子进程驱动
`dasm mcp` 完整走 initialize → tools/list → tools/call。

## License

MIT，详见 [LICENSE](LICENSE)。
