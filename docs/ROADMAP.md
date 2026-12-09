# dasm Roadmap

`dasm` 是一个 AI 原生（AI-native）反汇编分析器：以**函数**为单位理解二进制，输出
JSON-first 的结构化结果，并通过 **MCP (stdio)** 暴露给 AI agent 直接调用。

核心目标：

- 多架构：x86(16/32/64)、ARM32(ARM/Thumb)、ARM64(AArch64)、RISC-V(32/64)
- 以函数为中心建模：函数发现 → 基本块 / CFG → call graph → xref → 字符串引用
- JSON-first：所有输出默认可被机器/LLM 直接消费（地址统一为 `0x` 十六进制字符串）
- MCP stdio server：`initialize` / `tools/list` / `tools/call` 全流程

## 架构分层

```
cmd/dasm            CLI: info/list-functions/function/disasm/strings/xrefs/search/call-graph/mcp
  └── internal/mcpserver   JSON-RPC 2.0 over stdio, 8 个 tool 封装 analyzer
        └── internal/render   JSON/文本 wire 格式，CLI 与 MCP 共用
        └── internal/analyzer  函数发现、递归下降、CFG、call graph、xref、字符串
              ├── internal/loader   ELF / PE / Mach-O / RAW → Image（段、符号、入口点、架构探测）
              └── internal/arch     统一 Instruction 抽象 + x86 / arm32(ARM,Thumb) / arm64 / riscv 解码器
```

## 阶段

### P0 脚手架
- go.mod、目录结构、本 ROADMAP
- 依赖：`golang.org/x/arch`（x86asm / armasm / arm64asm / riscv64asm）

### P1 arch 抽象层
- `arch.ISA`（x86_16/x86_32/x86_64/arm32/thumb/arm64/riscv32/riscv64）
- `arch.Insn`：地址、长度、字节、助记符、反汇编文本、控制流类别、分支目标、数据引用
- `arch.Flow`：seq / jump / cond / call / indirect jump / indirect call / ret / trap / syscall
- `arch.For(isa)` 返回解码器

### P2 x86 解码器
- 基于 `golang.org/x/arch/x86/x86asm`，支持 16/32/64 位
- 控制流分类：`jmp/jcc/call/ret/loop/int/syscall/ud2/hlt/iret`
- PC 相对内存引用（`lea rax, [rip+0x...]`）解析为绝对数据地址

### P3 arm32 / thumb 解码器
- ARM 状态：基于 `armasm`，按条件后缀（`bne`、`bls`…）分类控制流，处理 `bx lr`、`pop {..,pc}`、`ldr pc, [...]`
- Thumb 状态：手写 16 位 Thumb-1 全表 + 32 位 Thumb-2 主要编码（含 IT 块、扩展寄存器、多寄存器传送），控制流（`b`、`bcc`、`cbz/cbnz`、`bl`、`blx`、`bx`、`svc/udf`），PC 相对 literal 载入得到数据引用

### P3b arm64 解码器
- 基于 `arm64asm`，GNU 语法输出；`b/bl/b.cond/cbz/cbnz/tbz/tbnz` 给出绝对目标
- `br x30`/`ret*` 归为 ret，`br` 归为间接跳转，`blr*` 为间接调用，`svc/hvc/smc` 为 syscall，`brk/hlt/udf` 为 trap
- PC 相对引用：`ldr` literal → litpool，`adr`/`adrp` → data（`Via` 区分 pc-rel/adr/adrp）

### P4 RISC-V 解码器（32/64）
- 基于 `riscv64asm`（含 RVC 压缩指令）
- 控制流：`beq/bne/blt/bge/bltu/bgeu`、`jal`、`jalr`、`c.j/c.jal/c.jr/c.jalr/c.beqz/c.bnez`、`ecall/ebreak`

### P5 loader
- `debug/elf`：`EM_386/EM_X86_64/EM_ARM/EM_AARCH64/EM_RISCV`，符号表 + 动态符号表，段权限，Thumb 入口点（entry bit0）
- `debug/pe`：i386/amd64/ARMNT/ARM64(0xAA64)/RISCV，段 + 导出表 + COFF 符号
- `debug/macho`：x86/x86_64/arm/arm64，段页保护 + section 属性（`S_ATTR_PURE_INSTRUCTIONS`/`SOME_INSTRUCTIONS`）共同判定可执行；符号按 `N_TYPE` 掩码分类、`N_EXT`/`N_PEXT` 定 bind；入口点优先 `LC_MAIN`，缺失时回退 `LC_UNIXTHREAD` 线程态 PC
- RAW：裸二进制 + 显式 `--arch --base`，缺省按字节模式启发式探测
- `Image`：地址空间读、段/符号/函数符号查询、可执行段枚举

### P6 analyzer
- 函数种子：函数符号 → 导出 → 入口点 → 启发式（x86 序言、ARM `push{...,lr}` / arm64 `stp x29,x30,[sp,#-N]!`、`str x30,[sp,#-N]!`、`sub sp,sp,#N`、RISC-V 序言）
- 递归下降：解码 → 跟随直接跳转/条件分支/call，遇到 `ret`/`trap`/跳转到已知函数边界结束
- 基本块 + CFG 边（taken / fallthrough / call / return）
- Call graph（callee/caller 双向）
- Xref：code→code（call/jump）、code→data（PC 相对引用、字面量池）
- 字符串：ASCII/UTF-16LE 扫描，函数级字符串引用
- 未知区域线性扫描兜底（`--no-heuristics` 可关闭）

### P7 输出与 CLI
- JSON（默认，`--compact` 单行）与文本（`--text`）两种渲染；地址统一 `0x` 十六进制字符串
- `internal/render` 负责所有 wire 格式，CLI 与 MCP server 共用同一套结构体
- 地址与助记符注解：直接分支渲染成绝对目标（`jbe 0x140194d71`），PC 相对数据引用附 `; -> 0x...`
- 元数据裁剪：payload 里隐藏 `.debug*`/`.symtab`/`.reloc` 等链接期 section；超长字符串截断为窗口片段（`length` 保留原长）
- `call-graph` 对 hub 函数的 callers 列表限长并给出 `caller_count`；`count` 是遍历到的节点总数，`nodes` 受 `--limit` 裁剪并置 `truncated`
- `--limit` / `--filter` 在 JSON 与 `--text` 两种渲染下语义一致，文本模式以 `... (N, showing M)` 标注裁剪
- 子命令：`info` / `list-functions` / `function` / `disasm` / `strings` / `xrefs` / `search` / `call-graph` / `mcp`
- 关键参数：`--arch` `--base` `--limit` `--filter` `--count` `--end` `--root` `--depth` `--from` `--no-heuristics` `--min-string` `--compact` `--quiet` `--version`

### P8 MCP stdio server
- JSON-RPC 2.0 + 换行分隔帧，`initialize`（含 `protocolVersion` 协商与回退、capabilities、serverInfo、instructions）
- `tools/list` / `tools/call` / `ping` / `shutdown` / `notifications/initialized` / `resources/list` / `prompts/list`
- 错误处理：坏帧返回 `-32700` 且不中断会话；notification 不回包；未知方法 `-32601`；未知工具/参数 `-32602`；工具内部失败以 `isError: true` 的内容返回
- 工具集（8 个）：`dasm_info`、`dasm_list_functions`、`dasm_function`、`dasm_disasm`、`dasm_xrefs`、`dasm_strings`、`dasm_search`、`dasm_call_graph`；全部支持 `format: "text"`，`arguments` 拒绝未知字段
- 按 `path+size+mtime+arch+base+heuristics+min_string` 缓存分析结果（LRU，默认 8 项），一次会话内多个工具调用共享同一次分析
- `dasm mcp` 即服务器入口，客户端配置为 command `dasm`、args `["mcp"]`

### P9 测试与文档
- 单测：x86/ARM32/ARM64/RISC-V 解码、loader（ELF/PE/Mach-O/RAW）、函数发现与 CFG/xref、render 渲染、MCP 会话
- 端到端：`go build` 出真实二进制后交叉编译 ELF/PE/Mach-O 样本冒烟（amd64 与 arm64 各一套）；以子进程驱动 `dasm mcp` 完整走 initialize → tools/list → tools/call
- README、ROADMAP 与实现保持一致

## 非目标（当前版本）

- 不做类型恢复 / 反编译为 C
- 不做动态执行、不做调试器
- 不做 MIPS / PowerPC（架构接口已预留）
