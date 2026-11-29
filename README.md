# rebug

A lightweight, x64dbg-inspired TUI debugger for Linux, written in Zig.

rebug is a terminal-native debugger with live disassembly, call-stack unwinding,
register and vector inspection, hex and memory-map views, module symbols,
hardware watchpoints and Java JIT symbol support. It talks directly to `ptrace`
and parses ELF64 files without external dependencies.

## Status

Development snapshot (`0.2.0`). Expect rough edges and an evolving interface.

## Features

- x86-64 disassembler with Intel syntax (SSE, AVX/VEX, endbr64, multi-byte NOPs)
- Attach mode (`-p PID`) using `PTRACE_SEIZE` / `PTRACE_INTERRUPT`
- Thread-aware tracing via `waitpid(-1, __WALL)`, per-thread registers and state
- Software breakpoints, hit counters and simple conditions (`b main if rax==0`)
- Hardware watchpoints through DR0-DR3 / DR7
- Step, next, until, finish, continue and counted stepping
- Async continue with `Ctrl-C` interrupt
- Call-stack unwinding through `.eh_frame` CFI/FDE
- ELF64 symbols from the main binary and all loaded modules (`.dynsym` / `.symtab`)
- Java/Minecraft JIT symbols from `/tmp/perf-<pid>.map`
- Memory-map, module, thread, vector (XMM/YMM), patch and console panes
- Stack annotations: return addresses, pointers and printable strings
- Memory read/write, byte patching with patch history and revert
- Byte/pattern search with `??` wildcards
- ASLR disabled for spawned programs (`personality(ADDR_NO_RANDOMIZE)`)
- Target output captured in a console pane
- OSC 52 clipboard copy of an address

## Build

Requires Zig 0.17.1 or newer. Linux x86-64 only.

```sh
zig build -Doptimize=ReleaseSafe
```

Run the test suite:

```sh
zig build test
```

## Usage

Spawn a program:

```sh
rebug /path/to/program [args...]
```

Attach to a running process:

```sh
rebug -p <pid>
```

Java / Minecraft mode (enables JIT symbol loading and the Java methods pane):

```sh
rebug --minecraft -p <pid>
rebug --java -p <pid>
```

For JIT method names, the target JVM must expose a perf map at
`/tmp/perf-<pid>.map` (for example via perf-map-agent). Native modules are
resolved from `/proc/<pid>/maps` and their ELF dynamic symbols automatically.

### Key bindings

| Key | Action |
| --- | --- |
| `s` / `Enter` | single step |
| `n` | step over (next) |
| `u` | run until cursor |
| `f` | run until return (finish) |
| `c` | continue |
| `b` | toggle breakpoint at cursor |
| `g` | go to address or symbol |
| `x` | open hex view at address |
| `:`, `y` | command prompt / copy address |
| `Tab` | switch disassembly / hex focus |
| `j` / `k`, arrows | move cursor |
| `J` / `K`, PageUp/PageDown | page through view |
| `o` | hex / console pane |
| `m` | modules pane |
| `t` | threads pane |
| `v` | Java JIT methods pane |
| `V` | XMM/YMM vectors and eflags |
| `S` | call stack and annotated raw stack |
| `M` | memory map pane |
| `P` | patch history pane |
| `B` | breakpoints and watchpoints pane |
| `r` | reset view to current instruction |
| `q` | quit |

While the program is running, `Ctrl-C` interrupts it.

### Commands

```
g <addr|symbol>        go to address or symbol
b [addr] [if expr]     toggle a breakpoint, optionally conditional
cond <addr> <expr>     set a breakpoint condition
bdel <n>               delete breakpoint by list number
ben|bdis <n>           enable / disable breakpoint by list number
watch <addr> [size] [rw]  add a hardware watchpoint
unwatch <dr>           remove watchpoint by debug-register index
bl                     show breakpoints
x <addr|reg>           open hex view at address
patch <addr> <hex>     write bytes and record the original
revert [n]             revert one patch or all patches
find <hex|??>          search readable memory for a byte pattern
reg <name> <value>     set a register
s [count]              single step (optionally N times)
n | next               step over
u | until [addr]       run until cursor or address
f | finish             run until return
c | continue           continue execution
maps | modules         refresh / show memory map or modules
java | reload          refresh JIT symbols and modules
threads                show threads
copy [addr]            copy address with OSC 52
reset                  reset view to RIP
quit                   exit
```

Addresses accept `0x` hex, decimal, symbols, `symbol+offset` and register names
such as `rip`, `rsp` or `$rax`. Conditions support register or numeric operands
with `==`, `!=`, `<`, `<=`, `>` and `>=`.

## Layout

```
src/main.zig       CLI entry, attach/spawn argument handling
src/app.zig        TUI application, panes and command handling
src/term.zig       raw terminal, ANSI screen buffer and key decoding
src/debugger.zig   ptrace, threads, breakpoints, watchpoints and memory
src/elf.zig        ELF64 parser, segments, sections, symbols
src/modules.zig    /proc/pid/maps modules, .dynsym and perf-map symbols
src/unwind.zig     .eh_frame CIE/FDE parsing and stack unwinding
src/disasm.zig     x86-64 instruction decoder and Intel-syntax formatter
```

## Limitations

- x86-64 Linux only
- Software breakpoints and x86 debug-register watchpoints only
- No DWARF source-level stepping or source pane yet
- Follow-fork memory access is not implemented
- No core-dump loading or batch mode yet
- Inferior stdin is connected to `/dev/null`

## License

MIT
