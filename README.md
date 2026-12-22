# rebug

A lightweight, x64dbg-inspired TUI debugger for Linux, written in Zig.

rebug is a terminal-native debugger with live disassembly, call-stack unwinding,
register and vector inspection, hex and memory-map views, module symbols,
hardware watchpoints and Java JIT symbol support. It talks directly to `ptrace`
and parses ELF64 files without external dependencies.

## Status

Stable release (`1.0.0`). Expect rough edges in new features and an evolving interface.

## Features

- x86-64 disassembler with Intel syntax (SSE, AVX/VEX, endbr64, multi-byte NOPs)
- Attach mode (`-p PID`) using `PTRACE_SEIZE` / `PTRACE_INTERRUPT`
- Thread-aware tracing via `waitpid(-1, __WALL)`, per-thread registers and state
- Software breakpoints, hit counters and simple conditions (`b main if rax==0`)
- Hardware watchpoints through DR0-DR3 / DR7
- Step, next, until, finish, continue and counted stepping
- Async continue with `Ctrl-C` interrupt
- Call-stack unwinding through `.eh_frame` CFI/FDE
- DWARF `.debug_line` source locations, source pane and source-line stepping
- DWARF local variables and parameters pane (`locals` / `Z`)
- Source breakpoints by `file:line` and `b <file>:<line>`
- ELF64 symbols from the main binary and all loaded modules (`.dynsym` / `.symtab`)
- Java/Minecraft JIT symbols from the bundled JVMTI agent (`/tmp/rebug-java-<pid>.map`) and `/tmp/perf-<pid>.map`
- Automatic JVMTI agent loading via `jcmd` when attaching with `--java`, and agent injection when spawning JVMs
- Memory-map, module, thread, vector (XMM/YMM), patch and console panes
- Stack annotations: return addresses, pointers and printable strings
- Memory read/write, byte patching with patch history and revert
- Byte/pattern search with `??` wildcards
- ASLR disabled for spawned programs (`personality(ADDR_NO_RANDOMIZE)`)
- Target output captured in a console pane
- Batch/script mode (`--batch`, `-ex`, `-x`) for reproducible sessions and CI
- Restart with breakpoints and watchpoints preserved
- Follow-exec for launchers and self-exec programs, with image/module refresh
- Follow-fork in parent or child mode, with breakpoints removed from detached processes
- Thread switching (`thread <tid|index>`) with per-thread registers/stacks
- Cross-reference search (`xref <addr|symbol>`) with an xref pane
- Session save/load, command history and thread names
- Plain line-based CLI/REPL mode (`--cli`) for scripts, CI and AI agents
- Core dump loading (`--core`) in TUI, CLI and batch mode
- OSC 52 clipboard copy of an address

## Build

Requires Zig 0.17.1 or newer. Linux x86-64 only.

```sh
zig build -Doptimize=ReleaseSafe
```

Build the JVMTI Java agent (requires `gcc` and a JDK with `include/jvmti.h`;
set `JAVA_HOME` if `javac` is not on `PATH`):

```sh
./agent/build.sh
```

This produces `agent/librebug_agent.so`. The release archive ships the built
library next to the `rebug` binary.

Run the test suite:

```sh
zig build test
```

Plain CLI smoke test:

```sh
printf 'b main\nrun\nbt\nquit\n' | rebug --cli ./program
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

Java / Minecraft mode (enables the Java methods pane and pass-through of JVM
internal signals such as `SIGSEGV`):

```sh
rebug --minecraft -p <pid>
rebug --java -p <pid>
rebug --java /usr/bin/java -jar app.jar
```

On attach, rebug loads `librebug_agent.so` into the JVM with `jcmd
JVMTI.agent_load` before taking control. For a spawned JVM, the agent path is
injected through `JAVA_TOOL_OPTIONS`. The agent writes JIT method ranges to
`/tmp/rebug-java-<pid>.map`, which rebug merges with `/tmp/perf-<pid>.map`.
Agent discovery checks `REBUG_AGENT`, the directory of the `rebug` binary, and
`agent/librebug_agent.so` in the current directory. You can also load it on
demand from a debugger session with `java-agent`.

Core dump inspection (read-only; TUI, CLI and batch):

```sh
rebug --core crash.core
rebug --core crash.core --exe ./program
printf 'bt\nregs\nx rsp 64\ndisasm rip 8\nquit\n' | rebug --cli --core crash.core
```

Core mode loads registers from `NT_PRSTATUS`, vector state from `NT_FPREGSET` /
`NT_X86_XSTATE`, mappings from `NT_FILE` and file-backed code from the mapped
files on disk. Live commands such as step/continue/breakpoints are disabled.

Plain terminal / REPL mode (no TUI, no ANSI alternate screen):

```sh
rebug --cli /path/to/program
rebug --cli -p <pid>
```

When stdin is not a TTY, prompts and the banner are suppressed, so the mode is
safe for piping and AI agents:

```sh
printf 'b main\nrun\nregs\nbt\nwhere\nquit\n' | rebug --cli /path/to/program
```

Batch mode:

```sh
rebug --batch -ex 'b main' -ex run -ex regs -ex bt /path/to/program
rebug --batch -x session.rebug /path/to/program
```

Script files contain one command per line; empty lines and lines starting with
`#` are ignored.

Native modules are resolved from `/proc/<pid>/maps` and their ELF dynamic
symbols automatically. If the JVMTI agent cannot be loaded, rebug still reads
`/tmp/perf-<pid>.map` (for example from perf-map-agent). Java symbols can be
addressed by method name, class name, or dotted display names such as
`pkg.Class.method`.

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
| `d` | source pane |
| `o` | hex / console pane |
| `m` | modules pane |
| `t` | threads pane |
| `v` | Java JIT methods pane |
| `V` | XMM/YMM vectors and eflags |
| `S` | call stack and annotated raw stack |
| `Z` | locals and parameters pane |
| `M` | memory map pane |
| `P` | patch history pane |
| `L` | step to next source line |
| `T` | source step (into calls) |
| `X` | xref pane |
| `R` | restart spawned program |
| `B` | breakpoints and watchpoints pane |
| `r` | reset view to current instruction |
| `q` | quit |

While the program is running, `Ctrl-C` interrupts it.

### CLI commands

The plain CLI supports the same commands as batch mode plus text output helpers:
`help`, `info`, `modules`, `maps`, `breakpoints`, `disasm <addr> [count]`,
`console`, `java`, `java-agent`, `set follow-exec on|off`,
`set pass-signals on|off`, `show follow-exec`, and `show pass-signals`.

Target output is captured in CLI mode and can be printed with `console`.

### Commands

```
g <addr|symbol>        go to address or symbol
b [addr|file:line] [if expr]  toggle a breakpoint, optionally conditional
cond <addr> <expr>     set a breakpoint condition
bdel <n>               delete breakpoint by list number
ben|bdis <n>           enable / disable breakpoint by list number
watch <addr> [size] [rw]  add a hardware watchpoint
unwatch <dr>           remove watchpoint by debug-register index
bl                     show breakpoints
x <addr|reg>           open hex view at address
source | src           show source pane
where                  print current file:line
locals | vars          show local variables and parameters
restart                restart and re-apply breakpoints/watchpoints
patch <addr> <hex>     write bytes and record the original
revert [n]             revert one patch or all patches
find <hex|??>          search readable memory for a byte pattern
reg <name> <value>     set a register
s [count]              single step (optionally N times)
n | next               step over
line | nl | nextline   step to next source line
sline | step-line      source step into calls
thread <tid|index>     switch current thread
xref <addr|symbol>     find code references to an address
threads                list threads and names
set follow-exec on|off follow exec events
set follow-fork parent|child  choose forked process to follow
set pass-signals on|off  pass program signals (auto-enabled for Java mode)
show follow-exec | show follow-fork | show pass-signals  show settings
save <file>            save breakpoints/watchpoints
load <file>            load commands from a file
u | until [addr]       run until cursor or address
f | finish             run until return
c | continue           continue execution
maps | modules         refresh / show memory map or modules
java | jmethods        refresh / list JIT methods
java-agent | jattach   load the JVMTI agent into the stopped process
reload                 refresh modules and JIT symbols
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
src/modules.zig    /proc/pid/maps modules, .dynsym and perf/JVMTI map symbols
src/java.zig       JVMTI agent discovery, jcmd loading and spawn env injection
src/unwind.zig     .eh_frame CIE/FDE parsing and stack unwinding
src/dwarf.zig      DWARF .debug_line, .debug_info locals and types
src/locals.zig     local variable location evaluation and formatting
src/batch.zig      headless command/script runner
src/disasm.zig     x86-64 instruction decoder and Intel-syntax formatter
agent/rebug_agent.c JVMTI native agent for Java compiled-method maps
agent/build.sh     builds agent/librebug_agent.so
```

## Core dumps

rebug parses ELF64 x86-64 core files directly (`NT_PRSTATUS`, `NT_FPREGSET`,
`NT_X86_XSTATE`, `NT_AUXV`, `NT_FILE` and `PT_LOAD`). Stack unwinding via
`.eh_frame`, symbolization, source locations, disassembly, xrefs and memory
search all work in core mode. The core session is read-only.

## Limitations

- x86-64 Linux only
- Software breakpoints and x86 debug-register watchpoints only
- DWARF locals support common location expressions (fbreg, breg, reg, addr, CFA) and scalar/pointer types
- Follow-fork supports both parent and child modes; the non-followed process is detached safely
- Follow-exec is supported
- Core dump sessions are read-only (no live stepping/breakpoints)
- Inferior stdin is connected to `/dev/null`
- Java agent loading needs `jcmd` from a JDK on `PATH` and a built `librebug_agent.so`
- Java mode passes program signals to the JVM by default (disable with `set pass-signals off`)

## License

MIT
