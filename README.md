# rebug

A lightweight, x64dbg-inspired TUI debugger for Linux, written in Zig.

rebug is a terminal-native debugger with a live disassembly view, register and
stack inspection, a memory hex view, breakpoints, symbol resolution and memory
patching. It talks directly to `ptrace` and reads ELF64 files without external
dependencies.

## Status

Early development (`0.1.0`). Expect rough edges and an evolving interface.

## Features

- x86-64 disassembler with Intel syntax (SSE, AVX/VEX, endbr64, multi-byte NOPs)
- Three-pane TUI: disassembly, registers/stack and hex dump
- Software breakpoints (`int3`) with step-over-on-continue handling
- Step, step over (`next`), run until return (`finish`) and continue
- Async continue with `Ctrl-C` interrupt
- ELF64 symbols, PIE load-base detection and automatic stop at entry point
- Memory read/write through `/proc/<pid>/mem`
- Hex navigation and byte patching
- Captured inferior output in a console pane
- Symbol names in disassembly and branch annotations

## Build

Requires Zig 0.17.1 or newer. Linux x86-64 only.

```sh
zig build -Doptimize=ReleaseSafe
./zig-out/bin/rebug /path/to/program
```

Run the test suite:

```sh
zig build test
```

## Usage

```sh
rebug <program> [args...]
```

rebug starts the program under `ptrace`, resolves its load base, sets a
temporary entry breakpoint and stops at the program entry point.

### Key bindings

| Key | Action |
| --- | --- |
| `s` / `Enter` | single step |
| `n` | step over (next) |
| `f` | run until return (finish) |
| `c` | continue |
| `b` | toggle breakpoint at cursor |
| `g` | go to address or symbol |
| `x` | open hex view at address |
| `o` | toggle hex / console pane |
| `:` | command prompt |
| `Tab` | switch disassembly / hex focus |
| `j` / `k`, arrows | move cursor |
| `J` / `K`, PageUp/PageDown | page through view |
| `h` / `l` | focus disassembly / hex |
| `r` | reset view to current instruction |
| `?` | show quick help |
| `q` | quit |

While the program is running, `Ctrl-C` interrupts it.

### Commands

```
g <addr|symbol>       go to address or symbol
b [addr]              toggle a breakpoint
x <addr|reg>          open hex view at address
patch <addr> <hex>    write bytes to memory
reg <name> <value>    set a register
s | step              single step
n | next              step over
f | finish            run until return
c | continue          continue execution
r | reset             reset view to RIP
quit                  exit
```

Addresses accept `0x` hex, decimal, symbols, `symbol+offset` and register names
such as `rip` or `rsp`. Values can use any of the same forms.

## Layout

```
src/main.zig       CLI entry and target resolution
src/app.zig        TUI application, layout and command handling
src/term.zig       raw terminal, ANSI screen buffer and key decoding
src/debugger.zig   ptrace wrapper, registers, memory and breakpoints
src/elf.zig        ELF64 parser, symbols and segment mapping
src/disasm.zig     x86-64 instruction decoder and Intel-syntax formatter
```

## Limitations

- x86-64 Linux only
- Software breakpoints only
- No DWARF/source-level debugging
- No multi-thread-aware tracing yet
- Inferior stdin is connected to `/dev/null`

## License

MIT
