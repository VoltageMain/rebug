# rebug

A lightweight, x64dbg-inspired TUI debugger for Linux, written in Zig.

rebug is a terminal-native debugger with a disassembly view, live register
inspection, a memory hex editor/dump, software breakpoints and symbol
resolution from ELF files.

## Status

Work in progress. The project is under active development.

## Features

- x86-64 disassembler (Intel syntax)
- Interactive TUI with disassembly, registers and hex dump panes
- Software breakpoints (`int3`)
- Single-step and continue execution through `ptrace`
- ELF64 symbol and section parsing
- Memory reading/writing through `/proc/<pid>/mem`
- Command line for quick navigation and actions

## Build

Requires Zig 0.17.1 or newer.

```sh
zig build -Doptimize=ReleaseSafe
./zig-out/bin/rebug ./program
```

## Usage

```sh
rebug <program> [args...]
```

Run `zig build run -- <program>` during development.

### Key bindings

| Key | Action |
| --- | --- |
| `s` | single step |
| `c` | continue |
| `b` | toggle breakpoint at cursor |
| `g` | go to address (command prompt) |
| `:`, `Enter` | command prompt |
| `Tab` | switch focus |
| `j` / `k`, arrows | move cursor |
| `J` / `K`, PageUp/PageDown | scroll |
| `r` | reset view to current instruction |
| `q` | quit |

### Commands

```
g <addr>        go to address or symbol
b <addr>        toggle breakpoint
break <addr>    toggle breakpoint
step            single step
continue        continue execution
x <addr>        dump memory at address
regs            show registers
reset           reset view to RIP
quit            exit
```

## License

MIT
