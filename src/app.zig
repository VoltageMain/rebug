const std = @import("std");
const linux = std.os.linux;
const term = @import("term.zig");
const debugger = @import("debugger.zig");
const elfmod = @import("elf.zig");
const disasm = @import("disasm.zig");
const modulesmod = @import("modules.zig");
const unwind = @import("unwind.zig");
const localsmod = @import("locals.zig");
const java = @import("java.zig");

const Focus = enum {
    disasm,
    hex,
};

const BottomMode = enum {
    hex,
    console,
    modules,
    threads,
    java,
    breakpoints,
    stack,
    maps,
    vectors,
    patches,
    source,
    xref,
    locals,
};

const Patch = struct {
    addr: u64,
    original: []u8,
    patched: []u8,
};

pub const App = struct {
    allocator: std.mem.Allocator,
    terminal: term.Terminal,
    screen: term.Screen = .{},
    dbg: debugger.Debugger = .{},
    elf_data: []u8,
    elf: elfmod.Elf,
    target: [:0]const u8,
    base: u64 = 0,
    entry: u64 = 0,
    attached: bool = false,
    spawn_argv: [*:null]const ?[*:0]const u8 = undefined,
    spawn_envp: [*:null]const ?[*:0]const u8 = undefined,

    focus: Focus = .disasm,
    cursor: u64 = 0,
    hex_addr: u64 = 0,

    cmd: [256]u8 = @splat(0),
    cmd_len: usize = 0,
    cmd_active: bool = false,
    history: [64][192]u8 = @splat(@splat(0)),
    history_lens: [64]u16 = @splat(0),
    history_count: usize = 0,
    history_pos: usize = 0,

    status: [256]u8 = @splat(0),
    status_len: usize = 0,

    modules: modulesmod.Modules,
    java_mode: bool = false,
    minecraft: bool = false,

    out_fd: linux.fd_t = -1,
    console: [8192]u8 = @splat(0),
    console_len: usize = 0,
    patches: std.ArrayList(Patch) = .empty,

    bottom: BottomMode = .hex,
    java_scroll: usize = 0,
    maps_scroll: usize = 0,
    vec_scroll: usize = 0,
    panel_scroll: usize = 0,
    xrefs: [64]u64 = @splat(0),
    xref_count: usize = 0,

    running: bool = true,
    size: term.Size = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        target: ?[:0]const u8,
        attach_pid: ?linux.pid_t,
        core_path: ?[]const u8,
        argv: [*:null]const ?[*:0]const u8,
        envp: [*:null]const ?[*:0]const u8,
        java_mode: bool,
        minecraft: bool,
    ) !App {
        var terminal = try term.Terminal.init();
        errdefer terminal.deinit();

        if (core_path) |cp| {
            return initCore(allocator, terminal, cp, target, java_mode, minecraft);
        }

        var dbg = debugger.Debugger.init(allocator);
        errdefer dbg.deinit(allocator);
        dbg.setPassSignals(java_mode);

        var data: []u8 = undefined;
        var elf: elfmod.Elf = undefined;
        var path: [:0]const u8 = undefined;
        var attached = false;

        var pipe_fds = [2]linux.fd_t{ -1, -1 };
        errdefer {
            if (pipe_fds[0] >= 0) _ = linux.close(pipe_fds[0]);
            if (pipe_fds[1] >= 0) _ = linux.close(pipe_fds[1]);
        }

        if (attach_pid) |pid| {
            attached = true;
            path = try readExePath(allocator, pid);
            errdefer allocator.free(path);

            data = try debugger.Debugger.readFileAlloc(allocator, path, 256 * 1024 * 1024);
            errdefer allocator.free(data);

            elf = try elfmod.Elf.init(allocator, data);
            errdefer elf.deinit(allocator);

            try dbg.attach(allocator, pid);
        } else {
            path = target.?;

            data = try debugger.Debugger.readFileAlloc(allocator, path, 256 * 1024 * 1024);
            errdefer allocator.free(data);

            elf = try elfmod.Elf.init(allocator, data);
            errdefer elf.deinit(allocator);

            if (linux.errno(linux.pipe(&pipe_fds)) == .SUCCESS) {
                const fl = linux.fcntl(pipe_fds[0], linux.F.GETFL, 0);
                if (linux.errno(fl) == .SUCCESS) {
                    const nonblock: u32 = @bitCast(linux.O{ .NONBLOCK = true });
                    _ = linux.fcntl(pipe_fds[0], linux.F.SETFL, fl | nonblock);
                }
            }

            try dbg.spawn(path.ptr, argv, envp, pipe_fds[1]);
            if (pipe_fds[1] >= 0) {
                _ = linux.close(pipe_fds[1]);
                pipe_fds[1] = -1;
            }
        }

        var app = App{
            .allocator = allocator,
            .terminal = terminal,
            .dbg = dbg,
            .elf_data = data,
            .elf = elf,
            .target = path,
            .attached = attached,
            .spawn_argv = argv,
            .spawn_envp = envp,
            .modules = modulesmod.Modules.init(allocator),
            .java_mode = java_mode,
            .minecraft = minecraft,
            .out_fd = pipe_fds[0],
        };
        app.size = terminal.size;
        if (java_mode) app.bottom = .java;
        app.refreshModules();
        app.base = app.findBase() orelse 0;
        app.entry = app.base + app.elf.entry;

        if (attached) {
            app.cursor = app.dbg.regs.rip;
            app.hex_addr = app.cursor & ~@as(u64, 0xF);
            app.setStatusFmt("attached to pid {d} at 0x{x}", .{ app.dbg.pid, app.dbg.regs.rip });
        } else {
            try app.runToEntry();
            app.refreshModules();
            app.cursor = if (app.dbg.state == .stopped) app.dbg.regs.rip else app.entry;
            app.hex_addr = app.cursor & ~@as(u64, 0xF);
            if (app.dbg.state == .stopped) {
                app.setStatusFmt("stopped at 0x{x}", .{app.dbg.regs.rip});
            } else {
                app.describeStop(.none);
            }
        }

        return app;
    }

    fn initCore(
        allocator: std.mem.Allocator,
        terminal: term.Terminal,
        core_path: []const u8,
        exe_override: ?[:0]const u8,
        java_mode: bool,
        minecraft: bool,
    ) !App {
        var dbg = debugger.Debugger.init(allocator);
        errdefer dbg.deinit(allocator);
        dbg.setPassSignals(java_mode);

        const exe_path = try dbg.loadCore(core_path, if (exe_override) |e| e else null);
        errdefer allocator.free(exe_path);

        const data = try debugger.Debugger.readFileAlloc(allocator, exe_path, 512 * 1024 * 1024);
        errdefer allocator.free(data);
        var elf = try elfmod.Elf.init(allocator, data);
        errdefer elf.deinit(allocator);

        var app = App{
            .allocator = allocator,
            .terminal = terminal,
            .dbg = dbg,
            .elf_data = data,
            .elf = elf,
            .target = exe_path,
            .modules = modulesmod.Modules.init(allocator),
            .java_mode = java_mode,
            .minecraft = minecraft,
            .out_fd = -1,
        };
        app.size = terminal.size;
        app.modules.refreshFromMapsText(dbg.coreMaps(), dbg.pid) catch {};
        app.base = app.findBase() orelse 0;
        app.entry = app.base + app.elf.entry;
        app.cursor = app.dbg.regs.rip;
        app.hex_addr = app.cursor & ~@as(u64, 0xF);
        if (java_mode) {
            app.bottom = .java;
        } else if (app.modules.location(app.cursor) != null) {
            app.bottom = .source;
        }
        app.setStatusFmt("core pid {d} rip 0x{x}", .{ app.dbg.pid, app.dbg.regs.rip });
        return app;
    }

    fn refreshModules(self: *App) void {
        if (self.dbg.core_mode) {
            self.modules.refreshFromMapsText(self.dbg.coreMaps(), self.dbg.pid) catch {};
        } else {
            self.modules.refresh(self.dbg.pid) catch {};
        }
    }

    fn coreBlocked(self: *App) bool {
        if (self.dbg.core_mode) {
            self.setStatus("not available in core mode");
            return true;
        }
        return false;
    }

    fn runToEntry(self: *App) !void {
        if (self.dbg.state != .stopped) return;
        if (self.base == 0 and self.elf.isPie()) {
            self.setStatus("could not resolve load base; staying at loader entry");
            return;
        }
        if (self.dbg.regs.rip == self.entry) return;

        _ = self.dbg.toggleBreakpoint(self.allocator, self.entry) catch {
            self.setStatus("could not set entry breakpoint");
            return;
        };
        const reason = self.dbg.cont() catch {
            self.setStatus("could not continue to entry point");
            return;
        };
        self.dbg.removeBreakpoint(self.entry) catch {};
        self.dbg.clearPending();
        self.describeStop(reason);
    }

    pub fn deinit(self: *App) void {
        if (self.out_fd >= 0) {
            _ = linux.close(self.out_fd);
            self.out_fd = -1;
        }
        if (self.dbg.pid > 0 and self.dbg.state != .exited and self.dbg.state != .signalled) {
            self.dbg.kill();
        }
        for (self.patches.items) |p| {
            self.allocator.free(p.original);
            self.allocator.free(p.patched);
        }
        self.patches.deinit(self.allocator);
        self.dbg.deinit(self.allocator);
        self.modules.deinit();
        self.elf.deinit(self.allocator);
        self.allocator.free(self.elf_data);
        self.allocator.free(self.target);
        self.terminal.deinit();
    }

    pub fn run(self: *App) !void {
        self.terminal.enterAlternate();
        defer self.terminal.leaveAlternate();

        try self.render();
        while (self.running) {
            const key = self.terminal.readKey();
            self.handleKey(key) catch |err| {
                self.setStatusFmt("error: {s}", .{@errorName(err)});
            };
            if (self.running) try self.render();
        }
    }

    fn findBase(self: *App) ?u64 {
        if (self.dbg.core_mode) {
            const name = std.fs.path.basename(self.target);
            for (self.modules.files.items) |f| {
                if (std.mem.eql(u8, std.fs.path.basename(f.path), name)) return f.base;
            }
            return 0;
        }
        if (!self.elf.isPie()) return 0;

        var path_buf: [64]u8 = @splat(0);
        const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/maps", .{self.dbg.pid}) catch return null;
        const maps = debugger.Debugger.readFileAlloc(self.allocator, path, 16 * 1024 * 1024) catch return null;
        defer self.allocator.free(maps);

        const target_name = std.fs.path.basename(self.target);
        var lines = std.mem.splitScalar(u8, maps, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            var fields = std.mem.tokenizeAny(u8, line, " \t");
            const range = fields.next() orelse continue;
            _ = fields.next() orelse continue;
            const offset = fields.next() orelse continue;
            _ = fields.next() orelse continue;
            _ = fields.next() orelse continue;
            const pathname = std.mem.trim(u8, fields.rest(), " \t");
            if (pathname.len == 0) continue;
            const name = std.fs.path.basename(pathname);
            if (!std.mem.eql(u8, name, target_name)) continue;
            if (!std.mem.eql(u8, offset, "00000000")) continue;

            const dash = std.mem.indexOfScalar(u8, range, '-') orelse continue;
            return std.fmt.parseInt(u64, range[0..dash], 16) catch null;
        }
        return null;
    }

    fn handleKey(self: *App, key: term.Key) !void {
        if (self.cmd_active) {
            self.handleCommandKey(key);
            return;
        }

        switch (key) {
            .char => |c| switch (c) {
                'q' => self.running = false,
                's' => try self.doStep(),
                'c' => try self.doContinue(),
                'u' => try self.doUntilCursor(),
                'n' => try self.doNext(),
                'f' => try self.doFinish(),
                'b' => try self.toggleBreakpointAt(self.cursor),
                'g' => self.startCommand("g "),
                ':' => self.startCommand(""),
                'x' => self.startCommand("x "),
                'r' => self.resetView(),
                'y' => self.copyToClipboard(self.cursor),
                'R' => self.restart() catch |err| self.setStatusFmt("restart failed: {s}", .{@errorName(err)}),
                'L' => self.doLineNext() catch |err| self.setStatusFmt("line step failed: {s}", .{@errorName(err)}),
                'T' => self.doLineStep() catch |err| self.setStatusFmt("line step failed: {s}", .{@errorName(err)}),
                'Z' => self.bottom = if (self.bottom == .locals) .hex else .locals,
                'o' => self.bottom = if (self.bottom == .console) .hex else .console,
                'm' => self.bottom = if (self.bottom == .modules) .hex else .modules,
                't' => self.bottom = if (self.bottom == .threads) .hex else .threads,
                'v' => self.bottom = if (self.bottom == .java) .hex else .java,
                'B' => self.bottom = if (self.bottom == .breakpoints) .hex else .breakpoints,
                'S' => self.bottom = if (self.bottom == .stack) .hex else .stack,
                'M' => self.bottom = if (self.bottom == .maps) .hex else .maps,
                'P' => self.bottom = if (self.bottom == .patches) .hex else .patches,
                'X' => self.bottom = if (self.bottom == .xref) .hex else .xref,
                'd' => self.bottom = if (self.bottom == .source) .hex else .source,
                'V' => self.bottom = if (self.bottom == .vectors) .hex else .vectors,
                'j' => self.moveDown(),
                'k' => self.moveUp(),
                'J' => self.pageDown(),
                'K' => self.pageUp(),
                'h' => self.setFocus(.disasm),
                'l' => self.setFocus(.hex),
                '?' => self.setStatus("s step  n next  f finish  c continue  b break  g goto  o console  : cmd  q quit"),
                else => {},
            },
            .ctrl => |c| switch (c) {
                3, 4 => self.running = false,
                else => {},
            },
            .up => if (self.focus == .disasm) self.moveUp() else self.hexMove(-1),
            .down => if (self.focus == .disasm) self.moveDown() else self.hexMove(1),
            .left => self.hexMove(-1),
            .right => self.hexMove(1),
            .page_up => {
                if (self.bottom == .java) {
                    self.java_scroll -|= self.hexRows();
                } else if (self.bottom == .maps) {
                    self.maps_scroll -|= self.hexRows();
                } else if (self.bottom == .vectors) {
                    self.vec_scroll -|= self.hexRows();
                } else if (self.isListPanel()) {
                    self.panel_scroll -|= self.hexRows();
                } else if (self.focus == .disasm) {
                    self.pageUp();
                } else {
                    self.hexPage(-1);
                }
            },
            .page_down => {
                if (self.bottom == .java) {
                    self.java_scroll +|= self.hexRows();
                } else if (self.bottom == .maps) {
                    self.maps_scroll +|= self.hexRows();
                } else if (self.bottom == .vectors) {
                    self.vec_scroll +|= self.hexRows();
                } else if (self.isListPanel()) {
                    self.panel_scroll +|= self.hexRows();
                } else if (self.focus == .disasm) {
                    self.pageDown();
                } else {
                    self.hexPage(1);
                }
            },
            .home => {
                self.cursor = self.entry;
                self.hex_addr = self.cursor & ~@as(u64, 0xF);
            },
            .end => {
                if (self.dbg.state == .stopped) {
                    self.cursor = self.dbg.regs.rip;
                    self.hex_addr = self.cursor & ~@as(u64, 0xF);
                }
            },
            .tab, .backtab => self.setFocus(if (self.focus == .disasm) .hex else .disasm),
            .enter => try self.doStep(),
            .escape => self.setFocus(.disasm),
            else => {},
        }
    }

    fn setFocus(self: *App, focus: Focus) void {
        self.focus = focus;
        if (focus == .hex) self.hex_addr = self.cursor & ~@as(u64, 0xF);
    }

    fn resetView(self: *App) void {
        if (self.dbg.state == .stopped) {
            self.cursor = self.dbg.regs.rip;
        } else {
            self.cursor = self.entry;
        }
        self.hex_addr = self.cursor & ~@as(u64, 0xF);
        self.focus = .disasm;
    }

    fn moveDown(self: *App) void {
        self.cursor = self.nextInstruction(self.cursor);
        self.hex_addr = self.cursor & ~@as(u64, 0xF);
    }

    fn moveUp(self: *App) void {
        self.cursor = self.previousInstruction(self.cursor);
        self.hex_addr = self.cursor & ~@as(u64, 0xF);
    }

    fn pageDown(self: *App) void {
        var i: usize = 0;
        const n = self.disasmRows();
        while (i < n) : (i += 1) self.moveDown();
    }

    fn pageUp(self: *App) void {
        var i: usize = 0;
        const n = self.disasmRows();
        while (i < n) : (i += 1) self.moveUp();
    }

    fn hexMove(self: *App, delta: i64) void {
        if (delta < 0) {
            const d: u64 = @intCast(-delta);
            self.hex_addr -|= d;
        } else {
            self.hex_addr +|= @intCast(delta);
        }
        self.focus = .hex;
    }

    fn hexPage(self: *App, dir: i64) void {
        const row_bytes = self.bytesPerHexRow();
        const step = row_bytes * self.hexRows();
        if (dir < 0) {
            self.hex_addr -|= step;
        } else {
            self.hex_addr +|= step;
        }
        self.focus = .hex;
    }

    fn nextInstruction(self: *App, addr: u64) u64 {
        var bytes: [16]u8 = undefined;
        const n = self.dbg.readMemory(addr, &bytes) catch return addr + 1;
        if (n == 0) return addr + 1;
        const insn = disasm.decode(bytes[0..n], addr) catch return addr + 1;
        return addr + insn.length;
    }

    fn previousInstruction(self: *App, addr: u64) u64 {
        if (addr == 0) return 0;
        const start = self.symbolStart(addr) orelse (addr -| 256);
        var a = start;
        var prev = start;
        var guard: usize = 0;
        while (a < addr and guard < 4096) : (guard += 1) {
            var bytes: [16]u8 = undefined;
            const n = self.dbg.readMemory(a, &bytes) catch break;
            if (n == 0) break;
            const insn = disasm.decode(bytes[0..n], a) catch break;
            if (a + insn.length > addr) return a;
            if (a + insn.length == addr) return a;
            prev = a;
            a += insn.length;
        }
        if (prev == addr) return addr -| 1;
        return prev;
    }

    fn symbolStart(self: *App, addr: u64) ?u64 {
        if (self.modules.lookupName(addr)) |hit| return hit.start;
        if (!self.inMainImage(addr)) return null;
        const rel = addr - self.base;
        const sym = self.elf.lookupName(rel) orelse return null;
        return self.base + sym.value;
    }

    fn findPattern(self: *App, pat: []const u8, mask: []const u8) ?u64 {
        if (pat.len == 0 or pat.len != mask.len) return null;

        var scanned: usize = 0;
        const limit: usize = 128 * 1024 * 1024;

        for (self.modules.all_ranges.items) |r| {
            if ((r.perms & 1) == 0) continue;

            var addr = r.start;
            while (addr < r.end and scanned < limit) {
                var chunk: [65536]u8 = undefined;
                const n = self.dbg.readMemory(addr, &chunk) catch break;
                if (n == 0) break;

                if (n >= pat.len) {
                    var i: usize = 0;
                    while (i <= n - pat.len) : (i += 1) {
                        var ok = true;
                        var j: usize = 0;
                        while (j < pat.len) : (j += 1) {
                            if ((chunk[i + j] & mask[j]) != (pat[j] & mask[j])) {
                                ok = false;
                                break;
                            }
                        }
                        if (ok) return addr + i;
                    }
                }

                scanned += n;
                if (n < chunk.len) break;
                const advance = if (n > pat.len - 1) n - (pat.len - 1) else n;
                addr += advance;
            }

            if (scanned >= limit) break;
        }
        return null;
    }

    fn inMainImage(self: *App, addr: u64) bool {
        if (addr < self.base) return false;
        const rel = addr - self.base;
        for (self.elf.segments) |seg| {
            if (seg.kind != elfmod.PT_LOAD) continue;
            if (rel >= seg.vaddr and rel < seg.vaddr + seg.memsz) return true;
        }
        return false;
    }

    fn symbolLabel(self: *App, addr: u64, buf: []u8) []const u8 {
        if (self.modules.lookupName(addr)) |hit| {
            if (hit.offset == 0) return std.fmt.bufPrint(buf, "{s}", .{hit.name}) catch "";
            return std.fmt.bufPrint(buf, "{s}+0x{x}", .{ hit.name, hit.offset }) catch "";
        }
        if (!self.inMainImage(addr)) return "";
        const rel = addr - self.base;
        const sym = self.elf.lookupName(rel) orelse return "";
        const off = rel - sym.value;
        if (off == 0) {
            return std.fmt.bufPrint(buf, "{s}", .{sym.name}) catch "";
        }
        return std.fmt.bufPrint(buf, "{s}+0x{x}", .{ sym.name, off }) catch "";
    }

    fn doStep(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.dbg.state != .stopped) {
            self.setStatus("process is not running");
            return;
        }
        const reason = try self.dbg.step();
        self.afterStop(reason);
    }

    fn refreshAfterExec(self: *App) !void {
        const SavedBp = struct { addr: u64, enabled: bool, cond: ?[]u8 };
        var saved = std.ArrayList(SavedBp).empty;
        defer {
            for (saved.items) |bp| if (bp.cond) |c| self.allocator.free(c);
            saved.deinit(self.allocator);
        }
        for (self.dbg.breakpoints.items) |bp| {
            const cond = if (bp.cond) |c| try self.allocator.dupe(u8, c) else null;
            try saved.append(self.allocator, .{ .addr = bp.addr, .enabled = bp.enabled, .cond = cond });
        }

        if (readExePath(self.allocator, self.dbg.pid)) |new_path| {
            if (!std.mem.eql(u8, new_path, self.target)) {
                self.allocator.free(self.target);
                self.target = new_path;
            } else {
                self.allocator.free(new_path);
            }
        } else |_| {}

        const data = try debugger.Debugger.readFileAlloc(self.allocator, self.target, 512 * 1024 * 1024);
        errdefer self.allocator.free(data);
        var elf = try elfmod.Elf.init(self.allocator, data);
        errdefer elf.deinit(self.allocator);

        self.elf.deinit(self.allocator);
        self.allocator.free(self.elf_data);
        self.elf_data = data;
        self.elf = elf;

        self.base = self.findBase() orelse 0;
        self.entry = self.base + self.elf.entry;
        self.refreshModules();

        self.dbg.clearBreakpoints(self.allocator);

        for (saved.items) |bp| {
            _ = self.dbg.toggleBreakpoint(self.allocator, bp.addr) catch continue;
            if (bp.cond) |c| _ = self.dbg.setBreakpointCondition(self.allocator, bp.addr, c) catch {};
            if (!bp.enabled) {
                for (self.dbg.breakpoints.items, 0..) |cur, idx| {
                    if (cur.addr == bp.addr) {
                        self.dbg.setBreakpointEnabled(idx, false) catch {};
                        break;
                    }
                }
            }
        }

        self.dbg.reapplyWatchpoints() catch {};

        self.cursor = if (self.dbg.state == .stopped) self.dbg.regs.rip else self.entry;
        self.hex_addr = self.cursor & ~@as(u64, 0xF);
        self.setStatusFmt("exec: {s} at 0x{x}", .{ std.fs.path.basename(self.target), self.dbg.regs.rip });
    }

    fn restart(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.attached) {
            self.setStatus("cannot restart an attached process");
            return;
        }

        const SavedBp = struct { addr: u64, enabled: bool, cond: ?[]u8 };
        var saved = std.ArrayList(SavedBp).empty;
        defer {
            for (saved.items) |bp| if (bp.cond) |c| self.allocator.free(c);
            saved.deinit(self.allocator);
        }
        for (self.dbg.breakpoints.items) |bp| {
            const cond = if (bp.cond) |c| try self.allocator.dupe(u8, c) else null;
            try saved.append(self.allocator, .{ .addr = bp.addr, .enabled = bp.enabled, .cond = cond });
        }

        const SavedWatch = struct { addr: u64, size: u8, kind: debugger.WatchKind };
        var saved_watch: [4]SavedWatch = undefined;
        var saved_watch_count: usize = 0;
        for (self.dbg.watchpoints.items) |wp| {
            if (saved_watch_count >= saved_watch.len) break;
            saved_watch[saved_watch_count] = .{ .addr = wp.addr, .size = wp.size, .kind = wp.kind };
            saved_watch_count += 1;
        }

        self.dbg.kill();
        self.dbg.deinit(self.allocator);
        self.dbg = debugger.Debugger.init(self.allocator);

        if (self.out_fd >= 0) {
            _ = linux.close(self.out_fd);
            self.out_fd = -1;
        }
        self.console_len = 0;

        var pipe_fds = [2]linux.fd_t{ -1, -1 };
        if (linux.errno(linux.pipe(&pipe_fds)) == .SUCCESS) {
            const fl = linux.fcntl(pipe_fds[0], linux.F.GETFL, 0);
            if (linux.errno(fl) == .SUCCESS) {
                const nonblock: u32 = @bitCast(linux.O{ .NONBLOCK = true });
                _ = linux.fcntl(pipe_fds[0], linux.F.SETFL, fl | nonblock);
            }
        }
        errdefer {
            if (pipe_fds[0] >= 0) _ = linux.close(pipe_fds[0]);
            if (pipe_fds[1] >= 0) _ = linux.close(pipe_fds[1]);
        }

        try self.dbg.spawn(self.target.ptr, self.spawn_argv, self.spawn_envp, pipe_fds[1]);
        if (pipe_fds[1] >= 0) {
            _ = linux.close(pipe_fds[1]);
            pipe_fds[1] = -1;
        }
        self.out_fd = pipe_fds[0];

        self.base = self.findBase() orelse 0;
        self.entry = self.base + self.elf.entry;
        try self.runToEntry();
        self.refreshModules();

        for (saved.items) |bp| {
            _ = self.dbg.toggleBreakpoint(self.allocator, bp.addr) catch continue;
            if (bp.cond) |c| _ = self.dbg.setBreakpointCondition(self.allocator, bp.addr, c) catch {};
            if (!bp.enabled) {
                for (self.dbg.breakpoints.items, 0..) |cur, idx| {
                    if (cur.addr == bp.addr) {
                        self.dbg.setBreakpointEnabled(idx, false) catch {};
                        break;
                    }
                }
            }
        }

        for (saved_watch[0..saved_watch_count]) |wp| {
            _ = self.dbg.addWatchpoint(self.allocator, wp.addr, wp.size, wp.kind) catch {};
        }

        self.cursor = if (self.dbg.state == .stopped) self.dbg.regs.rip else self.entry;
        self.hex_addr = self.cursor & ~@as(u64, 0xF);
        self.bottom = .hex;
        self.setStatusFmt("restarted pid {d}", .{self.dbg.pid});
    }

    fn doUntilCursor(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.dbg.state != .stopped) {
            self.setStatus("process is not running");
            return;
        }
        if (self.cursor == self.dbg.regs.rip) {
            try self.doStep();
            return;
        }
        try self.runToAddress(self.cursor);
    }

    fn doLineStep(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.dbg.state != .stopped) {
            self.setStatus("process is not running");
            return;
        }
        const start = self.modules.location(self.dbg.regs.rip) orelse {
            try self.doStep();
            return;
        };
        const start_path = start.path;
        const start_line = start.line;

        var i: usize = 0;
        while (i < 1000 and self.dbg.state == .stopped) : (i += 1) {
            const reason = try self.dbg.step();
            const changed = switch (reason) {
                .step => false,
                else => true,
            };
            if (changed) {
                self.afterStop(reason);
                return;
            }
            const loc = self.modules.location(self.dbg.regs.rip) orelse {
                self.afterStop(.step);
                return;
            };
            if (!std.mem.eql(u8, loc.path, start_path) or loc.line != start_line) {
                self.afterStop(.step);
                return;
            }
        }
        self.afterStop(.step);
    }

    fn doLineNext(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.dbg.state != .stopped) {
            self.setStatus("process is not running");
            return;
        }
        if (self.modules.nextLine(self.dbg.regs.rip)) |addr| {
            try self.runToAddress(addr);
        } else {
            try self.doNext();
        }
    }

    fn doNext(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.dbg.state != .stopped) {
            self.setStatus("process is not running");
            return;
        }
        var bytes: [16]u8 = undefined;
        const n = self.dbg.readMemory(self.dbg.regs.rip, &bytes) catch {
            try self.doStep();
            return;
        };
        const insn = disasm.decode(bytes[0..n], self.dbg.regs.rip) catch {
            try self.doStep();
            return;
        };
        if (insn.is_call) {
            try self.runToAddress(self.dbg.regs.rip + insn.length);
        } else {
            try self.doStep();
        }
    }

    fn doFinish(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.dbg.state != .stopped) {
            self.setStatus("process is not running");
            return;
        }
        var stack_addr = self.dbg.regs.rsp;
        if (self.symbolStart(self.dbg.regs.rip)) |start| {
            if (self.dbg.regs.rip >= start + 4) {
                var prologue: [4]u8 = undefined;
                const pn = self.dbg.readMemory(start, &prologue) catch 0;
                if (pn == 4 and (prologue[0] == 0x55 or prologue[0] == 0xCC) and
                    prologue[1] == 0x48 and prologue[2] == 0x89 and prologue[3] == 0xE5)
                {
                    stack_addr = self.dbg.regs.rbp + 8;
                }
            }
        }

        var raw: [8]u8 = undefined;
        const n = self.dbg.readMemory(stack_addr, &raw) catch 0;
        if (n != 8) {
            self.setStatus("cannot read return address");
            return;
        }
        const ret = std.mem.readInt(u64, raw[0..8], .little);
        try self.runToAddress(ret);
    }

    fn runToAddress(self: *App, addr: u64) !void {
        if (self.coreBlocked()) return;
        var added = false;
        if (self.dbg.findBreakpoint(addr) == null) {
            _ = try self.dbg.toggleBreakpoint(self.allocator, addr);
            added = true;
        }
        try self.doContinue();
        if (added) self.dbg.removeBreakpoint(addr) catch {};
    }

    fn doContinue(self: *App) !void {
        if (self.coreBlocked()) return;
        if (self.dbg.state != .stopped) {
            self.setStatus("process is not running");
            return;
        }

        try self.dbg.resumeAsync(0);
        self.setStatus("running - Ctrl-C to interrupt");
        self.render() catch {};

        while (true) {
            self.pumpOutput();
            const res = self.dbg.pollStop() catch |err| {
                self.setStatusFmt("wait failed: {s}", .{@errorName(err)});
                return;
            };
            if (res == .done) break;

            if (self.terminal.readKeyTimeout(40)) |key| {
                switch (key) {
                    .ctrl => |c| {
                        if (c == 3) {
                            self.dbg.interrupt();
                            self.setStatus("interrupting...");
                        }
                    },
                    .char => |c| {
                        if (c == 'q') {
                            self.running = false;
                            self.dbg.interrupt();
                        }
                    },
                    else => {},
                }
            }
        }

        const reason = try self.dbg.stopReason();
        self.afterStop(reason);
    }

    fn afterStop(self: *App, reason: debugger.StopReason) void {
        if (reason == .fork) {
            self.refreshModules();
            self.base = self.findBase() orelse self.base;
            self.entry = self.base + self.elf.entry;
        }
        if (reason == .exec) {
            self.refreshAfterExec() catch |err| {
                self.setStatusFmt("exec refresh failed: {s}", .{@errorName(err)});
                return;
            };
            return;
        }
        if (self.java_mode and self.dbg.state == .stopped) {
            self.modules.refreshPerf(self.dbg.pid);
        }
        if (self.dbg.state == .stopped) {
            self.cursor = self.dbg.regs.rip;
            self.hex_addr = self.cursor & ~@as(u64, 0xF);
        }
        self.describeStop(reason);
    }

    fn describeStop(self: *App, reason: debugger.StopReason) void {
        switch (reason) {
            .breakpoint => |addr| self.setStatusFmt("breakpoint hit at 0x{x}", .{addr}),
            .watchpoint => |addr| self.setStatusFmt("watchpoint hit at 0x{x}", .{addr}),
            .exec => self.setStatusFmt("exec stopped at 0x{x}", .{self.dbg.regs.rip}),
            .fork => |pid| self.setStatusFmt("fork: following child pid {d} at 0x{x}", .{ pid, self.dbg.regs.rip }),
            .step => self.setStatusFmt("stepped to 0x{x}", .{self.dbg.regs.rip}),
            .signal => |sig| {
                if (sig == 19) {
                    self.setStatusFmt("interrupted at 0x{x}", .{self.dbg.regs.rip});
                } else {
                    self.setStatusFmt("signal {d} at 0x{x}", .{ sig, self.dbg.regs.rip });
                }
            },
            .exited => |code| self.setStatusFmt("process exited with code {d}", .{code}),
            .signalled => |sig| self.setStatusFmt("process terminated by signal {d}", .{sig}),
            .none => {
                if (self.dbg.state == .exited) {
                    self.setStatusFmt("process exited with code {d}", .{self.dbg.exit_code});
                } else if (self.dbg.state == .signalled) {
                    self.setStatusFmt("process terminated by signal {d}", .{self.dbg.term_signal});
                }
            },
        }
    }

    fn toggleBreakpointAt(self: *App, addr: u64) !void {
        if (self.coreBlocked()) return;
        const enabled = try self.dbg.toggleBreakpoint(self.allocator, addr);
        if (enabled) {
            self.setStatusFmt("breakpoint set at 0x{x}", .{addr});
        } else {
            self.setStatusFmt("breakpoint cleared at 0x{x}", .{addr});
        }
    }

    fn startCommand(self: *App, prefix: []const u8) void {
        self.cmd_active = true;
        self.history_pos = self.history_count;
        self.cmd_len = @min(prefix.len, self.cmd.len);
        @memcpy(self.cmd[0..self.cmd_len], prefix[0..self.cmd_len]);
    }

    fn handleCommandKey(self: *App, key: term.Key) void {
        switch (key) {
            .char => |c| {
                if (self.cmd_len < self.cmd.len) {
                    self.cmd[self.cmd_len] = c;
                    self.cmd_len += 1;
                }
            },
            .backspace => {
                if (self.cmd_len > 0) self.cmd_len -= 1;
            },
            .enter => {
                const line = self.cmd[0..self.cmd_len];
                if (line.len > 0) {
                    if (self.history_count < self.history.len) {
                        const idx = self.history_count;
                        const n = @min(line.len, self.history[idx].len);
                        @memcpy(self.history[idx][0..n], line[0..n]);
                        self.history_lens[idx] = @intCast(n);
                        self.history_count += 1;
                    } else {
                        var i: usize = 1;
                        while (i < self.history.len) : (i += 1) {
                            self.history[i - 1] = self.history[i];
                            self.history_lens[i - 1] = self.history_lens[i];
                        }
                        const n = @min(line.len, self.history[self.history.len - 1].len);
                        @memcpy(self.history[self.history.len - 1][0..n], line[0..n]);
                        self.history_lens[self.history.len - 1] = @intCast(n);
                    }
                }
                self.history_pos = self.history_count;
                self.cmd_active = false;
                self.executeCommand(line);
                self.cmd_len = 0;
            },
            .up => {
                if (self.history_pos > 0) {
                    self.history_pos -= 1;
                    const n = self.history_lens[self.history_pos];
                    self.cmd_len = n;
                    @memcpy(self.cmd[0..n], self.history[self.history_pos][0..n]);
                }
            },
            .down => {
                if (self.history_pos < self.history_count) {
                    self.history_pos += 1;
                    if (self.history_pos == self.history_count) {
                        self.cmd_len = 0;
                    } else {
                        const n = self.history_lens[self.history_pos];
                        self.cmd_len = n;
                        @memcpy(self.cmd[0..n], self.history[self.history_pos][0..n]);
                    }
                }
            },
            .escape => {
                self.cmd_active = false;
                self.cmd_len = 0;
            },
            .ctrl => |c| switch (c) {
                3, 21 => {
                    self.cmd_active = false;
                    self.cmd_len = 0;
                },
                else => {},
            },
            else => {},
        }
    }

    fn executeCommand(self: *App, line: []const u8) void {
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const name = it.next() orelse return;

        if (std.mem.eql(u8, name, "q") or std.mem.eql(u8, name, "quit") or std.mem.eql(u8, name, "exit")) {
            self.running = false;
            return;
        }
        if (std.mem.eql(u8, name, "s") or std.mem.eql(u8, name, "step") or std.mem.eql(u8, name, "si")) {
            var count: usize = 1;
            if (it.next()) |tok| count = std.fmt.parseInt(usize, tok, 10) catch 1;
            if (count > 100000) count = 100000;
            var i: usize = 0;
            while (i < count and self.dbg.state == .stopped) : (i += 1) {
                self.doStep() catch |err| {
                    self.setStatusFmt("step failed: {s}", .{@errorName(err)});
                    return;
                };
            }
            return;
        }
        if (std.mem.eql(u8, name, "until") or std.mem.eql(u8, name, "u")) {
            const arg = it.next() orelse {
                self.doUntilCursor() catch |err| self.setStatusFmt("until failed: {s}", .{@errorName(err)});
                return;
            };
            const addr = self.parseAddress(arg) orelse {
                self.setStatusFmt("unknown address: {s}", .{arg});
                return;
            };
            if (addr == self.dbg.regs.rip) {
                self.doStep() catch |err| self.setStatusFmt("step failed: {s}", .{@errorName(err)});
            } else {
                self.runToAddress(addr) catch |err| self.setStatusFmt("until failed: {s}", .{@errorName(err)});
            }
            return;
        }
        if (std.mem.eql(u8, name, "c") or std.mem.eql(u8, name, "continue") or std.mem.eql(u8, name, "run")) {
            self.doContinue() catch |err| self.setStatusFmt("continue failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "sline") or std.mem.eql(u8, name, "step-line") or std.mem.eql(u8, name, "stepline")) {
            self.doLineStep() catch |err| self.setStatusFmt("line step failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "thread") or std.mem.eql(u8, name, "tid")) {
            const arg = it.next() orelse {
                self.setStatus("usage: thread <tid|index>");
                return;
            };
            const val = std.fmt.parseInt(i64, arg, 10) catch {
                self.setStatus("invalid thread id");
                return;
            };
            var tid: ?i32 = null;
            if (val > 0) {
                const v: i32 = @intCast(val);
                if (self.dbg.findThread(v) != null) {
                    tid = v;
                } else if (val >= 1 and val <= self.dbg.threads.items.len) {
                    tid = self.dbg.threads.items[@intCast(val - 1)].tid;
                }
            }
            if (tid) |t| {
                if (self.dbg.selectThread(t)) {
                    self.setStatusFmt("switched to thread {d}", .{t});
                } else {
                    self.setStatus("thread is not stopped");
                }
            } else {
                self.setStatus("no such thread");
            }
            return;
        }
        if (std.mem.eql(u8, name, "line") or std.mem.eql(u8, name, "nl") or std.mem.eql(u8, name, "nextline")) {
            self.doLineNext() catch |err| self.setStatusFmt("line step failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "n") or std.mem.eql(u8, name, "next")) {
            self.doNext() catch |err| self.setStatusFmt("next failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "f") or std.mem.eql(u8, name, "finish")) {
            self.doFinish() catch |err| self.setStatusFmt("finish failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "r") or std.mem.eql(u8, name, "reset")) {
            self.resetView();
            self.setStatusFmt("view reset to 0x{x}", .{self.cursor});
            return;
        }
        if (std.mem.eql(u8, name, "help") or std.mem.eql(u8, name, "?")) {
            self.setStatus("commands: g addr | b addr | x addr | patch addr hex | reg r v | s | n | f | c | quit");
            return;
        }
        if (std.mem.eql(u8, name, "g") or std.mem.eql(u8, name, "goto") or std.mem.eql(u8, name, "seek")) {
            const arg = it.next() orelse {
                self.setStatus("usage: g <address|symbol>");
                return;
            };
            const addr = self.parseAddress(arg) orelse {
                self.setStatusFmt("unknown address: {s}", .{arg});
                return;
            };
            self.cursor = addr;
            self.hex_addr = addr & ~@as(u64, 0xF);
            self.focus = .disasm;
            self.setStatusFmt("view at 0x{x}", .{addr});
            return;
        }
        if (std.mem.eql(u8, name, "b") or std.mem.eql(u8, name, "break")) {
            var addr = self.cursor;
            var cond_buf: [256]u8 = @splat(0);
            var cond_len: usize = 0;

            if (it.next()) |a| {
                if (std.mem.eql(u8, a, "if")) {
                    cond_len = collectCondition(&it, &cond_buf);
                } else {
                    addr = self.parseAddress(a) orelse {
                        self.setStatusFmt("unknown address: {s}", .{a});
                        return;
                    };
                    if (it.next()) |t| {
                        if (std.mem.eql(u8, t, "if")) {
                            cond_len = collectCondition(&it, &cond_buf);
                        }
                    }
                }
            }

            self.toggleBreakpointAt(addr) catch |err| self.setStatusFmt("breakpoint failed: {s}", .{@errorName(err)});
            if (cond_len > 0) {
                _ = self.dbg.setBreakpointCondition(self.allocator, addr, cond_buf[0..cond_len]) catch {};
                self.setStatusFmt("breakpoint at 0x{x} if {s}", .{ addr, cond_buf[0..cond_len] });
            }
            return;
        }
        if (std.mem.eql(u8, name, "cond") or std.mem.eql(u8, name, "condition")) {
            if (self.coreBlocked()) return;
            const addr_s = it.next() orelse {
                self.setStatus("usage: cond <addr> <expr>");
                return;
            };
            const addr = self.parseAddress(addr_s) orelse {
                self.setStatusFmt("unknown address: {s}", .{addr_s});
                return;
            };
            var cond_buf: [256]u8 = @splat(0);
            const cond_len = collectCondition(&it, &cond_buf);
            if (cond_len == 0) {
                self.setStatus("usage: cond <addr> <expr>");
                return;
            }
            const ok = self.dbg.setBreakpointCondition(self.allocator, addr, cond_buf[0..cond_len]) catch false;
            if (ok) {
                self.setStatusFmt("condition set: {s}", .{cond_buf[0..cond_len]});
            } else {
                self.setStatus("no breakpoint at that address");
            }
            return;
        }
        if (std.mem.eql(u8, name, "bl") or std.mem.eql(u8, name, "breakpoints")) {
            self.bottom = .breakpoints;
            return;
        }
        if (std.mem.eql(u8, name, "threads") or std.mem.eql(u8, name, "thr")) {
            self.bottom = .threads;
            return;
        }
        if (std.mem.eql(u8, name, "locals") or std.mem.eql(u8, name, "vars")) {
            self.bottom = .locals;
            self.panel_scroll = 0;
            return;
        }
        if (std.mem.eql(u8, name, "xref") or std.mem.eql(u8, name, "refs")) {
            const arg = it.next() orelse {
                self.setStatus("usage: xref <addr|symbol>");
                return;
            };
            const target = self.parseAddress(arg) orelse {
                self.setStatusFmt("unknown address: {s}", .{arg});
                return;
            };
            self.collectXrefs(target);
            self.bottom = .xref;
            self.panel_scroll = 0;
            self.setStatusFmt("{d} xref(s) for 0x{x}", .{ self.xref_count, target });
            return;
        }
        if (std.mem.eql(u8, name, "source") or std.mem.eql(u8, name, "src")) {
            self.bottom = .source;
            return;
        }
        if (std.mem.eql(u8, name, "where")) {
            if (self.modules.location(self.dbg.regs.rip)) |loc| {
                self.setStatusFmt("{s}:{d}", .{ loc.path, loc.line });
            } else {
                self.setStatus("no source info");
            }
            return;
        }
        if (std.mem.eql(u8, name, "set")) {
            const key = it.next() orelse {
                self.setStatus("usage: set follow-exec on|off");
                return;
            };
            const val = it.next() orelse {
                self.setStatus("usage: set follow-exec on|off");
                return;
            };
            if (std.mem.eql(u8, key, "follow-exec") or std.mem.eql(u8, key, "follow_exec")) {
                const on = std.mem.eql(u8, val, "on") or std.mem.eql(u8, val, "1") or std.mem.eql(u8, val, "true");
                self.dbg.setFollowExec(on);
                self.setStatusFmt("follow-exec {s}", .{if (on) "on" else "off"});
            } else if (std.mem.eql(u8, key, "follow-fork") or std.mem.eql(u8, key, "follow_fork")) {
                const child = std.mem.eql(u8, val, "child");
                if (!child and !std.mem.eql(u8, val, "parent")) {
                    self.setStatus("follow-fork is parent or child");
                    return;
                }
                self.dbg.setFollowForkChild(child);
                self.setStatusFmt("follow-fork {s}", .{if (child) "child" else "parent"});
            } else if (std.mem.eql(u8, key, "pass-signals") or std.mem.eql(u8, key, "pass_signals")) {
                const on = std.mem.eql(u8, val, "on") or std.mem.eql(u8, val, "1") or std.mem.eql(u8, val, "true");
                self.dbg.setPassSignals(on);
                self.setStatusFmt("pass-signals {s}", .{if (on) "on" else "off"});
            } else {
                self.setStatusFmt("unknown setting: {s}", .{key});
            }
            return;
        }
        if (std.mem.eql(u8, name, "show")) {
            const key = it.next() orelse return;
            if (std.mem.eql(u8, key, "follow-exec")) {
                self.setStatusFmt("follow-exec {s}", .{if (self.dbg.follow_exec) "on" else "off"});
            } else if (std.mem.eql(u8, key, "follow-fork")) {
                self.setStatusFmt("follow-fork {s}", .{if (self.dbg.follow_fork_child) "child" else "parent"});
            } else if (std.mem.eql(u8, key, "pass-signals")) {
                self.setStatusFmt("pass-signals {s}", .{if (self.dbg.pass_signals) "on" else "off"});
            }
            return;
        }
        if (std.mem.eql(u8, name, "save")) {
            const arg = it.next() orelse {
                self.setStatus("usage: save <file>");
                return;
            };
            self.saveSession(arg) catch |err| self.setStatusFmt("save failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "load") or std.mem.eql(u8, name, "script")) {
            const arg = it.next() orelse {
                self.setStatus("usage: load <file>");
                return;
            };
            self.loadSession(arg) catch |err| self.setStatusFmt("load failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "copy") or std.mem.eql(u8, name, "y")) {
            const arg = it.next();
            const addr = if (arg) |a| self.parseAddress(a) orelse {
                self.setStatusFmt("unknown address: {s}", .{a});
                return;
            } else self.cursor;
            self.copyToClipboard(addr);
            return;
        }
        if (std.mem.eql(u8, name, "find") or std.mem.eql(u8, name, "search")) {
            const arg = it.next() orelse {
                self.setStatus("usage: find <hex pattern with ?? wildcards>");
                return;
            };
            var pat: [64]u8 = @splat(0);
            var mask: [64]u8 = @splat(0);
            const plen = parsePattern(arg, &pat, &mask) orelse {
                self.setStatus("invalid pattern");
                return;
            };
            const found = self.findPattern(pat[0..plen], mask[0..plen]);
            if (found) |addr| {
                self.cursor = addr;
                self.hex_addr = addr & ~@as(u64, 0xF);
                self.focus = .disasm;
                self.bottom = .hex;
                self.setStatusFmt("found at 0x{x}", .{addr});
            } else {
                self.setStatus("pattern not found");
            }
            return;
        }
        if (std.mem.eql(u8, name, "vec") or std.mem.eql(u8, name, "vectors")) {
            self.bottom = .vectors;
            self.vec_scroll = 0;
            return;
        }
        if (std.mem.eql(u8, name, "maps") or std.mem.eql(u8, name, "map")) {
            self.refreshModules();
            self.bottom = .maps;
            self.maps_scroll = 0;
            return;
        }
        if (std.mem.eql(u8, name, "modules") or std.mem.eql(u8, name, "mods")) {
            self.refreshModules();
            self.bottom = .modules;
            self.setStatusFmt("{d} modules, {d} JIT symbols", .{
                self.modules.fileCount(),
                self.modules.perf_symbols.items.len,
            });
            return;
        }
        if (std.mem.eql(u8, name, "java") or std.mem.eql(u8, name, "jmethods")) {
            self.refreshModules();
            self.bottom = .java;
            self.setStatusFmt("{d} JIT methods", .{self.modules.perf_symbols.items.len});
            return;
        }
        if (std.mem.eql(u8, name, "java-agent") or std.mem.eql(u8, name, "jattach")) {
            if (self.coreBlocked()) return;
            if (self.dbg.state != .stopped) {
                self.setStatus("process is not running");
                return;
            }
            const res = java.loadAgentLive(self.allocator, &self.dbg, self.spawn_envp);
            if (res == .loaded or res == .already) {
                self.java_mode = true;
                self.dbg.setPassSignals(true);
                self.modules.refreshPerf(self.dbg.pid);
                self.bottom = .java;
                if (self.dbg.state == .stopped) {
                    self.cursor = self.dbg.regs.rip;
                    self.hex_addr = self.cursor & ~@as(u64, 0xF);
                }
                self.setStatusFmt("java agent {s} ({d} JIT methods)", .{
                    if (res == .loaded) "loaded" else "already loaded",
                    self.modules.perf_symbols.items.len,
                });
            } else {
                self.setStatusFmt("java agent: {s}", .{@tagName(res)});
            }
            return;
        }
        if (std.mem.eql(u8, name, "restart") or std.mem.eql(u8, name, "rerun")) {
            self.restart() catch |err| self.setStatusFmt("restart failed: {s}", .{@errorName(err)});
            return;
        }
        if (std.mem.eql(u8, name, "reload") or std.mem.eql(u8, name, "refresh")) {
            self.refreshModules();
            self.setStatusFmt("reloaded {d} modules, {d} JIT symbols", .{
                self.modules.fileCount(),
                self.modules.perf_symbols.items.len,
            });
            return;
        }
        if (std.mem.eql(u8, name, "bdel")) {
            if (self.coreBlocked()) return;
            const num_s = it.next() orelse {
                self.setStatus("usage: bdel <number>");
                return;
            };
            const num = std.fmt.parseInt(usize, num_s, 10) catch 0;
            if (num == 0 or num > self.dbg.breakpoints.items.len) {
                self.setStatus("no such breakpoint");
                return;
            }
            const addr = self.dbg.breakpoints.items[num - 1].addr;
            self.dbg.removeBreakpoint(addr) catch {};
            self.setStatusFmt("deleted breakpoint {d}", .{num});
            return;
        }
        if (std.mem.eql(u8, name, "ben") or std.mem.eql(u8, name, "bdis")) {
            if (self.coreBlocked()) return;
            const num_s = it.next() orelse {
                self.setStatus("usage: ben|bdis <number>");
                return;
            };
            const num = std.fmt.parseInt(usize, num_s, 10) catch 0;
            if (num == 0 or num > self.dbg.breakpoints.items.len) {
                self.setStatus("no such breakpoint");
                return;
            }
            const enable = std.mem.eql(u8, name, "ben");
            self.dbg.setBreakpointEnabled(num - 1, enable) catch |err| {
                self.setStatusFmt("failed: {s}", .{@errorName(err)});
                return;
            };
            self.setStatusFmt("breakpoint {d} {s}", .{ num, if (enable) "enabled" else "disabled" });
            return;
        }
        if (std.mem.eql(u8, name, "watch")) {
            if (self.coreBlocked()) return;
            const addr_s = it.next() orelse {
                self.setStatus("usage: watch <addr> [size] [rw]");
                return;
            };
            const addr = self.parseAddress(addr_s) orelse {
                self.setStatusFmt("unknown address: {s}", .{addr_s});
                return;
            };
            var size: u8 = 8;
            var kind: debugger.WatchKind = .write;
            if (it.next()) |tok| {
                if (std.mem.eql(u8, tok, "rw") or std.mem.eql(u8, tok, "read")) {
                    kind = .read_write;
                } else {
                    size = std.fmt.parseInt(u8, tok, 10) catch size;
                }
            }
            if (it.next()) |tok| {
                if (std.mem.eql(u8, tok, "rw") or std.mem.eql(u8, tok, "read")) {
                    kind = .read_write;
                }
            }
            const index = self.dbg.addWatchpoint(self.allocator, addr, size, kind) catch |err| {
                self.setStatusFmt("watch failed: {s}", .{@errorName(err)});
                return;
            };
            self.bottom = .breakpoints;
            self.setStatusFmt("watchpoint dr{d} at 0x{x}", .{ index, addr });
            return;
        }
        if (std.mem.eql(u8, name, "unwatch")) {
            if (self.coreBlocked()) return;
            const num_s = it.next() orelse {
                self.setStatus("usage: unwatch <dr index>");
                return;
            };
            const num = std.fmt.parseInt(usize, num_s, 10) catch 0;
            self.dbg.removeWatchpoint(num) catch |err| {
                self.setStatusFmt("unwatch failed: {s}", .{@errorName(err)});
                return;
            };
            self.setStatusFmt("removed watchpoint dr{d}", .{num});
            return;
        }

        if (std.mem.eql(u8, name, "reg") or std.mem.eql(u8, name, "setreg")) {
            if (self.coreBlocked()) return;
            const reg_name = it.next() orelse {
                self.setStatus("usage: reg <register> <value>");
                return;
            };
            const value_s = it.next() orelse {
                self.setStatus("usage: reg <register> <value>");
                return;
            };
            const ptr = self.registerPtr(reg_name) orelse {
                self.setStatusFmt("unknown register: {s}", .{reg_name});
                return;
            };
            const value = self.parseAddress(value_s) orelse {
                self.setStatusFmt("invalid value: {s}", .{value_s});
                return;
            };
            ptr.* = value;
            self.dbg.writeRegs() catch |err| {
                self.setStatusFmt("reg write failed: {s}", .{@errorName(err)});
                return;
            };
            self.setStatusFmt("{s} = 0x{x}", .{ reg_name, value });
            return;
        }

        if (std.mem.eql(u8, name, "revert") or std.mem.eql(u8, name, "undo")) {
            if (self.coreBlocked()) return;
            const arg = it.next();
            if (arg) |tok| {
                const num = std.fmt.parseInt(usize, tok, 10) catch 0;
                if (num == 0 or num > self.patches.items.len) {
                    self.setStatus("no such patch");
                    return;
                }
                const p = self.patches.items[num - 1];
                _ = self.dbg.writeMemory(p.addr, p.original) catch {};
                self.allocator.free(p.original);
                self.allocator.free(p.patched);
                _ = self.patches.orderedRemove(num - 1);
                self.setStatusFmt("reverted patch {d}", .{num});
            } else {
                for (self.patches.items) |p| {
                    _ = self.dbg.writeMemory(p.addr, p.original) catch {};
                    self.allocator.free(p.original);
                    self.allocator.free(p.patched);
                }
                self.patches.clearRetainingCapacity();
                self.setStatus("reverted all patches");
            }
            return;
        }
        if (std.mem.eql(u8, name, "patch") or std.mem.eql(u8, name, "p")) {
            if (self.coreBlocked()) return;
            const addr_s = it.next() orelse {
                self.setStatus("usage: patch <address> <hex bytes>");
                return;
            };
            const hex = it.next() orelse {
                self.setStatus("usage: patch <address> <hex bytes>");
                return;
            };
            const addr = self.parseAddress(addr_s) orelse {
                self.setStatusFmt("unknown address: {s}", .{addr_s});
                return;
            };
            var bytes: [64]u8 = undefined;
            const count = parseHexBytes(hex, &bytes) orelse {
                self.setStatus("invalid hex bytes");
                return;
            };
            const original = self.allocator.alloc(u8, count) catch return;
            errdefer self.allocator.free(original);
            const patched = self.allocator.dupe(u8, bytes[0..count]) catch {
                self.allocator.free(original);
                return;
            };
            const got = self.dbg.readMemory(addr, original) catch 0;
            if (got != count) {
                self.allocator.free(original);
                self.allocator.free(patched);
                self.setStatus("cannot read original bytes");
                return;
            }
            const written = self.dbg.writeMemory(addr, bytes[0..count]) catch |err| {
                self.allocator.free(original);
                self.allocator.free(patched);
                self.setStatusFmt("patch failed: {s}", .{@errorName(err)});
                return;
            };
            self.patches.append(self.allocator, .{
                .addr = addr,
                .original = original,
                .patched = patched,
            }) catch {
                self.allocator.free(original);
                self.allocator.free(patched);
                self.setStatus("out of memory");
                return;
            };
            self.bottom = .patches;
            self.setStatusFmt("patched {d} byte(s) at 0x{x}", .{ written, addr });
            return;
        }

        if (std.mem.eql(u8, name, "x") or std.mem.eql(u8, name, "dump")) {
            const arg = it.next();
            const addr = if (arg) |a| self.parseAddress(a) orelse {
                self.setStatusFmt("unknown address: {s}", .{a});
                return;
            } else self.hex_addr;
            self.hex_addr = addr;
            self.focus = .hex;
            self.setStatusFmt("hex view at 0x{x}", .{addr});
            return;
        }

        self.setStatusFmt("unknown command: {s}", .{name});
    }

    fn parseAddress(self: *App, s: []const u8) ?u64 {
        if (s.len == 0) return null;
        const text = if (s[0] == '$') s[1..] else s;
        if (text.len == 0) return null;
        if (self.registerValue(text)) |value| return value;
        if (std.mem.startsWith(u8, text, "0x") or std.mem.startsWith(u8, text, "0X")) {
            return std.fmt.parseInt(u64, text[2..], 16) catch null;
        }
        if (std.mem.lastIndexOfScalar(u8, text, ':')) |colon| {
            const file = text[0..colon];
            const line_s = text[colon + 1 ..];
            if (file.len > 0 and line_s.len > 0 and std.ascii.isDigit(line_s[0])) {
                const line = std.fmt.parseInt(u32, line_s, 10) catch 0;
                if (line > 0) {
                    if (self.modules.addressForLine(file, line)) |addr| return addr;
                }
            }
        }
        if (std.mem.indexOfScalar(u8, text, '+')) |plus| {
            const sym_name = text[0..plus];
            const off_s = text[plus + 1 ..];
            const sym_off = self.modules.lookupAddress(sym_name) orelse self.elf.lookupAddress(sym_name) orelse return null;
            const extra = if (std.mem.startsWith(u8, off_s, "0x"))
                std.fmt.parseInt(u64, off_s[2..], 16) catch return null
            else
                std.fmt.parseInt(u64, off_s, 10) catch return null;
            return self.base + sym_off + extra;
        }
        if (std.ascii.isDigit(text[0])) {
            return std.fmt.parseInt(u64, text, 10) catch null;
        }
        if (self.modules.lookupAddressLoose(text)) |addr| return addr;
        const off = self.elf.lookupAddress(text) orelse return null;
        return self.base + off;
    }

    fn registerValue(self: *App, name: []const u8) ?u64 {
        const ptr = self.registerPtr(name) orelse return null;
        return ptr.*;
    }

    fn registerPtr(self: *App, name: []const u8) ?*u64 {
        if (std.mem.eql(u8, name, "rax")) return &self.dbg.regs.rax;
        if (std.mem.eql(u8, name, "rbx")) return &self.dbg.regs.rbx;
        if (std.mem.eql(u8, name, "rcx")) return &self.dbg.regs.rcx;
        if (std.mem.eql(u8, name, "rdx")) return &self.dbg.regs.rdx;
        if (std.mem.eql(u8, name, "rsi")) return &self.dbg.regs.rsi;
        if (std.mem.eql(u8, name, "rdi")) return &self.dbg.regs.rdi;
        if (std.mem.eql(u8, name, "rbp")) return &self.dbg.regs.rbp;
        if (std.mem.eql(u8, name, "rsp")) return &self.dbg.regs.rsp;
        if (std.mem.eql(u8, name, "rip")) return &self.dbg.regs.rip;
        if (std.mem.eql(u8, name, "r8")) return &self.dbg.regs.r8;
        if (std.mem.eql(u8, name, "r9")) return &self.dbg.regs.r9;
        if (std.mem.eql(u8, name, "r10")) return &self.dbg.regs.r10;
        if (std.mem.eql(u8, name, "r11")) return &self.dbg.regs.r11;
        if (std.mem.eql(u8, name, "r12")) return &self.dbg.regs.r12;
        if (std.mem.eql(u8, name, "r13")) return &self.dbg.regs.r13;
        if (std.mem.eql(u8, name, "r14")) return &self.dbg.regs.r14;
        if (std.mem.eql(u8, name, "r15")) return &self.dbg.regs.r15;
        if (std.mem.eql(u8, name, "eflags") or std.mem.eql(u8, name, "rflags")) return &self.dbg.regs.eflags;
        return null;
    }

    fn saveSession(self: *App, path: []const u8) !void {
        var buf = std.ArrayList(u8).empty;
        defer buf.deinit(self.allocator);
        for (self.dbg.breakpoints.items) |bp| {
            if (bp.cond) |c| {
                try appendFmt(&buf, self.allocator, "b 0x{x} if {s}\n", .{ bp.addr, c });
            } else {
                try appendFmt(&buf, self.allocator, "b 0x{x}\n", .{bp.addr});
            }
            if (!bp.enabled) {
                for (self.dbg.breakpoints.items, 0..) |cur, idx| {
                    if (cur.addr == bp.addr) {
                        try appendFmt(&buf, self.allocator, "bdis {d}\n", .{idx + 1});
                        break;
                    }
                }
            }
        }
        for (self.dbg.watchpoints.items) |wp| {
            try appendFmt(&buf, self.allocator, "watch 0x{x} {d} {s}\n", .{
                wp.addr,
                wp.size,
                if (wp.kind == .write) "w" else "rw",
            });
        }

        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (path.len >= pbuf.len) return error.NameTooLong;
        @memcpy(pbuf[0..path.len], path);
        pbuf[path.len] = 0;
        const z: [*:0]const u8 = @ptrCast(&pbuf);
        const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        if (linux.errno(rc) != .SUCCESS) return error.OpenFailed;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);
        var off: usize = 0;
        while (off < buf.items.len) {
            const n = linux.write(fd, buf.items[off..].ptr, buf.items.len - off);
            if (linux.errno(n) != .SUCCESS or n == 0) return error.WriteFailed;
            off += n;
        }
        self.setStatusFmt("saved {d} entries to {s}", .{ self.dbg.breakpoints.items.len + self.dbg.watchpoints.items.len, path });
    }

    fn loadSession(self: *App, path: []const u8) !void {
        const data = try debugger.Debugger.readFileAlloc(self.allocator, path, 16 * 1024 * 1024);
        defer self.allocator.free(data);
        var count: usize = 0;
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0 or trimmed[0] == '#') continue;
            self.executeCommand(trimmed);
            count += 1;
        }
        self.setStatusFmt("loaded {d} commands from {s}", .{ count, path });
    }

    fn copyToClipboard(self: *App, addr: u64) void {
        var text_buf: [32]u8 = undefined;
        const text = std.fmt.bufPrint(&text_buf, "0x{x:0>16}", .{addr}) catch return;

        var b64_buf: [64]u8 = undefined;
        const encoded = std.base64.standard.Encoder.encode(&b64_buf, text);

        self.screen.raw("\x1b]52;c;");
        self.screen.raw(encoded);
        self.screen.raw("\x07");
        self.setStatusFmt("copied 0x{x}", .{addr});
    }

    fn setStatus(self: *App, text: []const u8) void {
        self.status_len = @min(text.len, self.status.len);
        @memcpy(self.status[0..self.status_len], text[0..self.status_len]);
    }

    fn setStatusFmt(self: *App, comptime fmt: []const u8, args: anytype) void {
        const out = std.fmt.bufPrint(&self.status, fmt, args) catch return;
        self.status_len = out.len;
    }

    fn disasmRows(self: *App) usize {
        const lay = self.layout();
        if (lay.top_h < 3) return 1;
        return lay.top_h - 2;
    }

    fn hexRows(self: *App) usize {
        const lay = self.layout();
        if (lay.bottom_h < 3) return 1;
        return lay.bottom_h - 2;
    }

    fn bytesPerHexRow(self: *App) usize {
        const lay = self.layout();
        const inner = lay.width - 2;
        if (inner >= 85) return 16;
        if (inner >= 53) return 8;
        return 4;
    }

    const Layout = struct {
        width: u16,
        height: u16,
        disasm_w: u16,
        regs_x: u16,
        regs_w: u16,
        top_h: u16,
        bottom_y: u16,
        bottom_h: u16,
    };

    fn layout(self: *App) Layout {
        const cols = self.size.cols;
        const rows = self.size.rows;
        const main_h: u16 = if (rows > 5) rows - 3 else 2;
        var disasm_w: u16 = cols * 65 / 100;
        if (disasm_w < 40) disasm_w = if (cols > 44) 40 else cols / 2;
        if (disasm_w >= cols) disasm_w = cols - 1;
        var top_h: u16 = main_h * 68 / 100;
        if (top_h < 8) top_h = main_h / 2;
        if (top_h >= main_h) top_h = main_h - 1;
        return .{
            .width = cols,
            .height = rows,
            .disasm_w = disasm_w,
            .regs_x = disasm_w,
            .regs_w = cols - disasm_w,
            .top_h = top_h,
            .bottom_y = 1 + top_h,
            .bottom_h = main_h - top_h,
        };
    }

    fn render(self: *App) !void {
        self.size = self.terminal.updateSize();
        const s = &self.screen;
        s.clear();

        s.raw("\x1b[?25l");
        s.raw("\x1b[H\x1b[2J");

        if (self.size.rows < 10 or self.size.cols < 40) {
            s.moveTo(0, 0);
            s.raw("terminal too small");
            try self.finishFrame();
            return;
        }

        self.pumpOutput();

        const l = self.layout();
        self.drawHeader(l);
        self.drawDisasm(l);
        self.drawRegisters(l);
        switch (self.bottom) {
            .hex => self.drawHex(l),
            .console => self.drawConsole(l),
            .modules => self.drawModules(l),
            .threads => self.drawThreads(l),
            .java => self.drawJava(l),
            .breakpoints => self.drawBreakpoints(l),
            .stack => self.drawStack(l),
            .maps => self.drawMaps(l),
            .vectors => self.drawVectors(l),
            .patches => self.drawPatches(l),
            .source => self.drawSource(l),
            .xref => self.drawXref(l),
            .locals => self.drawLocals(l),
        }
        self.drawStatus(l);
        self.drawHelp(l);

        try self.finishFrame();
    }

    fn finishFrame(self: *App) !void {
        if (self.cmd_active) {
            self.screen.raw("\x1b[?25h");
            if (self.size.rows >= 2) {
                const row = self.size.rows - 2;
                const maxw: u16 = if (self.size.cols > 2) self.size.cols - 2 else 0;
                const col: u16 = @min(1 + @as(u16, @intCast(@min(self.cmd_len, maxw))), maxw);
                self.screen.moveTo(row, col);
            }
        }
        self.screen.flush();
    }

    fn drawHeader(self: *App, l: Layout) void {
        const s = &self.screen;
        s.moveTo(0, 0);
        s.bg(term.Color.bg_selected);
        s.fg(term.Color.bright_white);
        s.bold(true);
        var i: u16 = 0;
        while (i < l.width) : (i += 1) s.raw(" ");
        s.moveTo(0, 1);
        s.raw(" rebug ");
        s.bold(false);
        s.fg(term.Color.bright_cyan);
        s.print("{s}", .{std.fs.path.basename(self.target)});
        s.reset();

        var info_buf: [96]u8 = undefined;
        const state_name: []const u8 = if (self.dbg.core_mode) "core" else switch (self.dbg.state) {
            .stopped => "stopped",
            .running => "running",
            .exited => "exited",
            .signalled => "signal",
        };
        const info = std.fmt.bufPrint(&info_buf, "pid {d} tid {d} thr {d}  {s}  rip 0x{x} ", .{
            self.dbg.pid, self.dbg.tid, self.dbg.threadCount(), state_name, self.dbg.regs.rip,
        }) catch "";
        if (info.len < l.width) {
            s.moveTo(0, l.width - @as(u16, @intCast(info.len)));
            s.fg(term.Color.gray);
            s.raw(info);
            s.reset();
        }
    }

    fn drawDisasm(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(1, 0, l.disasm_w, l.top_h);
        s.fg(term.Color.bright_white);
        s.at(1, 2, " Disassembly ");
        s.reset();

        const inner_w: usize = if (l.disasm_w > 2) l.disasm_w - 2 else 0;
        const inner_h: usize = if (l.top_h > 2) l.top_h - 2 else 0;
        const start_row: u16 = 2;

        var addr = self.cursor;
        var row: usize = 0;
        while (row < inner_h) : (row += 1) {
            const is_selected = row == 0;
            var bytes: [16]u8 = undefined;
            const n = self.dbg.readMemory(addr, &bytes) catch 0;
            if (n == 0) {
                s.moveTo(start_row + @as(u16, @intCast(row)), 1);
                s.fg(term.Color.dim);
                s.print("?? 0x{x}", .{addr});
                s.reset();
                break;
            }

            const insn = disasm.decode(bytes[0..n], addr) catch {
                s.moveTo(start_row + @as(u16, @intCast(row)), 1);
                if (is_selected) {
                    s.bg(term.Color.bg_cursor);
                }
                s.print("  0x{x:0>16}  {x:0>2}  db", .{ addr, bytes[0] });
                s.reset();
                addr += 1;
                continue;
            };

            const is_rip = addr == self.dbg.regs.rip;
            const bp = self.dbg.findBreakpoint(addr);
            const has_bp = bp != null and bp.?.enabled;

            var line_buf: [256]u8 = undefined;

            const max_show: usize = if (inner_w >= 72) 6 else if (inner_w >= 58) 4 else 2;
            var bytes_buf: [32]u8 = @splat(0);
            var blen: usize = 0;
            var bi: usize = 0;
            while (bi < insn.length and bi < max_show) : (bi += 1) {
                const part = std.fmt.bufPrint(bytes_buf[blen..], "{x:0>2} ", .{insn.bytes[bi]}) catch break;
                blen += part.len;
            }
            if (insn.length > max_show) {
                const part = std.fmt.bufPrint(bytes_buf[blen..], "..", .{}) catch "";
                blen += part.len;
            }

            var line: []const u8 = std.fmt.bufPrint(&line_buf, "{s}0x{x:0>16}  {s} {s}", .{
                if (is_rip) "->" else if (has_bp) " *" else "  ",
                addr,
                bytes_buf[0..blen],
                insn.mnemonic(),
            }) catch "??";

            if (line.len < line_buf.len) {
                var label_buf: [128]u8 = undefined;
                var label: []const u8 = "";
                if (insn.target) |target| {
                    label = self.symbolLabel(target, &label_buf);
                }
                if (label.len == 0 and is_selected) {
                    label = self.symbolLabel(addr, &label_buf);
                }
                if (label.len > 0) {
                    const extra = std.fmt.bufPrint(line_buf[line.len..], "  ; {s}", .{label}) catch "";
                    line = line_buf[0 .. line.len + extra.len];
                }
            }

            s.moveTo(start_row + @as(u16, @intCast(row)), 1);
            if (is_selected) {
                s.bg(term.Color.bg_cursor);
                s.fg(term.Color.bright_white);
            } else if (is_rip) {
                s.fg(term.Color.bright_green);
            } else if (has_bp) {
                s.fg(term.Color.bright_red);
            }
            if (inner_w > 0) {
                const shown = @min(line.len, inner_w);
                s.raw(line[0..shown]);
                if (shown < inner_w) {
                    var sp: usize = shown;
                    while (sp < inner_w) : (sp += 1) s.raw(" ");
                }
            }
            s.reset();
            addr += insn.length;
        }
    }

    fn drawRegisters(self: *App, l: Layout) void {
        const s = &self.screen;
        if (l.regs_w < 12) return;
        s.fg(term.Color.gray);
        s.box(1, l.regs_x, l.regs_w, l.top_h);
        s.fg(term.Color.bright_white);
        s.at(1, l.regs_x + 2, " Registers ");
        s.reset();

        const inner_w: usize = l.regs_w - 2;
        const inner_h: usize = if (l.top_h > 2) l.top_h - 2 else 0;
        const two_cols = inner_w >= 47;
        const short_regs = inner_w < 23;

        const Entry = struct { name: []const u8, value: u64 };
        const entries = [_]Entry{
            .{ .name = "rip", .value = self.dbg.regs.rip },
            .{ .name = "rsp", .value = self.dbg.regs.rsp },
            .{ .name = "rbp", .value = self.dbg.regs.rbp },
            .{ .name = "rax", .value = self.dbg.regs.rax },
            .{ .name = "rbx", .value = self.dbg.regs.rbx },
            .{ .name = "rcx", .value = self.dbg.regs.rcx },
            .{ .name = "rdx", .value = self.dbg.regs.rdx },
            .{ .name = "rsi", .value = self.dbg.regs.rsi },
            .{ .name = "rdi", .value = self.dbg.regs.rdi },
            .{ .name = "r8", .value = self.dbg.regs.r8 },
            .{ .name = "r9", .value = self.dbg.regs.r9 },
            .{ .name = "r10", .value = self.dbg.regs.r10 },
            .{ .name = "r11", .value = self.dbg.regs.r11 },
            .{ .name = "r12", .value = self.dbg.regs.r12 },
            .{ .name = "r13", .value = self.dbg.regs.r13 },
            .{ .name = "r14", .value = self.dbg.regs.r14 },
            .{ .name = "r15", .value = self.dbg.regs.r15 },
            .{ .name = "eflags", .value = self.dbg.regs.eflags },
        };

        const per_line: usize = if (two_cols) 2 else 1;
        var row: usize = 0;
        var idx: usize = 0;
        while (idx < entries.len and row < inner_h) : (idx += per_line) {
            s.moveTo(2 + @as(u16, @intCast(row)), l.regs_x + 1);
            var col: usize = 0;
            while (col < per_line and idx + col < entries.len) : (col += 1) {
                const e = entries[idx + col];
                s.fg(term.Color.dim);
                if (short_regs) {
                    s.print("{s: <4}", .{e.name});
                    s.fg(term.Color.bright_white);
                    s.print("{x:0>8}", .{e.value & 0xFFFFFFFF});
                } else {
                    s.print("{s: <6} ", .{e.name});
                    s.fg(term.Color.bright_white);
                    s.print("{x:0>16}", .{e.value});
                }
                s.reset();
                if (col + 1 < per_line) s.raw(" ");
            }
            row += 1;
        }

        if (row < inner_h) {
            const sep_row = 2 + @as(u16, @intCast(row));
            s.moveTo(sep_row, l.regs_x + 1);
            s.fg(term.Color.gray);
            s.repeat('-', inner_w);
            s.reset();
            row += 1;
        }

        if (row < inner_h) {
            s.moveTo(2 + @as(u16, @intCast(row)), l.regs_x + 1);
            s.fg(term.Color.bright_white);
            s.raw("Call stack");
            s.reset();
            row += 1;
        }

        var frames: [32]StackFrame = undefined;
        const frame_count = self.buildStack(&frames);

        var fi: usize = 0;
        while (row < inner_h and fi < frame_count) : (fi += 1) {
            s.moveTo(2 + @as(u16, @intCast(row)), l.regs_x + 1);
            s.fg(term.Color.dim);
            s.print("#{d} ", .{fi});
            s.fg(term.Color.bright_cyan);
            s.print("0x{x}", .{frames[fi].pc});
            s.fg(term.Color.bright_white);
            s.raw(" ");
            const label = frames[fi].label[0..frames[fi].label_len];
            const used: usize = 3 + 18;
            const avail = if (inner_w > used) inner_w - used else 0;
            s.raw(label[0..@min(label.len, avail)]);
            s.reset();
            row += 1;
        }

        if (frame_count == 0 and row < inner_h) {
            s.moveTo(2 + @as(u16, @intCast(row)), l.regs_x + 1);
            s.fg(term.Color.dim);
            s.raw("no unwind info");
            s.reset();
            row += 1;
        }

        if (row < inner_h) {
            var fb: [16]u8 = undefined;
            var flen: usize = 0;
            const flags = [_]struct { bit: u6, ch: u8 }{
                .{ .bit = 0, .ch = 'C' },
                .{ .bit = 2, .ch = 'P' },
                .{ .bit = 4, .ch = 'A' },
                .{ .bit = 6, .ch = 'Z' },
                .{ .bit = 7, .ch = 'S' },
                .{ .bit = 9, .ch = 'I' },
                .{ .bit = 10, .ch = 'D' },
                .{ .bit = 11, .ch = 'O' },
            };
            for (flags) |f| {
                fb[flen] = if ((self.dbg.regs.eflags >> f.bit) & 1 == 1) f.ch else '-';
                flen += 1;
            }
            s.moveTo(2 + @as(u16, @intCast(row)), l.regs_x + 1);
            s.fg(term.Color.dim);
            s.print("flags {s}", .{fb[0..flen]});
            s.reset();
        }
    }

    fn drawHex(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.at(l.bottom_y, 2, " Hex ");
        s.reset();

        const inner_w: usize = l.width - 2;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        const row_bytes = self.bytesPerHexRow();
        const start = self.hex_addr & ~@as(u64, @intCast(row_bytes - 1));

        var row: usize = 0;
        while (row < inner_h) : (row += 1) {
            const addr = start + @as(u64, @intCast(row * row_bytes));
            var bytes: [16]u8 = @splat(0);
            const n = self.dbg.readMemory(addr, bytes[0..row_bytes]) catch 0;

            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            if (self.focus == .hex and addr <= self.hex_addr and self.hex_addr < addr + row_bytes) {
                s.bg(term.Color.bg_cursor);
            }
            s.fg(term.Color.bright_cyan);
            s.print("0x{x:0>16}", .{addr});
            s.fg(term.Color.gray);
            s.raw("  ");

            var i: usize = 0;
            while (i < row_bytes) : (i += 1) {
                if (i < n) {
                    s.fg(if (self.isPatched(addr + i)) term.Color.bright_yellow else term.Color.bright_white);
                    s.print("{x:0>2} ", .{bytes[i]});
                } else {
                    s.fg(term.Color.black);
                    s.raw("?? ");
                }
            }
            s.fg(term.Color.gray);
            s.raw(" ");
            i = 0;
            while (i < row_bytes) : (i += 1) {
                const ch: u8 = if (i < n) bytes[i] else ' ';
                if (ch >= 0x20 and ch < 0x7F) {
                    s.fg(term.Color.bright_green);
                    s.raw(&[_]u8{ch});
                } else {
                    s.fg(term.Color.dim);
                    s.raw(".");
                }
            }
            s.reset();
            if (inner_w == 0) break;
        }
    }

    fn pumpOutput(self: *App) void {
        if (self.out_fd < 0) return;
        var buf: [1024]u8 = undefined;
        while (true) {
            const rc = linux.read(self.out_fd, &buf, buf.len);
            if (linux.errno(rc) != .SUCCESS or rc == 0) break;
            const n: usize = rc;
            if (n >= self.console.len) {
                @memcpy(self.console[0..], buf[n - self.console.len .. n]);
                self.console_len = self.console.len;
                continue;
            }
            if (self.console_len + n > self.console.len) {
                const drop = self.console_len + n - self.console.len;
                const keep = self.console_len - drop;
                std.mem.copyForwards(u8, self.console[0..keep], self.console[drop..self.console_len]);
                self.console_len = keep;
            }
            @memcpy(self.console[self.console_len..][0..n], buf[0..n]);
            self.console_len += n;
        }
    }

    fn drawConsole(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.at(l.bottom_y, 2, " Console ");
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0 or inner_h == 0) return;

        if (self.console_len == 0) {
            s.moveTo(l.bottom_y + 1, 1);
            s.fg(term.Color.dim);
            s.raw("(no output)");
            s.reset();
            return;
        }

        var start: usize = 0;
        var seen: usize = 0;
        var idx = self.console_len;
        while (idx > 0) {
            idx -= 1;
            if (self.console[idx] == '\n') {
                seen += 1;
                if (seen > inner_h) {
                    start = idx + 1;
                    break;
                }
            }
        }

        var row: usize = 0;
        var line_start = start;
        while (row < inner_h and line_start <= self.console_len) {
            const nl = std.mem.indexOfScalarPos(u8, self.console[0..self.console_len], line_start, '\n');
            const line_end = nl orelse self.console_len;
            var text = self.console[line_start..line_end];
            if (text.len > 0 and text[text.len - 1] == '\r') text = text[0 .. text.len - 1];

            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.bright_white);
            const shown = @min(text.len, inner_w);
            s.raw(text[0..shown]);
            s.reset();

            row += 1;
            if (nl == null) break;
            line_start = nl.? + 1;
        }
    }

    const StackFrame = struct {
        pc: u64 = 0,
        label: [128]u8 = @splat(0),
        label_len: usize = 0,
    };

    fn unwindRegs(self: *App) unwind.Regs {
        const r = self.dbg.regs;
        var regs: unwind.Regs = @splat(0);
        regs[0] = r.rax;
        regs[1] = r.rdx;
        regs[2] = r.rcx;
        regs[3] = r.rbx;
        regs[4] = r.rsi;
        regs[5] = r.rdi;
        regs[6] = r.rbp;
        regs[7] = r.rsp;
        regs[8] = r.r8;
        regs[9] = r.r9;
        regs[10] = r.r10;
        regs[11] = r.r11;
        regs[12] = r.r12;
        regs[13] = r.r13;
        regs[14] = r.r14;
        regs[15] = r.r15;
        regs[16] = r.rip;
        return regs;
    }

    fn buildStack(self: *App, out: []StackFrame) usize {
        var regs = self.unwindRegs();
        var n: usize = 0;

        while (n < out.len) {
            const pc = regs[16];
            const file = self.modules.fileForAddr(pc) orelse break;
            const elf = file.elf orelse break;

            out[n].pc = pc;
            const label = self.symbolLabel(pc, &out[n].label);
            out[n].label_len = label.len;

            const step = unwind.compute(elf, file.base, regs) catch break;

            var raw: [8]u8 = undefined;
            const nr = self.dbg.readMemory(step.ra_location, &raw) catch break;
            if (nr != 8) break;
            const ret = std.mem.readInt(u64, raw[0..8], .little);

            var new_rbp = regs[6];
            if (step.rbp_same) {
                new_rbp = regs[6];
            } else if (step.rbp_location) |loc| {
                var b: [8]u8 = undefined;
                if ((self.dbg.readMemory(loc, &b) catch 0) == 8) {
                    new_rbp = std.mem.readInt(u64, b[0..8], .little);
                }
            } else if (step.rbp_undefined) {
                new_rbp = 0;
            }

            n += 1;
            if (ret == 0 or ret == pc) break;

            regs = @splat(0);
            regs[16] = ret;
            regs[7] = step.cfa;
            regs[6] = new_rbp;
        }

        return n;
    }

    fn annotateValue(self: *App, value: u64, buf: []u8) []const u8 {
        if (value == 0) return "";

        if (self.modules.fileForAddr(value)) |file| {
            const label = self.symbolLabel(value, buf);
            if (label.len > 0) return label;
            const name = std.fs.path.basename(file.path);
            return std.fmt.bufPrint(buf, "<{s}+0x{x}>", .{ name, value - file.base }) catch "";
        }

        var text: [40]u8 = undefined;
        const n = self.dbg.readMemory(value, &text) catch 0;
        if (n >= 4) {
            var printable: usize = 0;
            while (printable < n and printable < text.len) : (printable += 1) {
                const ch = text[printable];
                if (ch == 0 or ch == '\n') break;
                if (ch < 0x20 or ch >= 0x7F) break;
            }
            if (printable >= 4) {
                return std.fmt.bufPrint(buf, "\"{s}\"", .{text[0..printable]}) catch "";
            }
        }

        return "";
    }

    fn isListPanel(self: *App) bool {
        return switch (self.bottom) {
            .modules, .threads, .breakpoints, .patches, .source, .xref, .locals => true,
            else => false,
        };
    }

    fn drawModules(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.print(" Modules ({d}) ", .{self.modules.fileCount()});
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        const total = self.modules.files.items.len;
        if (total == 0) return;
        if (self.panel_scroll >= total) self.panel_scroll = total - 1;

        var row: usize = 0;
        var fi = self.panel_scroll;
        while (fi < total and row < inner_h) : (fi += 1) {
            const f = &self.modules.files.items[fi];
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.bright_cyan);
            s.print("0x{x:0>16} ", .{f.base});
            if (f.elf != null) s.fg(term.Color.bright_white) else s.fg(term.Color.dim);
            const name = std.fs.path.basename(f.path);
            const shown = @min(name.len, if (inner_w > 19) inner_w - 19 else 0);
            s.raw(name[0..shown]);
            s.reset();
            row += 1;
        }
    }

    fn readThreadName(self: *App, tid: linux.pid_t, buf: []u8) []const u8 {
        var pbuf: [80]u8 = @splat(0);
        const path = std.fmt.bufPrint(pbuf[0..79], "/proc/{d}/task/{d}/comm", .{ self.dbg.pid, tid }) catch return "";
        pbuf[path.len] = 0;
        const z: [*:0]const u8 = @ptrCast(&pbuf);
        const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(rc) != .SUCCESS) return "";
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);
        const n = linux.read(fd, buf.ptr, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) return "";
        var text = buf[0..n];
        while (text.len > 0 and (text[text.len - 1] == '\n' or text[text.len - 1] == '\r')) text = text[0 .. text.len - 1];
        return text;
    }

    fn drawThreads(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.print(" Threads ({d}) ", .{self.dbg.threads.items.len});
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        const total = self.dbg.threads.items.len;
        if (total == 0) return;
        if (self.panel_scroll >= total) self.panel_scroll = total - 1;

        var row: usize = 0;
        var ti = self.panel_scroll;
        while (ti < total and row < inner_h) : (ti += 1) {
            const t = self.dbg.threads.items[ti];
            const current = t.tid == self.dbg.tid;
            const state_name: []const u8 = switch (t.state) {
                .stopped => "stopped",
                .running => "running",
                .exited => "exited",
            };

            var comm_buf: [64]u8 = @splat(0);
            const comm = self.readThreadName(t.tid, &comm_buf);
            var buf: [200]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "{s}tid {d}  {s}  rip 0x{x}  {s}", .{
                if (current) "> " else "  ",
                t.tid,
                state_name,
                t.regs.rip,
                comm,
            }) catch "thread";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            if (current) s.fg(term.Color.bright_green) else s.fg(term.Color.bright_white);
            const shown = @min(line.len, inner_w);
            s.raw(line[0..shown]);
            s.reset();
            row += 1;
        }
    }

    fn drawJava(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.print(" Java methods ({d}) ", .{self.modules.perf_symbols.items.len});
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0 or inner_h == 0) return;

        if (self.modules.perf_symbols.items.len == 0) {
            s.moveTo(l.bottom_y + 1, 1);
            s.fg(term.Color.dim);
            const hint = "no JIT map - start with --java, run java-agent, or use perf-map-agent";
            s.raw(hint[0..@min(hint.len, inner_w)]);
            s.reset();
            return;
        }

        if (self.java_scroll >= self.modules.perf_symbols.items.len) {
            self.java_scroll = self.modules.perf_symbols.items.len - 1;
        }

        var row: usize = 0;
        var i = self.java_scroll;
        while (i < self.modules.perf_symbols.items.len and row < inner_h) : (i += 1) {
            const sym = self.modules.perf_symbols.items[i];
            var buf: [16]u8 = undefined;
            const addr = std.fmt.bufPrint(&buf, "0x{x:0>16} ", .{sym.start}) catch "0x";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.bright_cyan);
            s.raw(addr);
            s.fg(term.Color.bright_white);
            const avail = if (inner_w > addr.len) inner_w - addr.len else 0;
            const shown = @min(sym.name.len, avail);
            s.raw(sym.name[0..shown]);
            s.reset();
            row += 1;
        }
    }

    fn drawBreakpoints(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.print(" Breakpoints ({d}) ", .{self.dbg.breakpoints.items.len + self.dbg.watchpoints.items.len});
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        const bp_count = self.dbg.breakpoints.items.len;
        const wp_count = self.dbg.watchpoints.items.len;
        const total = bp_count + wp_count;
        if (total == 0) return;
        if (self.panel_scroll >= total) self.panel_scroll = total - 1;

        var row: usize = 0;
        var idx = self.panel_scroll;
        while (idx < total and row < inner_h) : (idx += 1) {
            if (idx < bp_count) {
                const bp = self.dbg.breakpoints.items[idx];
                var label_buf: [128]u8 = undefined;
                const label = self.symbolLabel(bp.addr, &label_buf);
                var buf: [200]u8 = undefined;
                const cond = if (bp.cond) |c| c else "";
                const line = std.fmt.bufPrint(&buf, "{d}. 0x{x:0>16}  {s}  hits {d}  {s} {s}{s}", .{
                    idx + 1,
                    bp.addr,
                    if (bp.enabled) "on " else "off",
                    bp.hits,
                    label,
                    if (cond.len > 0) "if " else "",
                    cond,
                }) catch "breakpoint";
                s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
                if (bp.enabled) s.fg(term.Color.bright_red) else s.fg(term.Color.dim);
                s.raw(line[0..@min(line.len, inner_w)]);
                s.reset();
            } else {
                const wp = self.dbg.watchpoints.items[idx - bp_count];
                var buf: [160]u8 = undefined;
                const line = std.fmt.bufPrint(&buf, "dr{d} 0x{x:0>16}  size {d}  {s}", .{
                    wp.index,
                    wp.addr,
                    wp.size,
                    if (wp.kind == .write) "write" else "read/write",
                }) catch "watchpoint";
                s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
                s.fg(term.Color.bright_magenta);
                s.raw(line[0..@min(line.len, inner_w)]);
                s.reset();
            }
            row += 1;
        }
    }

    fn drawVectors(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.raw(" Vectors ");
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        var xbuf: [4096]u8 = @splat(0);
        const xstate_ok = blk: {
            self.dbg.readXstate(&xbuf) catch break :blk false;
            break :blk true;
        };
        const xstate_bv: u64 = if (xstate_ok)
            std.mem.readInt(u64, xbuf[512..520], .little)
        else
            0;
        const avx = (xstate_bv & 0x4) != 0;

        const total: usize = 16 + @as(usize, if (avx) 16 else 0);
        if (self.vec_scroll >= total) self.vec_scroll = total - 1;

        var row: usize = 0;
        var idx = self.vec_scroll;
        while (idx < total and row < inner_h) : (idx += 1) {
            var buf: [200]u8 = undefined;
            var line: []const u8 = "";
            if (idx < 16) {
                const words = self.dbg.fp.xmm_space[idx * 4 ..][0..4];
                line = std.fmt.bufPrint(&buf, "xmm{d:<2} {x:0>8}{x:0>8}{x:0>8}{x:0>8}", .{
                    idx, words[0], words[1], words[2], words[3],
                }) catch "";
            } else {
                const i = idx - 16;
                const off = 576 + i * 16;
                var hi: [16]u8 = undefined;
                @memcpy(hi[0..16], xbuf[off..][0..16]);
                var ascii: [32]u8 = undefined;
                const out = std.fmt.bufPrint(&ascii, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
                    hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7],
                    hi[8], hi[9], hi[10], hi[11], hi[12], hi[13], hi[14], hi[15],
                }) catch "";
                line = std.fmt.bufPrint(&buf, "ymm{d:<2}h {s}", .{ i, out }) catch "";
            }
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.bright_blue);
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
            row += 1;
        }

        if (!avx and row < inner_h) {
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.dim);
            s.raw("AVX state not available");
            s.reset();
            row += 1;
        }

        if (row < inner_h) {
            var buf: [160]u8 = undefined;
            const f = self.dbg.regs.eflags;
            const line = std.fmt.bufPrint(&buf, "eflags 0x{x}  CF{d} PF{d} AF{d} ZF{d} SF{d} TF{d} IF{d} DF{d} OF{d} IOPL{d} NT{d} RF{d} VM{d} AC{d}", .{
                f,
                @intFromBool((f & 0x1) != 0),
                @intFromBool((f & 0x4) != 0),
                @intFromBool((f & 0x10) != 0),
                @intFromBool((f & 0x40) != 0),
                @intFromBool((f & 0x80) != 0),
                @intFromBool((f & 0x100) != 0),
                @intFromBool((f & 0x200) != 0),
                @intFromBool((f & 0x400) != 0),
                @intFromBool((f & 0x800) != 0),
                (f >> 12) & 0x3,
                @intFromBool((f & 0x4000) != 0),
                @intFromBool((f & 0x10000) != 0),
                @intFromBool((f & 0x20000) != 0),
                @intFromBool((f & 0x40000) != 0),
            }) catch "";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.dim);
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
        }
    }

    fn drawStack(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.raw(" Call stack ");
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        var frames: [32]StackFrame = undefined;
        const frame_count = self.buildStack(&frames);

        var row: usize = 0;
        var fi: usize = 0;
        while (fi < frame_count and row < inner_h) : (fi += 1) {
            var buf: [200]u8 = undefined;
            const label = frames[fi].label[0..frames[fi].label_len];
            const line = std.fmt.bufPrint(&buf, "#{d}  0x{x:0>16}  {s}", .{
                fi,
                frames[fi].pc,
                label,
            }) catch "frame";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            if (fi == 0) s.fg(term.Color.bright_green) else s.fg(term.Color.bright_white);
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
            row += 1;
        }

        if (row < inner_h) {
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.gray);
            s.repeat('-', inner_w);
            s.reset();
            row += 1;
        }

        if (row < inner_h) {
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.bright_white);
            s.raw("Stack");
            s.reset();
            row += 1;
        }

        var i: usize = 0;
        while (row < inner_h and i < 16) : (i += 1) {
            const addr = self.dbg.regs.rsp +% i * 8;
            var raw: [8]u8 = undefined;
            const n = self.dbg.readMemory(addr, &raw) catch 0;
            if (n != 8) break;
            const value = std.mem.readInt(u64, raw[0..8], .little);

            var ann_buf: [128]u8 = undefined;
            const ann = self.annotateValue(value, &ann_buf);

            var buf: [200]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "0x{x:0>16}  {x:0>16}  {s}", .{ addr, value, ann }) catch "";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.dim);
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
            row += 1;
        }
    }

    fn drawMaps(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.print(" Memory map ({d}) ", .{self.modules.all_ranges.items.len});
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        if (self.maps_scroll >= self.modules.all_ranges.items.len) {
            self.maps_scroll = self.modules.all_ranges.items.len - 1;
        }

        var row: usize = 0;
        var i = self.maps_scroll;
        while (i < self.modules.all_ranges.items.len and row < inner_h) : (i += 1) {
            const r = self.modules.all_ranges.items[i];
            var perms: [4]u8 = .{ '-', '-', '-', ' ' };
            if ((r.perms & 1) != 0) perms[0] = 'r';
            if ((r.perms & 2) != 0) perms[1] = 'w';
            if ((r.perms & 4) != 0) perms[2] = 'x';

            const contains = r.start <= self.dbg.regs.rsp and self.dbg.regs.rsp < r.end;
            var buf: [256]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "{s}0x{x:0>12}-0x{x:0>12} {s} {s}", .{
                if (contains) ">" else " ",
                r.start,
                r.end,
                perms[0..3],
                r.path,
            }) catch "";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            if ((r.perms & 4) != 0 and (r.perms & 2) != 0) {
                s.fg(term.Color.bright_red);
            } else if ((r.perms & 4) != 0) {
                s.fg(term.Color.bright_green);
            } else if ((r.perms & 2) != 0) {
                s.fg(term.Color.bright_yellow);
            } else {
                s.fg(term.Color.white);
            }
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
            row += 1;
        }
    }

    fn isPatched(self: *App, addr: u64) bool {
        for (self.patches.items) |p| {
            if (addr >= p.addr and addr < p.addr + p.original.len) return true;
        }
        return false;
    }

    fn drawPatches(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.print(" Patches ({d}) ", .{self.patches.items.len});
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        if (self.patches.items.len == 0) {
            s.moveTo(l.bottom_y + 1, 1);
            s.fg(term.Color.dim);
            s.raw("(no patches)");
            s.reset();
            return;
        }

        const total = self.patches.items.len;
        if (total == 0) return;
        if (self.panel_scroll >= total) self.panel_scroll = total - 1;

        var row: usize = 0;
        var pi = self.panel_scroll;
        while (pi < total and row < inner_h) : (pi += 1) {
            const p = self.patches.items[pi];
            const i = pi;
            var hexbuf: [64]u8 = @splat(0);
            var hlen: usize = 0;
            for (p.patched[0..@min(p.patched.len, 12)]) |b| {
                const part = std.fmt.bufPrint(hexbuf[hlen..], "{x:0>2} ", .{b}) catch break;
                hlen += part.len;
            }
            var buf: [200]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "{d}. 0x{x:0>16}  {d} bytes  {s}", .{
                i + 1,
                p.addr,
                p.original.len,
                hexbuf[0..hlen],
            }) catch "patch";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.bright_yellow);
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
            row += 1;
        }
    }

    fn collectXrefs(self: *App, target: u64) void {
        self.xref_count = 0;
        var fields: [128]u64 = undefined;
        var field_count: usize = 0;
        var scanned: usize = 0;
        const limit: usize = 96 * 1024 * 1024;

        for (self.modules.all_ranges.items) |r| {
            if ((r.perms & 4) == 0) continue;
            var addr = r.start;
            while (addr + 8 <= r.end and scanned < limit and field_count < fields.len) {
                var chunk: [65536]u8 = undefined;
                const n = self.dbg.readMemory(addr, &chunk) catch break;
                if (n < 8) break;

                var i: usize = 0;
                while (i + 8 <= n and field_count < fields.len) : (i += 1) {
                    const p = addr + i;
                    const v32 = std.mem.readInt(u32, chunk[i..][0..4], .little);
                    const disp: i32 = @bitCast(v32);
                    const from = @as(i64, @intCast(p)) + 4 + disp;
                    var hit = false;
                    if (from == @as(i64, @intCast(target))) {
                        fields[field_count] = p + 4;
                        field_count += 1;
                        hit = true;
                    }
                    if (!hit and v32 == @as(u32, @truncate(target))) {
                        fields[field_count] = p + 4;
                        field_count += 1;
                        hit = true;
                    }
                    if (!hit) {
                        const v64 = std.mem.readInt(u64, chunk[i..][0..8], .little);
                        if (v64 == target) {
                            fields[field_count] = p + 8;
                            field_count += 1;
                        }
                    }
                }

                scanned += n;
                if (n < chunk.len) break;
                addr += if (n > 8) n - 7 else n;
            }
            if (scanned >= limit or field_count >= fields.len) break;
        }

        for (fields[0..field_count]) |end_addr| {
            const start = self.resolveInsnStart(end_addr);
            var dup = false;
            var i: usize = 0;
            while (i < self.xref_count) : (i += 1) {
                if (self.xrefs[i] == start) dup = true;
            }
            if (dup) continue;
            if (self.xref_count < self.xrefs.len) {
                self.xrefs[self.xref_count] = start;
                self.xref_count += 1;
            }
        }
    }

    fn resolveInsnStart(self: *App, end_addr: u64) u64 {
        var best: ?u64 = null;
        var best_len: usize = 999;
        var s = end_addr -| 15;
        while (s < end_addr) : (s += 1) {
            var bytes: [16]u8 = undefined;
            const n = self.dbg.readMemory(s, &bytes) catch break;
            if (n == 0) break;
            const insn = disasm.decode(bytes[0..n], s) catch continue;
            if (insn.length < 4) continue;
            if (s + insn.length == end_addr and insn.length < best_len) {
                best = s;
                best_len = insn.length;
            }
        }
        return best orelse end_addr;
    }

    fn drawXref(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.print(" Xrefs ({d}) ", .{self.xref_count});
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        if (self.xref_count == 0) {
            s.moveTo(l.bottom_y + 1, 1);
            s.fg(term.Color.dim);
            s.raw("(no xrefs)");
            s.reset();
            return;
        }
        if (self.panel_scroll >= self.xref_count) self.panel_scroll = self.xref_count - 1;

        var row: usize = 0;
        var i = self.panel_scroll;
        while (i < self.xref_count and row < inner_h) : (i += 1) {
            const addr = self.xrefs[i];
            var label_buf: [128]u8 = undefined;
            const label = self.symbolLabel(addr, &label_buf);

            var text: []const u8 = "";
            var bytes: [16]u8 = undefined;
            const n = self.dbg.readMemory(addr, &bytes) catch 0;
            if (n > 0) {
                if (disasm.decode(bytes[0..n], addr)) |insn| {
                    text = insn.mnemonic();
                } else |_| {}
            }

            var buf: [240]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "0x{x:0>16}  {s}  {s}", .{ addr, label, text }) catch "";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(term.Color.bright_cyan);
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
            row += 1;
        }
    }

    fn readSourceFile(self: *App, path: []const u8) ?[]u8 {
        if (debugger.Debugger.readFileAlloc(self.allocator, path, 8 * 1024 * 1024)) |d| {
            return d;
        } else |_| {}

        if (path.len > 0 and path[0] == '/') return null;

        if (self.modules.fileForAddr(self.dbg.regs.rip)) |file| {
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            if (std.fs.path.dirname(file.path)) |dir| {
                const joined = std.fmt.bufPrint(&buf, "{s}/{s}", .{ dir, path }) catch return null;
                if (debugger.Debugger.readFileAlloc(self.allocator, joined, 8 * 1024 * 1024)) |d| {
                    return d;
                } else |_| {}
            }
        }

        return null;
    }

    fn drawSource(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.raw(" Source ");
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0 or inner_h == 0) return;

        const loc = self.modules.location(self.dbg.regs.rip) orelse {
            s.moveTo(l.bottom_y + 1, 1);
            s.fg(term.Color.dim);
            s.raw("no source info");
            s.reset();
            return;
        };

        var header_buf: [512]u8 = undefined;
        const header = std.fmt.bufPrint(&header_buf, "{s}:{d}", .{ loc.path, loc.line }) catch loc.path;
        s.moveTo(l.bottom_y + 1, 1);
        s.fg(term.Color.bright_cyan);
        s.raw(header[0..@min(header.len, inner_w)]);
        s.raw("  ");
        s.reset();

        if (inner_h <= 1) return;

        const data = self.readSourceFile(loc.path) orelse {
            s.moveTo(l.bottom_y + 2, 1);
            s.fg(term.Color.dim);
            s.raw("source file not found");
            s.reset();
            return;
        };
        defer self.allocator.free(data);

        const visible = inner_h - 1;
        const target: usize = if (loc.line == 0) 1 else loc.line;
        const half = visible / 2;
        const start_line: usize = if (target > half) target - half else 1;

        var line_no: usize = 1;
        var off: usize = 0;
        while (line_no < start_line and off < data.len) : (line_no += 1) {
            const nl = std.mem.indexOfScalarPos(u8, data, off, '\n') orelse {
                off = data.len;
                break;
            };
            off = nl + 1;
        }

        var row: usize = 0;
        while (row < visible and off <= data.len) : (row += 1) {
            const nl = std.mem.indexOfScalarPos(u8, data, off, '\n');
            const end = nl orelse data.len;
            var text = data[off..end];
            if (text.len > 0 and text[text.len - 1] == '\r') text = text[0 .. text.len - 1];

            s.moveTo(l.bottom_y + 2 + @as(u16, @intCast(row)), 1);
            if (line_no == target) s.bg(term.Color.bg_cursor);
            s.fg(if (line_no == target) term.Color.bright_white else term.Color.dim);
            s.print("{d: >5} ", .{line_no});
            s.fg(term.Color.bright_white);
            const avail = if (inner_w > 6) inner_w - 6 else 0;
            s.raw(text[0..@min(text.len, avail)]);
            s.reset();

            line_no += 1;
            if (nl == null) break;
            off = nl.? + 1;
        }
    }

    fn drawLocals(self: *App, l: Layout) void {
        const s = &self.screen;
        s.fg(term.Color.gray);
        s.box(l.bottom_y, 0, l.width, l.bottom_h);
        s.fg(term.Color.bright_white);
        s.raw(" Locals ");
        s.reset();

        const inner_w: usize = if (l.width > 2) l.width - 2 else 0;
        const inner_h: usize = if (l.bottom_h > 2) l.bottom_h - 2 else 0;
        if (inner_w == 0) return;

        var res = localsmod.evaluate(self.allocator, &self.modules, &self.dbg) catch null;
        if (res == null) {
            s.moveTo(l.bottom_y + 1, 1);
            s.fg(term.Color.dim);
            s.raw("no debug info");
            s.reset();
            return;
        }
        defer res.?.deinit();

        const n = res.?.items.len;
        if (n == 0) {
            s.moveTo(l.bottom_y + 1, 1);
            s.fg(term.Color.dim);
            s.raw("(no locals)");
            s.reset();
            return;
        }
        if (self.panel_scroll >= n) self.panel_scroll = n - 1;

        var row: usize = 0;
        var i = self.panel_scroll;
        while (i < n and row < inner_h) : (i += 1) {
            const item = res.?.items[i];
            const val = item.value[0..item.value_len];
            const tname = if (item.type_name.len > 0) item.type_name else "?";
            var buf: [320]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "{s}{s} = {s}  ({s})", .{
                if (item.is_param) "param " else "",
                item.name,
                val,
                tname,
            }) catch "";
            s.moveTo(l.bottom_y + 1 + @as(u16, @intCast(row)), 1);
            s.fg(if (item.is_param) term.Color.bright_cyan else term.Color.bright_white);
            s.raw(line[0..@min(line.len, inner_w)]);
            s.reset();
            row += 1;
        }
    }

    fn drawStatus(self: *App, l: Layout) void {
        _ = l;
        const s = &self.screen;
        const row = self.size.rows - 2;
        s.moveTo(row, 0);
        var i: u16 = 0;
        while (i < self.size.cols) : (i += 1) s.raw(" ");

        const maxw: usize = if (self.size.cols > 2) self.size.cols - 2 else 0;

        if (self.cmd_active) {
            s.moveTo(row, 0);
            s.fg(term.Color.bright_yellow);
            s.raw(":");
            s.fg(term.Color.bright_white);
            const len = @min(self.cmd_len, maxw);
            s.raw(self.cmd[0..len]);
            s.reset();
            return;
        }

        s.moveTo(row, 0);
        s.fg(term.Color.yellow);
        s.raw(" ");
        s.raw(self.status[0..@min(self.status_len, maxw)]);
        s.reset();
    }

    fn drawHelp(self: *App, l: Layout) void {
        _ = l;
        const s = &self.screen;
        const row = self.size.rows - 1;
        s.moveTo(row, 0);
        var i: u16 = 0;
        while (i < self.size.cols) : (i += 1) s.raw(" ");
        s.moveTo(row, 1);
        s.fg(term.Color.dim);
        const help = "s step  n next  f finish  c continue  b break  g goto  x hex  o console  Tab focus  q quit";
        const shown = @min(help.len, self.size.cols - 2);
        s.raw(help[0..shown]);
        s.reset();
    }
};

fn readExePath(allocator: std.mem.Allocator, pid: linux.pid_t) ![:0]u8 {
    var pbuf: [64]u8 = @splat(0);
    const path = std.fmt.bufPrint(pbuf[0..63], "/proc/{d}/exe", .{pid}) catch return error.NameTooLong;
    pbuf[path.len] = 0;
    const z: [*:0]const u8 = @ptrCast(&pbuf);

    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const rc = linux.readlink(z, &buf, buf.len);
    if (linux.errno(rc) != .SUCCESS or rc == 0) return error.UnknownProcess;
    return allocator.dupeSentinel(u8, buf[0..rc], 0);
}

fn appendFmt(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) !void {
    var tmp: [512]u8 = undefined;
    const s = std.fmt.bufPrint(&tmp, fmt, args) catch return error.NameTooLong;
    try buf.appendSlice(allocator, s);
}

fn collectCondition(it: anytype, out: []u8) usize {
    var len: usize = 0;
    var tok = it.next();
    while (tok) |t| : (tok = it.next()) {
        if (len > 0 and len < out.len) {
            out[len] = ' ';
            len += 1;
        }
        const n = @min(t.len, out.len - len);
        @memcpy(out[len..][0..n], t[0..n]);
        len += n;
    }
    return len;
}

fn parsePattern(text: []const u8, out: []u8, mask: []u8) ?usize {
    var buf: [256]u8 = undefined;
    var n: usize = 0;
    for (text) |c| {
        if (c == ' ' or c == '\t' or c == ',' or c == '-') continue;
        if (n >= buf.len) return null;
        buf[n] = c;
        n += 1;
    }
    if (n == 0 or n % 2 != 0) return null;
    const count = n / 2;
    if (count > out.len) return null;

    var i: usize = 0;
    while (i < count) : (i += 1) {
        const pair = buf[i * 2 .. i * 2 + 2];
        if (pair[0] == '?' and pair[1] == '?') {
            out[i] = 0;
            mask[i] = 0;
        } else {
            out[i] = std.fmt.parseInt(u8, pair, 16) catch return null;
            mask[i] = 0xFF;
        }
    }
    return count;
}

fn parseHexBytes(text: []const u8, out: []u8) ?usize {
    var buf: [128]u8 = undefined;
    var n: usize = 0;
    for (text) |c| {
        if (c == ' ' or c == '\t' or c == ',') continue;
        if (n >= buf.len) return null;
        buf[n] = c;
        n += 1;
    }
    if (n == 0 or n % 2 != 0) return null;
    const count = n / 2;
    if (count > out.len) return null;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        out[i] = std.fmt.parseInt(u8, buf[i * 2 .. i * 2 + 2], 16) catch return null;
    }
    return count;
}
