const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const debugger = @import("debugger.zig");
const elfmod = @import("elf.zig");
const modulesmod = @import("modules.zig");
const disasm = @import("disasm.zig");
const unwind = @import("unwind.zig");
const localsmod = @import("locals.zig");
const java = @import("java.zig");

const Out = struct {
    fn write(s: []const u8) void {
        var off: usize = 0;
        while (off < s.len) {
            const rc = linux.write(linux.STDOUT_FILENO, s[off..].ptr, s.len - off);
            if (linux.errno(rc) != .SUCCESS or rc == 0) return;
            off += rc;
        }
    }

    fn print(comptime fmt: []const u8, args: anytype) void {
        var buf: [4096]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
        write(s);
    }
};

const Ctx = struct {
    allocator: std.mem.Allocator,
    dbg: debugger.Debugger,
    elf: elfmod.Elf,
    data: []u8,
    path: [:0]const u8,
    owns_path: bool = false,
    base: u64,
    envp: [*:null]const ?[*:0]const u8,
    modules: modulesmod.Modules,
    had_error: bool = false,
    quit: bool = false,
    capture: bool = false,
    out_fd: linux.fd_t = -1,
    console: [8192]u8 = @splat(0),
    console_len: usize = 0,

    fn deinit(self: *Ctx) void {
        if (self.out_fd >= 0) {
            _ = linux.close(self.out_fd);
            self.out_fd = -1;
        }
        self.modules.deinit();
        self.dbg.deinit(self.allocator);
        self.elf.deinit(self.allocator);
        self.allocator.free(self.data);
        if (self.owns_path) self.allocator.free(self.path);
    }
};

pub fn run(
    allocator: std.mem.Allocator,
    target: ?[:0]const u8,
    attach_pid: ?linux.pid_t,
    core_path: ?[]const u8,
    argv: [*:null]const ?[*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
    java_mode: bool,
    commands: []const []const u8,
) !u8 {
    var ctx = try setup(allocator, target, attach_pid, core_path, argv, envp, java_mode, false);
    defer ctx.deinit();

    for (commands) |cmd_line| {
        const line = std.mem.trim(u8, cmd_line, " \t\r\n");
        if (line.len == 0 or line[0] == '#') continue;
        execute(&ctx, line) catch |err| {
            Out.print("error: {s}\n", .{@errorName(err)});
            ctx.had_error = true;
        };
        if (ctx.quit) break;
    }

    if (ctx.dbg.pid > 0) ctx.dbg.kill();
    return if (ctx.had_error) 1 else 0;
}

pub fn repl(
    allocator: std.mem.Allocator,
    target: ?[:0]const u8,
    attach_pid: ?linux.pid_t,
    core_path: ?[]const u8,
    argv: [*:null]const ?[*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
    java_mode: bool,
    initial: []const []const u8,
) !u8 {
    var ctx = try setup(allocator, target, attach_pid, core_path, argv, envp, java_mode, true);
    defer ctx.deinit();

    for (initial) |cmd_line| {
        const line = std.mem.trim(u8, cmd_line, " \t\r\n");
        if (line.len == 0 or line[0] == '#') continue;
        execute(&ctx, line) catch |err| {
            Out.print("error: {s}\n", .{@errorName(err)});
            ctx.had_error = true;
        };
        if (ctx.quit) break;
    }

    const is_tty = blk: {
        _ = posix.tcgetattr(linux.STDIN_FILENO) catch break :blk false;
        break :blk true;
    };

    if (!ctx.quit and is_tty) {
        Out.print("rebug cli (pid {d}); type help for commands\n", .{ctx.dbg.pid});
    }

    var line_buf: [1024]u8 = undefined;
    while (!ctx.quit) {
        pumpOutput(&ctx);
        if (is_tty) Out.print("rebug> ", .{});
        const line = readLine(&line_buf) orelse break;
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0) continue;
        execute(&ctx, trimmed) catch |err| {
            Out.print("error: {s}\n", .{@errorName(err)});
            ctx.had_error = true;
        };
    }

    if (ctx.dbg.pid > 0) ctx.dbg.kill();
    return if (ctx.had_error) 1 else 0;
}

fn setup(
    allocator: std.mem.Allocator,
    target: ?[:0]const u8,
    attach_pid: ?linux.pid_t,
    core_path: ?[]const u8,
    argv: [*:null]const ?[*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
    java_mode: bool,
    capture: bool,
) !Ctx {
    if (core_path) |cp| return setupCore(allocator, cp, target, envp, capture);
    var path: [:0]const u8 = undefined;
    if (attach_pid) |pid| {
        path = try readExePath(allocator, pid);
    } else {
        path = target.?;
    }
    errdefer if (attach_pid != null) allocator.free(path);

    const data = try debugger.Debugger.readFileAlloc(allocator, path, 512 * 1024 * 1024);
    errdefer allocator.free(data);
    var elf = try elfmod.Elf.init(allocator, data);
    errdefer elf.deinit(allocator);

    var dbg = debugger.Debugger.init(allocator);
    errdefer dbg.deinit(allocator);
    dbg.setPassSignals(java_mode);

    var pipe_fds = [2]linux.fd_t{ -1, -1 };
    errdefer {
        if (pipe_fds[0] >= 0) _ = linux.close(pipe_fds[0]);
        if (pipe_fds[1] >= 0) _ = linux.close(pipe_fds[1]);
    }

    if (capture and attach_pid == null) {
        if (linux.errno(linux.pipe(&pipe_fds)) == .SUCCESS) {
            const fl = linux.fcntl(pipe_fds[0], linux.F.GETFL, 0);
            if (linux.errno(fl) == .SUCCESS) {
                const nonblock: u32 = @bitCast(linux.O{ .NONBLOCK = true });
                _ = linux.fcntl(pipe_fds[0], linux.F.SETFL, fl | nonblock);
            }
        }
    }

    if (attach_pid) |pid| {
        try dbg.attach(allocator, pid);
    } else {
        try dbg.spawn(path.ptr, argv, envp, pipe_fds[1]);
        if (pipe_fds[1] >= 0) {
            _ = linux.close(pipe_fds[1]);
            pipe_fds[1] = -1;
        }
    }

    var ctx = Ctx{
        .allocator = allocator,
        .dbg = dbg,
        .elf = elf,
        .data = data,
        .path = path,
        .owns_path = attach_pid != null,
        .base = 0,
        .envp = envp,
        .modules = modulesmod.Modules.init(allocator),
        .capture = capture,
        .out_fd = pipe_fds[0],
    };
    pipe_fds[0] = -1;

    ctx.base = findBase(&ctx) orelse 0;
    const entry = ctx.base + ctx.elf.entry;

    if (attach_pid == null) {
        if (ctx.base != 0 or !ctx.elf.isPie()) {
            if (ctx.dbg.regs.rip != entry) {
                _ = ctx.dbg.toggleBreakpoint(allocator, entry) catch {};
                _ = ctx.dbg.cont() catch {};
                ctx.dbg.removeBreakpoint(entry) catch {};
                ctx.dbg.clearPending();
            }
        }
    }

    ctx.modules.refresh(ctx.dbg.pid) catch {};
    if (ctx.dbg.state != .stopped) describe(&ctx);
    return ctx;
}

fn setupCore(
    allocator: std.mem.Allocator,
    core_path: []const u8,
    exe_override: ?[:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
    capture: bool,
) !Ctx {
    var dbg = debugger.Debugger.init(allocator);
    errdefer dbg.deinit(allocator);

    const exe_path = try dbg.loadCore(core_path, if (exe_override) |e| e else null);
    errdefer allocator.free(exe_path);

    const data = try debugger.Debugger.readFileAlloc(allocator, exe_path, 512 * 1024 * 1024);
    errdefer allocator.free(data);
    var elf = try elfmod.Elf.init(allocator, data);
    errdefer elf.deinit(allocator);

    var ctx = Ctx{
        .allocator = allocator,
        .dbg = dbg,
        .elf = elf,
        .data = data,
        .path = exe_path,
        .owns_path = true,
        .base = 0,
        .envp = envp,
        .modules = modulesmod.Modules.init(allocator),
        .capture = capture,
        .out_fd = -1,
    };
    ctx.modules.refreshFromMapsText(dbg.coreMaps(), dbg.pid) catch {};
    ctx.base = findBase(&ctx) orelse 0;
    if (capture) {
        Out.print("core pid {d} tid {d} rip 0x{x} exe {s}\n", .{ ctx.dbg.pid, ctx.dbg.tid, ctx.dbg.regs.rip, ctx.path });
    }
    return ctx;
}

fn readLine(buf: []u8) ?[]const u8 {
    var len: usize = 0;
    while (true) {
        var b: [1]u8 = undefined;
        const n = linux.read(linux.STDIN_FILENO, &b, 1);
        if (linux.errno(n) != .SUCCESS) return null;
        if (n == 0) {
            if (len == 0) return null;
            break;
        }
        if (b[0] == '\n') break;
        if (b[0] == '\r') continue;
        if (len < buf.len) {
            buf[len] = b[0];
            len += 1;
        }
    }
    return buf[0..len];
}

fn pumpOutput(ctx: *Ctx) void {
    if (ctx.out_fd < 0) return;
    var buf: [1024]u8 = undefined;
    while (true) {
        const rc = linux.read(ctx.out_fd, &buf, buf.len);
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        const n: usize = rc;
        if (n >= ctx.console.len) {
            @memcpy(ctx.console[0..], buf[n - ctx.console.len .. n]);
            ctx.console_len = ctx.console.len;
            continue;
        }
        if (ctx.console_len + n > ctx.console.len) {
            const drop = ctx.console_len + n - ctx.console.len;
            const keep = ctx.console_len - drop;
            std.mem.copyForwards(u8, ctx.console[0..keep], ctx.console[drop..ctx.console_len]);
            ctx.console_len = keep;
        }
        @memcpy(ctx.console[ctx.console_len..][0..n], buf[0..n]);
        ctx.console_len += n;
    }
}

fn contInteractive(ctx: *Ctx) !debugger.StopReason {
    try ctx.dbg.resumeAsync(0);
    while (true) {
        pumpOutput(ctx);
        const res = try ctx.dbg.pollStop();
        if (res == .done) break;
        var fds = [_]linux.pollfd{.{ .fd = -1, .events = 0 }};
        _ = linux.poll(&fds, 1, 20);
    }
    return ctx.dbg.stopReason();
}

fn isLiveCommand(name: []const u8) bool {
    const live = [_][]const u8{
        "c", "continue", "run", "s", "step", "si", "n", "next", "f", "finish",
        "u", "until", "line", "nl", "nextline", "sline", "step-line", "stepline",
        "b", "break", "cond", "condition", "watch", "unwatch", "reg", "setreg",
        "patch", "p", "revert", "undo", "java-agent", "jattach",
    };
    for (live) |cmd| {
        if (eql(name, cmd)) return true;
    }
    return false;
}

fn execute(ctx: *Ctx, line: []const u8) !void {
    var it = std.mem.tokenizeAny(u8, line, " \t");
    const name = it.next() orelse return;

    if (ctx.dbg.core_mode and isLiveCommand(name)) {
        Out.print("not available in core mode\n", .{});
        return;
    }

    if (eql(name, "quit") or eql(name, "q")) {
        ctx.quit = true;
        return;
    }
    if (eql(name, "help") or eql(name, "?")) {
        Out.print(
            "commands: g b cond bdel ben bdis watch unwatch x patch reg find xref\n" ++
                "          s n line sline u f c run bt regs where threads thread\n" ++
                "          modules maps breakpoints console info set show save quit\n" ++
                "          java java-agent locals\n",
            .{},
        );
        return;
    }
    if (eql(name, "c") or eql(name, "continue") or eql(name, "run")) {
        const reason = if (ctx.capture) try contInteractive(ctx) else try ctx.dbg.cont();
        describeReason(ctx, reason);
        return;
    }
    if (eql(name, "s") or eql(name, "step") or eql(name, "si")) {
        var count: usize = 1;
        if (it.next()) |tok| count = std.fmt.parseInt(usize, tok, 10) catch 1;
        var i: usize = 0;
        while (i < count and ctx.dbg.state == .stopped) : (i += 1) {
            const reason = try ctx.dbg.step();
            if (i + 1 == count) describeReason(ctx, reason);
        }
        return;
    }
    if (eql(name, "n") or eql(name, "next")) {
        try doNext(ctx);
        return;
    }
    if (eql(name, "line") or eql(name, "nl") or eql(name, "nextline")) {
        if (ctx.modules.nextLine(ctx.dbg.regs.rip)) |addr| {
            try runTo(ctx, addr);
        } else {
            try doNext(ctx);
        }
        return;
    }
    if (eql(name, "sline") or eql(name, "step-line") or eql(name, "stepline")) {
        try doLineStep(ctx);
        return;
    }
    if (eql(name, "f") or eql(name, "finish")) {
        try doFinish(ctx);
        return;
    }
    if (eql(name, "u") or eql(name, "until")) {
        const arg = it.next() orelse {
            Out.print("usage: until <addr|symbol>\n", .{});
            return;
        };
        const addr = parseAddress(ctx, arg) orelse {
            Out.print("unknown address: {s}\n", .{arg});
            ctx.had_error = true;
            return;
        };
        if (addr == ctx.dbg.regs.rip) {
            const reason = try ctx.dbg.step();
            describeReason(ctx, reason);
        } else {
            try runTo(ctx, addr);
        }
        return;
    }
    if (eql(name, "g") or eql(name, "goto") or eql(name, "seek")) {
        const addr_s = it.next() orelse return;
        const addr = parseAddress(ctx, addr_s) orelse {
            Out.print("unknown address: {s}\n", .{addr_s});
            ctx.had_error = true;
            return;
        };
        Out.print("0x{x}\n", .{addr});
        return;
    }
    if (eql(name, "b") or eql(name, "break")) {
        var addr = ctx.dbg.regs.rip;
        var cond_buf: [256]u8 = @splat(0);
        var cond_len: usize = 0;
        if (it.next()) |a| {
            if (eql(a, "if")) {
                cond_len = collectCondition(&it, &cond_buf);
            } else {
                addr = parseAddress(ctx, a) orelse {
                    Out.print("unknown address: {s}\n", .{a});
                    ctx.had_error = true;
                    return;
                };
                if (it.next()) |t| {
                    if (eql(t, "if")) cond_len = collectCondition(&it, &cond_buf);
                }
            }
        }
        _ = try ctx.dbg.toggleBreakpoint(ctx.allocator, addr);
        if (cond_len > 0) {
            _ = try ctx.dbg.setBreakpointCondition(ctx.allocator, addr, cond_buf[0..cond_len]);
            Out.print("breakpoint 0x{x} if {s}\n", .{ addr, cond_buf[0..cond_len] });
        } else {
            Out.print("breakpoint 0x{x}\n", .{addr});
        }
        return;
    }
    if (eql(name, "cond")) {
        const addr_s = it.next() orelse return;
        const addr = parseAddress(ctx, addr_s) orelse return;
        var cond_buf: [256]u8 = @splat(0);
        const cond_len = collectCondition(&it, &cond_buf);
        if (cond_len > 0) _ = try ctx.dbg.setBreakpointCondition(ctx.allocator, addr, cond_buf[0..cond_len]);
        return;
    }
    if (eql(name, "watch")) {
        const addr_s = it.next() orelse return;
        const addr = parseAddress(ctx, addr_s) orelse return;
        var size: u8 = 8;
        var kind: debugger.WatchKind = .write;
        if (it.next()) |tok| {
            if (eql(tok, "rw")) {
                kind = .read_write;
            } else {
                size = std.fmt.parseInt(u8, tok, 10) catch size;
            }
        }
        const idx = try ctx.dbg.addWatchpoint(ctx.allocator, addr, size, kind);
        Out.print("watchpoint dr{d} 0x{x}\n", .{ idx, addr });
        return;
    }
    if (eql(name, "unwatch")) {
        const tok = it.next() orelse return;
        const idx = std.fmt.parseInt(usize, tok, 10) catch return;
        try ctx.dbg.removeWatchpoint(idx);
        return;
    }
    if (eql(name, "thread") or eql(name, "tid")) {
        const arg = it.next() orelse return;
        const val = std.fmt.parseInt(i64, arg, 10) catch return;
        var tid: ?i32 = null;
        if (val > 0) {
            const v: i32 = @intCast(val);
            if (ctx.dbg.findThread(v) != null) {
                tid = v;
            } else if (val >= 1 and val <= ctx.dbg.threads.items.len) {
                tid = ctx.dbg.threads.items[@intCast(val - 1)].tid;
            }
        }
        if (tid) |t| {
            if (ctx.dbg.selectThread(t)) {
                Out.print("thread {d} rip 0x{x}\n", .{ t, ctx.dbg.regs.rip });
            } else {
                Out.print("thread not stopped\n", .{});
            }
        } else {
            Out.print("no such thread\n", .{});
        }
        return;
    }
    if (eql(name, "threads") or eql(name, "thr")) {
        for (ctx.dbg.threads.items) |t| {
            var comm_buf: [64]u8 = @splat(0);
            const comm = readThreadName(ctx.dbg.pid, t.tid, &comm_buf);
            const state_name: []const u8 = switch (t.state) {
                .stopped => "stopped",
                .running => "running",
                .exited => "exited",
            };
            Out.print("tid {d} {s} rip 0x{x} {s}\n", .{ t.tid, state_name, t.regs.rip, comm });
        }
        return;
    }
    if (eql(name, "where")) {
        if (ctx.modules.location(ctx.dbg.regs.rip)) |loc| {
            Out.print("{s}:{d}\n", .{ loc.path, loc.line });
        } else {
            Out.print("no source info\n", .{});
        }
        return;
    }
    if (eql(name, "regs") or eql(name, "info registers")) {
        printRegs(ctx);
        return;
    }
    if (eql(name, "locals") or eql(name, "vars")) {
        var res = localsmod.evaluate(ctx.allocator, &ctx.modules, &ctx.dbg) catch null;
        if (res == null) {
            Out.print("(no locals)\n", .{});
            return;
        }
        defer res.?.deinit();
        if (res.?.items.len == 0) {
            Out.print("(no locals)\n", .{});
            return;
        }
        for (res.?.items) |item| {
            const val = item.value[0..item.value_len];
            const tname = if (item.type_name.len > 0) item.type_name else "?";
            Out.print("{s}{s} = {s} ({s})\n", .{
                if (item.is_param) "param " else "",
                item.name,
                val,
                tname,
            });
        }
        return;
    }
    if (eql(name, "info") or eql(name, "pid") or eql(name, "state")) {
        printInfo(ctx);
        return;
    }
    if (eql(name, "modules") or eql(name, "mods")) {
        Out.print("{d} module(s), {d} JIT symbol(s)\n", .{ ctx.modules.fileCount(), ctx.modules.perf_symbols.items.len });
        for (ctx.modules.files.items) |f| {
            Out.print("0x{x:0>16} {s}\n", .{ f.base, f.path });
        }
        return;
    }
    if (eql(name, "java") or eql(name, "jmethods")) {
        ctx.modules.refreshPerf(ctx.dbg.pid);
        Out.print("{d} JIT symbol(s)\n", .{ctx.modules.perf_symbols.items.len});
        for (ctx.modules.perf_symbols.items) |sym| {
            Out.print("0x{x:0>16} {s}\n", .{ sym.start, sym.name });
        }
        return;
    }
    if (eql(name, "java-agent") or eql(name, "jattach")) {
        const res = java.loadAgentLive(ctx.allocator, &ctx.dbg, ctx.envp);
        ctx.modules.refreshPerf(ctx.dbg.pid);
        if (res == .loaded or res == .already) ctx.dbg.setPassSignals(true);
        switch (res) {
            .loaded => Out.print("java agent loaded ({d} JIT symbol(s))\n", .{ctx.modules.perf_symbols.items.len}),
            .already => Out.print("java agent already loaded ({d} JIT symbol(s))\n", .{ctx.modules.perf_symbols.items.len}),
            .no_agent => {
                Out.print("java agent library not found (set REBUG_AGENT)\n", .{});
                ctx.had_error = true;
            },
            .no_jcmd => {
                Out.print("jcmd not found in PATH\n", .{});
                ctx.had_error = true;
            },
            .failed => {
                Out.print("java agent load failed\n", .{});
                ctx.had_error = true;
            },
        }
        return;
    }
    if (eql(name, "maps") or eql(name, "map")) {
        for (ctx.modules.all_ranges.items) |r| {
            var perms: [3]u8 = .{ '-', '-', '-' };
            if ((r.perms & 1) != 0) perms[0] = 'r';
            if ((r.perms & 2) != 0) perms[1] = 'w';
            if ((r.perms & 4) != 0) perms[2] = 'x';
            Out.print("0x{x:0>12}-0x{x:0>12} {s} {s}\n", .{ r.start, r.end, perms[0..3], r.path });
        }
        return;
    }
    if (eql(name, "breakpoints") or eql(name, "bl")) {
        for (ctx.dbg.breakpoints.items, 0..) |bp, i| {
            const cond = if (bp.cond) |c| c else "";
            Out.print("{d} 0x{x} {s} hits {d} {s}{s}\n", .{
                i + 1,
                bp.addr,
                if (bp.enabled) "on" else "off",
                bp.hits,
                if (cond.len > 0) "if " else "",
                cond,
            });
        }
        for (ctx.dbg.watchpoints.items) |wp| {
            Out.print("dr{d} 0x{x} size {d} {s}\n", .{
                wp.index,
                wp.addr,
                wp.size,
                if (wp.kind == .write) "write" else "read/write",
            });
        }
        return;
    }
    if (eql(name, "disasm") or eql(name, "d")) {
        const addr_s = it.next() orelse return;
        const addr = parseAddress(ctx, addr_s) orelse return;
        var count: usize = 10;
        if (it.next()) |tok| count = std.fmt.parseInt(usize, tok, 10) catch count;
        printDisasm(ctx, addr, count);
        return;
    }
    if (eql(name, "console")) {
        pumpOutput(ctx);
        if (ctx.console_len == 0) {
            Out.print("(no output)\n", .{});
        } else {
            Out.write(ctx.console[0..ctx.console_len]);
            if (ctx.console[ctx.console_len - 1] != '\n') Out.print("\n", .{});
        }
        return;
    }
    if (eql(name, "set")) {
        const key = it.next() orelse return;
        const val = it.next() orelse return;
        if (eql(key, "follow-exec") or eql(key, "follow_exec")) {
            const on = eql(val, "on") or eql(val, "1") or eql(val, "true");
            ctx.dbg.setFollowExec(on);
            Out.print("follow-exec {s}\n", .{if (on) "on" else "off"});
        } else if (eql(key, "follow-fork") or eql(key, "follow_fork")) {
            const child = eql(val, "child");
            if (!child and !eql(val, "parent")) {
                Out.print("follow-fork is parent or child\n", .{});
                return;
            }
            ctx.dbg.setFollowForkChild(child);
            Out.print("follow-fork {s}\n", .{if (child) "child" else "parent"});
        } else if (eql(key, "pass-signals") or eql(key, "pass_signals")) {
            const on = eql(val, "on") or eql(val, "1") or eql(val, "true");
            ctx.dbg.setPassSignals(on);
            Out.print("pass-signals {s}\n", .{if (on) "on" else "off"});
        }
        return;
    }
    if (eql(name, "show")) {
        const key = it.next() orelse return;
        if (eql(key, "follow-exec")) {
            Out.print("follow-exec {s}\n", .{if (ctx.dbg.follow_exec) "on" else "off"});
        } else if (eql(key, "follow-fork")) {
            Out.print("follow-fork {s}\n", .{if (ctx.dbg.follow_fork_child) "child" else "parent"});
        } else if (eql(key, "pass-signals")) {
            Out.print("pass-signals {s}\n", .{if (ctx.dbg.pass_signals) "on" else "off"});
        }
        return;
    }
    if (eql(name, "bt") or eql(name, "backtrace")) {
        printBacktrace(ctx);
        return;
    }
    if (eql(name, "x") or eql(name, "dump")) {
        const addr_s = it.next() orelse return;
        const addr = parseAddress(ctx, addr_s) orelse {
            Out.print("unknown address: {s}\n", .{addr_s});
            return;
        };
        var len: usize = 64;
        if (it.next()) |tok| len = std.fmt.parseInt(usize, tok, 10) catch len;
        printHex(ctx, addr, len);
        return;
    }
    if (eql(name, "xref") or eql(name, "refs")) {
        const arg = it.next() orelse return;
        const target = parseAddress(ctx, arg) orelse {
            Out.print("unknown address: {s}\n", .{arg});
            return;
        };
        var fields: [128]u64 = undefined;
        const fc = collectXrefFields(ctx, target, &fields);
        var starts: [128]u64 = undefined;
        var sc: usize = 0;
        for (fields[0..fc]) |end_addr| {
            const start = resolveInsnStart(ctx, end_addr);
            var dup = false;
            var j: usize = 0;
            while (j < sc) : (j += 1) {
                if (starts[j] == start) dup = true;
            }
            if (dup) continue;
            starts[sc] = start;
            sc += 1;

            var label_buf: [128]u8 = undefined;
            const label = symbolLabel(ctx, start, &label_buf);
            var text: []const u8 = "";
            var bytes: [16]u8 = undefined;
            const n = ctx.dbg.readMemory(start, &bytes) catch 0;
            if (n > 0) {
                if (disasm.decode(bytes[0..n], start)) |insn| {
                    text = insn.mnemonic();
                } else |_| {}
            }
            Out.print("0x{x:0>16} {s} {s}\n", .{ start, label, text });
        }
        return;
    }
    if (eql(name, "find")) {
        const pat_s = it.next() orelse return;
        var pat: [64]u8 = @splat(0);
        var mask: [64]u8 = @splat(0);
        const plen = parsePattern(pat_s, &pat, &mask) orelse {
            Out.print("invalid pattern\n", .{});
            return;
        };
        if (findPattern(ctx, pat[0..plen], mask[0..plen])) |addr| {
            Out.print("found 0x{x}\n", .{addr});
        } else {
            Out.print("not found\n", .{});
        }
        return;
    }

    Out.print("unknown command: {s}\n", .{name});
    ctx.had_error = true;
}

fn printInfo(ctx: *Ctx) void {
    const state_name: []const u8 = switch (ctx.dbg.state) {
        .stopped => "stopped",
        .running => "running",
        .exited => "exited",
        .signalled => "signalled",
    };
    Out.print("pid {d} tid {d} threads {d} state {s} rip 0x{x}\n", .{
        ctx.dbg.pid,
        ctx.dbg.tid,
        ctx.dbg.threadCount(),
        state_name,
        ctx.dbg.regs.rip,
    });
    if (ctx.modules.location(ctx.dbg.regs.rip)) |loc| {
        Out.print("{s}:{d}\n", .{ loc.path, loc.line });
    }
}

fn printDisasm(ctx: *Ctx, addr_in: u64, count: usize) void {
    var addr = addr_in;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        var bytes: [16]u8 = undefined;
        const n = ctx.dbg.readMemory(addr, &bytes) catch 0;
        if (n == 0) break;
        const insn = disasm.decode(bytes[0..n], addr) catch {
            Out.print("0x{x:0>16} {x:0>2} db\n", .{ addr, bytes[0] });
            addr += 1;
            continue;
        };
        var hexbuf: [64]u8 = @splat(0);
        var hlen: usize = 0;
        var bi: usize = 0;
        while (bi < insn.length and bi < 8) : (bi += 1) {
            const part = std.fmt.bufPrint(hexbuf[hlen..], "{x:0>2} ", .{insn.bytes[bi]}) catch break;
            hlen += part.len;
        }
        if (insn.length > 8) {
            const part = std.fmt.bufPrint(hexbuf[hlen..], "..", .{}) catch "";
            hlen += part.len;
        }
        Out.print("0x{x:0>16} {s} {s}\n", .{ addr, hexbuf[0..hlen], insn.mnemonic() });
        addr += insn.length;
    }
}

fn doLineStep(ctx: *Ctx) !void {
    if (ctx.dbg.state != .stopped) {
        Out.print("process is not running\n", .{});
        return;
    }
    const start = ctx.modules.location(ctx.dbg.regs.rip) orelse {
        const reason = try ctx.dbg.step();
        describeReason(ctx, reason);
        return;
    };
    const start_path = start.path;
    const start_line = start.line;

    var i: usize = 0;
    while (i < 1000 and ctx.dbg.state == .stopped) : (i += 1) {
        const reason = try ctx.dbg.step();
        const changed = switch (reason) {
            .step => false,
            else => true,
        };
        if (changed) {
            describeReason(ctx, reason);
            return;
        }
        const loc = ctx.modules.location(ctx.dbg.regs.rip) orelse {
            describeReason(ctx, .step);
            return;
        };
        if (!std.mem.eql(u8, loc.path, start_path) or loc.line != start_line) {
            describeReason(ctx, .step);
            return;
        }
    }
    describeReason(ctx, .step);
}

fn describe(ctx: *Ctx) void {
    switch (ctx.dbg.state) {
        .stopped => {
            Out.print("stopped at 0x{x}\n", .{ctx.dbg.regs.rip});
        },
        .exited => Out.print("exited with code {d}\n", .{ctx.dbg.exit_code}),
        .signalled => Out.print("terminated by signal {d}\n", .{ctx.dbg.term_signal}),
        .running => Out.print("running\n", .{}),
    }
}

fn describeReason(ctx: *Ctx, reason: debugger.StopReason) void {
    switch (reason) {
        .breakpoint => |addr| Out.print("breakpoint at 0x{x}\n", .{addr}),
        .watchpoint => |addr| Out.print("watchpoint at 0x{x}\n", .{addr}),
        .exec => {
            refreshAfterExec(ctx);
            Out.print("exec stopped at 0x{x}\n", .{ctx.dbg.regs.rip});
        },
        .fork => |pid| {
            refreshAfterFork(ctx);
            Out.print("fork: following child pid {d} at 0x{x}\n", .{ pid, ctx.dbg.regs.rip });
        },
        .step => Out.print("stopped at 0x{x}\n", .{ctx.dbg.regs.rip}),
        .signal => |sig| Out.print("signal {d} at 0x{x}\n", .{ sig, ctx.dbg.regs.rip }),
        .exited => |code| Out.print("exited with code {d}\n", .{code}),
        .signalled => |sig| Out.print("terminated by signal {d}\n", .{sig}),
        .none => describe(ctx),
    }
}

fn refreshAfterFork(ctx: *Ctx) void {
    ctx.modules.refresh(ctx.dbg.pid) catch {};
    ctx.base = findBase(ctx) orelse ctx.base;
}

fn refreshAfterExec(ctx: *Ctx) void {
    const SavedBp = struct { addr: u64, enabled: bool, cond: ?[]u8 };
    var saved = std.ArrayList(SavedBp).empty;
    defer {
        for (saved.items) |bp| if (bp.cond) |c| ctx.allocator.free(c);
        saved.deinit(ctx.allocator);
    }
    for (ctx.dbg.breakpoints.items) |bp| {
        const cond = if (bp.cond) |c| ctx.allocator.dupe(u8, c) catch null else null;
        saved.append(ctx.allocator, .{ .addr = bp.addr, .enabled = bp.enabled, .cond = cond }) catch {};
    }

    if (readExePath(ctx.allocator, ctx.dbg.pid)) |new_path| {
        if (!std.mem.eql(u8, new_path, ctx.path)) {
            if (ctx.owns_path) ctx.allocator.free(ctx.path);
            ctx.path = new_path;
            ctx.owns_path = true;
        } else {
            ctx.allocator.free(new_path);
        }
    } else |_| {}

    const data = debugger.Debugger.readFileAlloc(ctx.allocator, ctx.path, 512 * 1024 * 1024) catch return;
    const elf = elfmod.Elf.init(ctx.allocator, data) catch {
        ctx.allocator.free(data);
        return;
    };

    ctx.elf.deinit(ctx.allocator);
    ctx.allocator.free(ctx.data);
    ctx.data = data;
    ctx.elf = elf;
    ctx.base = findBase(ctx) orelse 0;
    ctx.modules.refresh(ctx.dbg.pid) catch {};

    ctx.dbg.clearBreakpoints(ctx.allocator);
    for (saved.items) |bp| {
        _ = ctx.dbg.toggleBreakpoint(ctx.allocator, bp.addr) catch continue;
        if (bp.cond) |c| _ = ctx.dbg.setBreakpointCondition(ctx.allocator, bp.addr, c) catch {};
        if (!bp.enabled) {
            for (ctx.dbg.breakpoints.items, 0..) |cur, idx| {
                if (cur.addr == bp.addr) {
                    ctx.dbg.setBreakpointEnabled(idx, false) catch {};
                    break;
                }
            }
        }
    }
    ctx.dbg.reapplyWatchpoints() catch {};
}

fn runTo(ctx: *Ctx, addr: u64) !void {
    var added = false;
    if (ctx.dbg.findBreakpoint(addr) == null) {
        _ = try ctx.dbg.toggleBreakpoint(ctx.allocator, addr);
        added = true;
    }
    const reason = if (ctx.capture) try contInteractive(ctx) else try ctx.dbg.cont();
    if (added) ctx.dbg.removeBreakpoint(addr) catch {};
    describeReason(ctx, reason);
}

fn doNext(ctx: *Ctx) !void {
    var bytes: [16]u8 = undefined;
    const n = ctx.dbg.readMemory(ctx.dbg.regs.rip, &bytes) catch 0;
    const insn = disasm.decode(bytes[0..n], ctx.dbg.regs.rip) catch null;
    if (insn != null and insn.?.is_call) {
        try runTo(ctx, ctx.dbg.regs.rip + insn.?.length);
    } else {
        const reason = try ctx.dbg.step();
        describeReason(ctx, reason);
    }
}

fn doFinish(ctx: *Ctx) !void {
    var stack_addr = ctx.dbg.regs.rsp;
    if (symbolStart(ctx, ctx.dbg.regs.rip)) |start| {
        if (ctx.dbg.regs.rip >= start + 4) {
            var prologue: [4]u8 = undefined;
            const pn = ctx.dbg.readMemory(start, &prologue) catch 0;
            if (pn == 4 and (prologue[0] == 0x55 or prologue[0] == 0xCC) and
                prologue[1] == 0x48 and prologue[2] == 0x89 and prologue[3] == 0xE5)
            {
                stack_addr = ctx.dbg.regs.rbp + 8;
            }
        }
    }
    var raw: [8]u8 = undefined;
    const n = ctx.dbg.readMemory(stack_addr, &raw) catch 0;
    if (n != 8) {
        Out.print("cannot read return address\n", .{});
        return;
    }
    const ret = std.mem.readInt(u64, raw[0..8], .little);
    try runTo(ctx, ret);
}

fn readThreadName(pid: linux.pid_t, tid: linux.pid_t, buf: []u8) []const u8 {
    var pbuf: [80]u8 = @splat(0);
    const path = std.fmt.bufPrint(pbuf[0..79], "/proc/{d}/task/{d}/comm", .{ pid, tid }) catch return "";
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

fn printRegs(ctx: *Ctx) void {
    const r = ctx.dbg.regs;
    Out.print("rax {x:0>16} rbx {x:0>16} rcx {x:0>16} rdx {x:0>16}\n", .{ r.rax, r.rbx, r.rcx, r.rdx });
    Out.print("rsi {x:0>16} rdi {x:0>16} rbp {x:0>16} rsp {x:0>16}\n", .{ r.rsi, r.rdi, r.rbp, r.rsp });
    Out.print("r8  {x:0>16} r9  {x:0>16} r10 {x:0>16} r11 {x:0>16}\n", .{ r.r8, r.r9, r.r10, r.r11 });
    Out.print("r12 {x:0>16} r13 {x:0>16} r14 {x:0>16} r15 {x:0>16}\n", .{ r.r12, r.r13, r.r14, r.r15 });
    Out.print("rip {x:0>16} eflags {x:0>16}\n", .{ r.rip, r.eflags });
}

fn printHex(ctx: *Ctx, addr: u64, len: usize) void {
    var off: usize = 0;
    while (off < len) {
        const a = addr + off;
        const row_len = @min(16, len - off);
        var bytes: [16]u8 = @splat(0);
        const n = ctx.dbg.readMemory(a, bytes[0..row_len]) catch 0;
        Out.print("0x{x:0>16}  ", .{a});
        var i: usize = 0;
        while (i < 16) : (i += 1) {
            if (i < n) Out.print("{x:0>2} ", .{bytes[i]}) else Out.print("   ", .{});
        }
        Out.print(" ", .{});
        i = 0;
        while (i < n) : (i += 1) {
            const ch = bytes[i];
            if (ch >= 0x20 and ch < 0x7F) Out.print("{c}", .{ch}) else Out.print(".", .{});
        }
        Out.print("\n", .{});
        off += n;
        if (n < row_len) break;
    }
}

fn printBacktrace(ctx: *Ctx) void {
    var regs = unwindRegs(ctx.dbg.regs);
    var depth: usize = 0;
    while (depth < 32) : (depth += 1) {
        const pc = regs[16];
        const file = ctx.modules.fileForAddr(pc) orelse break;
        const elf = file.elf orelse break;
        var label_buf: [128]u8 = undefined;
        const label = symbolLabel(ctx, pc, &label_buf);
        Out.print("#{d} 0x{x:0>16} {s}\n", .{ depth, pc, label });

        const step = unwind.compute(elf, file.base, regs) catch break;
        var raw: [8]u8 = undefined;
        const n = ctx.dbg.readMemory(step.ra_location, &raw) catch 0;
        if (n != 8) break;
        const ret = std.mem.readInt(u64, raw[0..8], .little);
        var new_rbp = regs[6];
        if (step.rbp_location) |loc| {
            var b: [8]u8 = undefined;
            if ((ctx.dbg.readMemory(loc, &b) catch 0) == 8) new_rbp = std.mem.readInt(u64, b[0..8], .little);
        } else if (step.rbp_undefined) {
            new_rbp = 0;
        }
        if (ret == 0 or ret == pc) break;
        regs = @splat(0);
        regs[16] = ret;
        regs[7] = step.cfa;
        regs[6] = new_rbp;
    }
}

fn unwindRegs(r: debugger.Registers) unwind.Regs {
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

fn collectXrefFields(ctx: *Ctx, target: u64, out: []u64) usize {
    var count: usize = 0;
    var scanned: usize = 0;
    const limit: usize = 96 * 1024 * 1024;

    for (ctx.modules.all_ranges.items) |r| {
        if ((r.perms & 4) == 0) continue;
        var addr = r.start;
        while (addr + 8 <= r.end and scanned < limit and count < out.len) {
            var chunk: [65536]u8 = undefined;
            const n = ctx.dbg.readMemory(addr, &chunk) catch break;
            if (n < 8) break;
            var i: usize = 0;
            while (i + 8 <= n and count < out.len) : (i += 1) {
                const p = addr + i;
                const v32 = std.mem.readInt(u32, chunk[i..][0..4], .little);
                const disp: i32 = @bitCast(v32);
                const from = @as(i64, @intCast(p)) + 4 + disp;
                var hit = false;
                if (from == @as(i64, @intCast(target))) {
                    out[count] = p + 4;
                    count += 1;
                    hit = true;
                }
                if (!hit and v32 == @as(u32, @truncate(target))) {
                    out[count] = p + 4;
                    count += 1;
                    hit = true;
                }
                if (!hit) {
                    const v64 = std.mem.readInt(u64, chunk[i..][0..8], .little);
                    if (v64 == target) {
                        out[count] = p + 8;
                        count += 1;
                    }
                }
            }
            scanned += n;
            if (n < chunk.len) break;
            addr += if (n > 8) n - 7 else n;
        }
        if (scanned >= limit or count >= out.len) break;
    }
    return count;
}

fn resolveInsnStart(ctx: *Ctx, end_addr: u64) u64 {
    var best: ?u64 = null;
    var best_len: usize = 999;
    var s = end_addr -| 15;
    while (s < end_addr) : (s += 1) {
        var bytes: [16]u8 = undefined;
        const n = ctx.dbg.readMemory(s, &bytes) catch break;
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

fn parseAddress(ctx: *Ctx, text_in: []const u8) ?u64 {
    const text = if (text_in.len > 0 and text_in[0] == '$') text_in[1..] else text_in;
    if (text.len == 0) return null;

    if (registerValue(ctx.dbg.regs, text)) |v| return v;

    if (std.mem.startsWith(u8, text, "0x") or std.mem.startsWith(u8, text, "0X")) {
        return std.fmt.parseInt(u64, text[2..], 16) catch null;
    }
    if (std.mem.lastIndexOfScalar(u8, text, ':')) |colon| {
        const file = text[0..colon];
        const line_s = text[colon + 1 ..];
        if (file.len > 0 and line_s.len > 0 and std.ascii.isDigit(line_s[0])) {
            const line = std.fmt.parseInt(u32, line_s, 10) catch 0;
            if (line > 0) {
                if (ctx.modules.addressForLine(file, line)) |addr| return addr;
            }
        }
    }
    if (std.mem.indexOfScalar(u8, text, '+')) |plus| {
        const sym = text[0..plus];
        const off_s = text[plus + 1 ..];
        const base_val = ctx.modules.lookupAddress(sym) orelse ctx.elf.lookupAddress(sym) orelse return null;
        const extra = if (std.mem.startsWith(u8, off_s, "0x"))
            std.fmt.parseInt(u64, off_s[2..], 16) catch return null
        else
            std.fmt.parseInt(u64, off_s, 10) catch return null;
        return base_val + extra;
    }
    if (std.ascii.isDigit(text[0])) {
        return std.fmt.parseInt(u64, text, 10) catch null;
    }
    if (ctx.modules.lookupAddressLoose(text)) |addr| return addr;
    if (ctx.elf.lookupAddress(text)) |off| return ctx.base + off;
    return null;
}

fn symbolLabel(ctx: *Ctx, addr: u64, buf: []u8) []const u8 {
    if (ctx.modules.lookupName(addr)) |hit| {
        if (hit.offset == 0) return std.fmt.bufPrint(buf, "{s}", .{hit.name}) catch "";
        return std.fmt.bufPrint(buf, "{s}+0x{x}", .{ hit.name, hit.offset }) catch "";
    }
    return "";
}

fn symbolStart(ctx: *Ctx, addr: u64) ?u64 {
    if (ctx.modules.lookupName(addr)) |hit| return hit.start;
    return null;
}

fn registerValue(r: debugger.Registers, name: []const u8) ?u64 {
    if (eql(name, "rax")) return r.rax;
    if (eql(name, "rbx")) return r.rbx;
    if (eql(name, "rcx")) return r.rcx;
    if (eql(name, "rdx")) return r.rdx;
    if (eql(name, "rsi")) return r.rsi;
    if (eql(name, "rdi")) return r.rdi;
    if (eql(name, "rbp")) return r.rbp;
    if (eql(name, "rsp")) return r.rsp;
    if (eql(name, "rip")) return r.rip;
    if (eql(name, "r8")) return r.r8;
    if (eql(name, "r9")) return r.r9;
    if (eql(name, "r10")) return r.r10;
    if (eql(name, "r11")) return r.r11;
    if (eql(name, "r12")) return r.r12;
    if (eql(name, "r13")) return r.r13;
    if (eql(name, "r14")) return r.r14;
    if (eql(name, "r15")) return r.r15;
    if (eql(name, "eflags") or eql(name, "rflags")) return r.eflags;
    return null;
}

fn findPattern(ctx: *Ctx, pat: []const u8, mask: []const u8) ?u64 {
    if (pat.len == 0) return null;
    var scanned: usize = 0;
    const limit: usize = 128 * 1024 * 1024;

    for (ctx.modules.all_ranges.items) |r| {
        if ((r.perms & 1) == 0) continue;
        var addr = r.start;
        while (addr < r.end and scanned < limit) {
            var chunk: [65536]u8 = undefined;
            const n = ctx.dbg.readMemory(addr, &chunk) catch break;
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

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn findBase(ctx: *Ctx) ?u64 {
    if (ctx.dbg.core_mode) {
        const name = std.fs.path.basename(ctx.path);
        for (ctx.modules.files.items) |f| {
            if (std.mem.eql(u8, std.fs.path.basename(f.path), name)) return f.base;
        }
        return 0;
    }
    if (!ctx.elf.isPie()) return 0;
    var path_buf: [64]u8 = @splat(0);
    const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/maps", .{ctx.dbg.pid}) catch return null;
    const maps = debugger.Debugger.readFileAlloc(ctx.allocator, path, 32 * 1024 * 1024) catch return null;
    defer ctx.allocator.free(maps);

    const target_name = std.fs.path.basename(ctx.path);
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
        if (!std.mem.eql(u8, std.fs.path.basename(pathname), target_name)) continue;
        if (!std.mem.eql(u8, offset, "00000000")) continue;
        const dash = std.mem.indexOfScalar(u8, range, '-') orelse continue;
        return std.fmt.parseInt(u64, range[0..dash], 16) catch null;
    }
    return null;
}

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

test "batch declarations" {
    std.testing.refAllDecls(@This());
}
