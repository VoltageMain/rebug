const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const App = @import("app.zig").App;
const batch = @import("batch.zig");
const debugger = @import("debugger.zig");
const java = @import("java.zig");

const version = "1.0.0";

pub fn main(init: std.process.Init.Minimal) !void {
    if (builtin.cpu.arch != .x86_64) @compileError("rebug currently supports x86_64 Linux only");

    const allocator = std.heap.page_allocator;
    const args = init.args.vector;

    if (args.len < 2) {
        printUsage();
        return;
    }

    var target: ?[:0]const u8 = null;
    var attach_pid: ?linux.pid_t = null;
    var core_path: ?[]const u8 = null;
    var exe_override: ?[]const u8 = null;
    var java_mode = false;
    var minecraft = false;
    var batch_mode = false;
    var cli_mode = false;
    var target_index: ?usize = null;

    var commands = std.ArrayList([]const u8).empty;
    defer commands.deinit(allocator);
    var script_buffers = std.ArrayList([]u8).empty;
    defer {
        for (script_buffers.items) |b| allocator.free(b);
        script_buffers.deinit(allocator);
    }

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.span(args[i]);
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printUsage();
            return;
        }
        if (std.mem.eql(u8, arg, "-v") or std.mem.eql(u8, arg, "--version")) {
            std.debug.print("rebug {s}\n", .{version});
            return;
        }
        if (std.mem.eql(u8, arg, "--batch")) {
            batch_mode = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--exe")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("rebug: missing exe path\n", .{});
                return;
            }
            exe_override = std.mem.span(args[i]);
            continue;
        }
        if (std.mem.eql(u8, arg, "--core")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("rebug: missing core file\n", .{});
                return;
            }
            core_path = std.mem.span(args[i]);
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--core=")) {
            core_path = arg["--core=".len..];
            continue;
        }
        if (std.mem.eql(u8, arg, "--cli") or std.mem.eql(u8, arg, "--repl") or
            std.mem.eql(u8, arg, "--plain") or std.mem.eql(u8, arg, "--no-tui"))
        {
            cli_mode = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "-ex") or std.mem.eql(u8, arg, "--ex")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("rebug: missing -ex command\n", .{});
                return;
            }
            try commands.append(allocator, std.mem.span(args[i]));
            batch_mode = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "-x") or std.mem.eql(u8, arg, "--script")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("rebug: missing script path\n", .{});
                return;
            }
            const script_path = std.mem.span(args[i]);
            const data = debugger.Debugger.readFileAlloc(allocator, script_path, 16 * 1024 * 1024) catch {
                std.debug.print("rebug: cannot read script: {s}\n", .{script_path});
                return;
            };
            try script_buffers.append(allocator, data);
            var lines = std.mem.splitScalar(u8, data, '\n');
            while (lines.next()) |line| {
                const trimmed = std.mem.trim(u8, line, " \t\r");
                if (trimmed.len == 0 or trimmed[0] == '#') continue;
                try commands.append(allocator, trimmed);
            }
            batch_mode = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--java")) {
            java_mode = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--minecraft") or std.mem.eql(u8, arg, "mc")) {
            minecraft = true;
            java_mode = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "-p") or std.mem.eql(u8, arg, "--pid") or std.mem.eql(u8, arg, "--attach")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("rebug: missing pid\n", .{});
                return;
            }
            attach_pid = std.fmt.parseInt(linux.pid_t, std.mem.span(args[i]), 10) catch {
                std.debug.print("rebug: invalid pid\n", .{});
                return;
            };
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--pid=")) {
            attach_pid = std.fmt.parseInt(linux.pid_t, arg["--pid=".len..], 10) catch {
                std.debug.print("rebug: invalid pid\n", .{});
                return;
            };
            continue;
        }
        target = std.mem.span(args[i]);
        target_index = i;
        break;
    }

    if (attach_pid == null and target == null and core_path == null) {
        printUsage();
        return;
    }
    if (attach_pid != null and target != null) {
        std.debug.print("rebug: choose either a program or --pid\n", .{});
        return;
    }
    if (core_path != null and attach_pid != null) {
        std.debug.print("rebug: choose either --core or --pid\n", .{});
        return;
    }

    const env_view = init.environ.block.view().slice;
    const envp: [*:null]const ?[*:0]const u8 = @ptrCast(init.environ.block.slice.ptr);

    var spawn_envp = envp;
    var java_env: java.EnvOverride = .{};
    defer java_env.deinit(allocator);

    if (java_mode and core_path == null) {
        if (attach_pid) |pid| {
            const res = java.ensureAgent(allocator, pid, envp);
            if (res != .loaded and res != .already) {
                std.debug.print("rebug: java agent {s}\n", .{@tagName(res)});
            }
        } else if (target != null) {
            if (java.findAgent(allocator, envp)) |agent_path| {
                defer allocator.free(agent_path);
                java_env = java.envWithAgent(allocator, envp, agent_path) catch .{};
                if (java_env.list.len > 0) spawn_envp = java_env.envp();
            }
        }
    }

    var resolved: ?[:0]const u8 = null;
    var argv: [*:null]const ?[*:0]const u8 = @ptrCast(&[_]?[*:0]const u8{null});

    var argv_list = std.ArrayList(?[*:0]const u8).empty;
    defer argv_list.deinit(allocator);

    if (core_path != null) {
        const exe_src = exe_override orelse target;
        if (exe_src) |e| resolved = try resolveTarget(allocator, e, env_view);
    } else if (target) |t| {
        if (exe_override != null) {
            std.debug.print("rebug: --exe is only valid with --core\n", .{});
            return;
        }
        resolved = try resolveTarget(allocator, t, env_view);
        const ti = target_index.?;
        try argv_list.append(allocator, args[ti]);
        for (args[ti + 1 ..]) |arg| try argv_list.append(allocator, arg);
        try argv_list.append(allocator, null);
        argv = @ptrCast(argv_list.items.ptr);
    }

    if (cli_mode) {
        const code = batch.repl(allocator, resolved, attach_pid, core_path, argv, spawn_envp, java_mode, commands.items) catch |err| {
            std.debug.print("rebug: cli error: {s}\n", .{@errorName(err)});
            if (resolved) |r| allocator.free(r);
            return err;
        };
        if (resolved) |r| allocator.free(r);
        if (code != 0) return error.CliFailed;
        return;
    }

    if (batch_mode) {
        const code = batch.run(allocator, resolved, attach_pid, core_path, argv, spawn_envp, java_mode, commands.items) catch |err| {
            std.debug.print("rebug: batch error: {s}\n", .{@errorName(err)});
            if (resolved) |r| allocator.free(r);
            return err;
        };
        if (resolved) |r| allocator.free(r);
        if (code != 0) return error.BatchFailed;
        return;
    }

    var app = App.init(
        allocator,
        resolved,
        attach_pid,
        core_path,
        argv,
        spawn_envp,
        java_mode,
        minecraft,
    ) catch |err| {
        std.debug.print("rebug: {s}\n", .{@errorName(err)});
        if (resolved) |r| allocator.free(r);
        return err;
    };
    defer app.deinit();

    try app.run();
}

fn resolveTarget(
    allocator: std.mem.Allocator,
    target: []const u8,
    env: []const [*:0]const u8,
) ![:0]u8 {
    if (std.mem.indexOfScalar(u8, target, '/') != null) {
        return allocator.dupeSentinel(u8, target, 0);
    }

    const path = findEnv(env, "PATH") orelse "/usr/local/bin:/usr/bin:/bin";
    var it = std.mem.splitScalar(u8, path, ':');
    while (it.next()) |dir| {
        if (dir.len == 0) continue;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const joined = std.fmt.bufPrint(&buf, "{s}/{s}", .{ dir, target }) catch continue;
        const full = try allocator.dupeSentinel(u8, joined, 0);
        if (fileExists(full.ptr)) return full;
        allocator.free(full);
    }
    return allocator.dupeSentinel(u8, target, 0);
}

fn findEnv(env: []const [*:0]const u8, name: []const u8) ?[]const u8 {
    for (env) |entry| {
        const s = std.mem.span(entry);
        if (s.len > name.len and s[name.len] == '=' and std.mem.eql(u8, s[0..name.len], name)) {
            return s[name.len + 1 ..];
        }
    }
    return null;
}

fn fileExists(path: [*:0]const u8) bool {
    const rc = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    _ = linux.close(@intCast(rc));
    return true;
}

fn printUsage() void {
    std.debug.print(
        \\rebug {s} - x64dbg-inspired TUI debugger for Linux
        \\
        \\usage: rebug <program> [args...]
        \\       rebug --cli <program| -p pid>   plain line-based REPL
        \\       rebug --core <core> [--exe <path>]
        \\       rebug -p <pid> [--java] [--minecraft]
        \\
        \\options:
        \\  --cli, --repl, --plain     line-based terminal mode (no TUI)
        \\  --core <file>              load a core dump (use --exe or a positional path)
        \\  -p, --pid, --attach <pid>  attach to a running process
        \\  --java                     enable Java JIT symbol mode (perf map)
        \\  --minecraft                Java mode tuned for Minecraft
        \\  --help, -h                 show this help
        \\  --version, -v              show version
        \\
    , .{version});
}
