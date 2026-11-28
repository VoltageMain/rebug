const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const App = @import("app.zig").App;

const version = "0.1.0";

pub fn main(init: std.process.Init.Minimal) !void {
    if (builtin.cpu.arch != .x86_64) @compileError("rebug currently supports x86_64 Linux only");

    const allocator = std.heap.page_allocator;
    const args = init.args.vector;

    if (args.len < 2) {
        printUsage();
        return;
    }

    const first = std.mem.span(args[1]);
    if (std.mem.eql(u8, first, "-h") or std.mem.eql(u8, first, "--help")) {
        printUsage();
        return;
    }
    if (std.mem.eql(u8, first, "-v") or std.mem.eql(u8, first, "--version")) {
        std.debug.print("rebug {s}\n", .{version});
        return;
    }

    const env_view = init.environ.block.view().slice;
    const envp: [*:null]const ?[*:0]const u8 = @ptrCast(init.environ.block.slice.ptr);

    const target = try resolveTarget(allocator, first, env_view);

    var argv_list = std.ArrayList(?[*:0]const u8).empty;
    defer argv_list.deinit(allocator);
    try argv_list.append(allocator, args[1]);
    for (args[2..]) |arg| try argv_list.append(allocator, arg);
    try argv_list.append(allocator, null);
    const argv: [*:null]const ?[*:0]const u8 = @ptrCast(argv_list.items.ptr);

    var app = App.init(allocator, target, argv, envp) catch |err| {
        std.debug.print("rebug: {s}\n", .{@errorName(err)});
        allocator.free(target);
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
        \\
        \\  --help, -h      show this help
        \\  --version, -v   show version
        \\
    , .{version});
}
