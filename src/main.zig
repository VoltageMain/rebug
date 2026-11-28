const std = @import("std");

const version = "0.1.0";

pub fn main(init: std.process.Init.Minimal) !void {
    var args = std.process.Args.Iterator.init(init.args);
    _ = args.next();

    const target = args.next() orelse {
        std.debug.print(
            \\rebug {s} - x64dbg-inspired TUI debugger for Linux
            \\
            \\usage: rebug <program> [args...]
            \\
            \\  --help, -h      show this help
            \\  --version, -v   show version
            \\
        , .{version});
        return;
    };

    if (std.mem.eql(u8, target, "--help") or std.mem.eql(u8, target, "-h")) {
        std.debug.print("usage: rebug <program> [args...]\n", .{});
        return;
    }
    if (std.mem.eql(u8, target, "--version") or std.mem.eql(u8, target, "-v")) {
        std.debug.print("rebug {s}\n", .{version});
        return;
    }

    std.debug.print("rebug: tui not implemented yet (target: {s})\n", .{target});
}
