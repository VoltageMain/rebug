const std = @import("std");
const linux = std.os.linux;
const debugger = @import("debugger.zig");

pub const LoadResult = enum {
    loaded,
    already,
    no_agent,
    no_jcmd,
    failed,
};

pub fn mapPath(pid: i32, buf: []u8) []const u8 {
    return std.fmt.bufPrint(buf, "/tmp/rebug-java-{d}.map", .{pid}) catch "";
}

pub fn mapExists(pid: i32) bool {
    var buf: [64]u8 = @splat(0);
    const path = mapPath(pid, &buf);
    if (path.len == 0) return false;
    return fileExists(path);
}

pub fn findAgent(allocator: std.mem.Allocator, envp: [*:null]const ?[*:0]const u8) ?[:0]u8 {
    if (findEnv(envp, "REBUG_AGENT")) |p| {
        if (p.len > 0 and fileExists(p)) return allocator.dupeSentinel(u8, p, 0) catch null;
    }

    var link_buf: [std.fs.max_path_bytes]u8 = undefined;
    const rc = linux.readlink("/proc/self/exe", &link_buf, link_buf.len);
    if (linux.errno(rc) == .SUCCESS and rc > 0) {
        const exe_path = link_buf[0..rc];
        if (std.fs.path.dirname(exe_path)) |dir| {
            if (joinCandidate(allocator, dir, "librebug_agent.so")) |found| return found;
            if (std.fs.path.dirname(dir)) |parent| {
                if (joinCandidate(allocator, parent, "librebug_agent.so")) |found| return found;
            }
        }
    }

    const cwd_candidates = [_][]const u8{
        "agent/librebug_agent.so",
        "librebug_agent.so",
    };
    var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cwd_rc = linux.readlink("/proc/self/cwd", &cwd_buf, cwd_buf.len);
    if (linux.errno(cwd_rc) == .SUCCESS and cwd_rc > 0) {
        const cwd = cwd_buf[0..cwd_rc];
        for (cwd_candidates) |cand| {
            if (joinCandidate(allocator, cwd, cand)) |found| return found;
        }
    }
    for (cwd_candidates) |cand| {
        if (fileExists(cand)) return allocator.dupeSentinel(u8, cand, 0) catch null;
    }
    return null;
}

pub fn findJcmd(allocator: std.mem.Allocator, envp: [*:null]const ?[*:0]const u8) ?[:0]u8 {
    const path_env = findEnv(envp, "PATH") orelse "/usr/local/bin:/usr/bin:/bin";
    var it = std.mem.splitScalar(u8, path_env, ':');
    while (it.next()) |dir| {
        if (dir.len == 0) continue;
        if (joinCandidate(allocator, dir, "jcmd")) |found| return found;
    }
    const fallbacks = [_][]const u8{ "/usr/bin/jcmd", "/bin/jcmd", "/usr/local/bin/jcmd" };
    for (fallbacks) |cand| {
        if (fileExists(cand)) return allocator.dupeSentinel(u8, cand, 0) catch null;
    }
    return null;
}

pub fn ensureAgent(
    allocator: std.mem.Allocator,
    pid: i32,
    envp: [*:null]const ?[*:0]const u8,
) LoadResult {
    if (mapExists(pid)) return .already;
    const agent = findAgent(allocator, envp) orelse return .no_agent;
    defer allocator.free(agent);
    const jcmd = findJcmd(allocator, envp) orelse return .no_jcmd;
    defer allocator.free(jcmd);
    return runJcmdSync(pid, jcmd.ptr, agent.ptr, envp);
}

pub fn loadAgentLive(
    allocator: std.mem.Allocator,
    dbg: *debugger.Debugger,
    envp: [*:null]const ?[*:0]const u8,
) LoadResult {
    if (dbg.core_mode) return .failed;
    const pid = dbg.pid;
    if (pid <= 0) return .failed;
    if (mapExists(pid)) return .already;

    const agent = findAgent(allocator, envp) orelse return .no_agent;
    defer allocator.free(agent);
    const jcmd = findJcmd(allocator, envp) orelse return .no_jcmd;
    defer allocator.free(jcmd);

    if (dbg.state != .stopped) return .failed;

    const bp_count = dbg.breakpoints.items.len;
    var bp_saved = allocator.alloc(bool, bp_count) catch return .failed;
    defer allocator.free(bp_saved);
    for (dbg.breakpoints.items, 0..) |bp, i| {
        bp_saved[i] = bp.enabled;
        if (bp.enabled) dbg.setBreakpointEnabled(i, false) catch {};
    }

    const SavedWatch = struct {
        addr: u64,
        size: u8,
        kind: debugger.WatchKind,
    };
    var wp_saved = std.ArrayList(SavedWatch).empty;
    defer wp_saved.deinit(allocator);
    for (dbg.watchpoints.items) |wp| {
        wp_saved.append(allocator, .{ .addr = wp.addr, .size = wp.size, .kind = wp.kind }) catch {};
    }
    while (dbg.watchpoints.items.len > 0) {
        const idx = dbg.watchpoints.items[0].index;
        dbg.removeWatchpoint(idx) catch break;
    }

    defer {
        if (dbg.state == .stopped) {
            for (wp_saved.items) |wp| {
                _ = dbg.addWatchpoint(allocator, wp.addr, wp.size, wp.kind) catch {};
            }
            for (bp_saved, 0..) |was_enabled, i| {
                if (was_enabled and i < dbg.breakpoints.items.len) {
                    dbg.setBreakpointEnabled(i, true) catch {};
                }
            }
        }
    }

    dbg.beginAgentPump() catch return .failed;
    if (!launchJcmdDetached(pid, jcmd.ptr, agent.ptr, envp)) {
        if (dbg.state == .running) dbg.endAgentPump() catch {};
        return .failed;
    }

    var loaded = false;
    var loops: usize = 0;
    while (loops < 800) : (loops += 1) {
        if (mapExists(pid)) {
            loaded = true;
            break;
        }
        const state = dbg.pumpAgentEvents() catch break;
        if (state == .stopped) {
            loaded = mapExists(pid);
            break;
        }
        const ts = linux.timespec{ .sec = 0, .nsec = 5_000_000 };
        _ = linux.nanosleep(&ts, null);
    }

    if (dbg.state == .running) {
        dbg.endAgentPump() catch {};
    }
    if (!loaded and mapExists(pid)) loaded = true;
    return if (loaded) .loaded else .failed;
}

pub const EnvOverride = struct {
    strings: std.ArrayList([:0]u8) = .empty,
    list: []?[*:0]const u8 = &.{},

    pub fn deinit(self: *EnvOverride, allocator: std.mem.Allocator) void {
        for (self.strings.items) |s| allocator.free(s);
        self.strings.deinit(allocator);
        if (self.list.len > 0) allocator.free(self.list);
        self.* = undefined;
    }

    pub fn envp(self: *EnvOverride) [*:null]const ?[*:0]const u8 {
        return @ptrCast(self.list.ptr);
    }
};

pub fn envWithAgent(
    allocator: std.mem.Allocator,
    base: [*:null]const ?[*:0]const u8,
    agent_path: []const u8,
) !EnvOverride {
    var out = EnvOverride{};
    errdefer out.deinit(allocator);
    var list = std.ArrayList(?[*:0]const u8).empty;
    errdefer list.deinit(allocator);

    var found_options = false;
    var i: usize = 0;
    while (base[i]) |entry_ptr| : (i += 1) {
        const entry = std.mem.span(entry_ptr);
        if (std.mem.startsWith(u8, entry, "JAVA_TOOL_OPTIONS=")) {
            found_options = true;
            const val = entry["JAVA_TOOL_OPTIONS=".len..];
            const combined = if (val.len > 0)
                try std.fmt.allocPrintSentinel(allocator, "JAVA_TOOL_OPTIONS={s} -agentpath:{s}", .{ val, agent_path }, 0)
            else
                try std.fmt.allocPrintSentinel(allocator, "JAVA_TOOL_OPTIONS=-agentpath:{s}", .{agent_path}, 0);
            try out.strings.append(allocator, combined);
            try list.append(allocator, combined.ptr);
            continue;
        }
        const copy = try allocator.dupeSentinel(u8, entry, 0);
        try out.strings.append(allocator, copy);
        try list.append(allocator, copy.ptr);
    }

    if (!found_options) {
        const opt = try std.fmt.allocPrintSentinel(allocator, "JAVA_TOOL_OPTIONS=-agentpath:{s}", .{agent_path}, 0);
        try out.strings.append(allocator, opt);
        try list.append(allocator, opt.ptr);
    }
    try list.append(allocator, null);
    out.list = try list.toOwnedSlice(allocator);
    return out;
}

fn runJcmdSync(
    pid: i32,
    jcmd: [*:0]const u8,
    agent: [*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
) LoadResult {
    var pid_buf: [32]u8 = @splat(0);
    const pid_s = std.fmt.bufPrint(pid_buf[0..31], "{d}", .{pid}) catch return .failed;
    pid_buf[pid_s.len] = 0;
    const pid_z: [*:0]const u8 = @ptrCast(&pid_buf);

    const argv_arr = [6]?[*:0]const u8{ jcmd, pid_z, "JVMTI.agent_load", agent, "rebug", null };
    const argv: [*:null]const ?[*:0]const u8 = @ptrCast(&argv_arr);

    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) return .failed;
    if (rc == 0) {
        redirectStdio();
        _ = linux.execve(jcmd, argv, envp);
        linux.exit(127);
    }
    const child: linux.pid_t = @intCast(rc);
    var status: u32 = 0;
    const wr = linux.waitpid(child, @ptrCast(&status), 0);
    if (linux.errno(wr) != .SUCCESS) return .failed;
    if (!linux.W.IFEXITED(status) or linux.W.EXITSTATUS(status) != 0) return .failed;
    return if (mapExists(pid)) .loaded else .failed;
}

fn launchJcmdDetached(
    pid: i32,
    jcmd: [*:0]const u8,
    agent: [*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
) bool {
    var pid_buf: [32]u8 = @splat(0);
    const pid_s = std.fmt.bufPrint(pid_buf[0..31], "{d}", .{pid}) catch return false;
    pid_buf[pid_s.len] = 0;
    const pid_z: [*:0]const u8 = @ptrCast(&pid_buf);

    const argv_arr = [6]?[*:0]const u8{ jcmd, pid_z, "JVMTI.agent_load", agent, "rebug", null };
    const argv: [*:null]const ?[*:0]const u8 = @ptrCast(&argv_arr);

    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) return false;
    if (rc == 0) {
        const rc2 = linux.fork();
        if (linux.errno(rc2) != .SUCCESS) linux.exit(127);
        if (rc2 == 0) {
            redirectStdio();
            _ = linux.execve(jcmd, argv, envp);
            linux.exit(127);
        }
        linux.exit(0);
    }
    const child: linux.pid_t = @intCast(rc);
    var status: u32 = 0;
    _ = linux.waitpid(child, @ptrCast(&status), 0);
    return true;
}

fn redirectStdio() void {
    const in_fd = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(in_fd) == .SUCCESS) {
        const fd: linux.fd_t = @intCast(in_fd);
        _ = linux.dup2(fd, linux.STDIN_FILENO);
        if (fd > 2) _ = linux.close(fd);
    }
    const out_fd = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(out_fd) == .SUCCESS) {
        const fd: linux.fd_t = @intCast(out_fd);
        _ = linux.dup2(fd, linux.STDOUT_FILENO);
        _ = linux.dup2(fd, linux.STDERR_FILENO);
        if (fd > 2) _ = linux.close(fd);
    }
}

fn joinCandidate(allocator: std.mem.Allocator, dir: []const u8, name: []const u8) ?[:0]u8 {
    const joined = std.fmt.allocPrint(allocator, "{s}/{s}", .{ dir, name }) catch return null;
    defer allocator.free(joined);
    if (!fileExists(joined)) return null;
    return allocator.dupeSentinel(u8, joined, 0) catch null;
}

fn findEnv(envp: [*:null]const ?[*:0]const u8, name: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (envp[i]) |entry_ptr| : (i += 1) {
        const s = std.mem.span(entry_ptr);
        if (s.len > name.len and s[name.len] == '=' and std.mem.eql(u8, s[0..name.len], name)) {
            return s[name.len + 1 ..];
        }
    }
    return null;
}

fn fileExists(path: []const u8) bool {
    if (path.len >= std.fs.max_path_bytes) return false;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const z: [*:0]const u8 = @ptrCast(&buf);
    const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    _ = linux.close(@intCast(rc));
    return true;
}

test "env override appends and merges JAVA_TOOL_OPTIONS" {
    const base = [_]?[*:0]const u8{ "A=1", "JAVA_TOOL_OPTIONS=-Xmx1g", null };
    const base_ptr: [*:null]const ?[*:0]const u8 = @ptrCast(&base);
    var env = try envWithAgent(std.testing.allocator, base_ptr, "/opt/agent.so");
    defer env.deinit(std.testing.allocator);
    const out = env.envp();
    try std.testing.expect(out[0] != null);
    try std.testing.expectEqualStrings("A=1", std.mem.span(out[0].?));
    try std.testing.expect(std.mem.startsWith(u8, std.mem.span(out[1].?), "JAVA_TOOL_OPTIONS=-Xmx1g -agentpath:/opt/agent.so"));
    try std.testing.expect(out[2] == null);
}

test "java declarations" {
    std.testing.refAllDecls(@This());
}
