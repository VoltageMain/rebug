const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

pub const Registers = extern struct {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    rbp: u64,
    rbx: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    orig_rax: u64,
    rip: u64,
    cs: u64,
    eflags: u64,
    rsp: u64,
    ss: u64,
    fs_base: u64,
    gs_base: u64,
    ds: u64,
    es: u64,
    fs: u64,
    gs: u64,
};

pub const Breakpoint = struct {
    addr: u64,
    original: u8,
    enabled: bool,
};

pub const State = enum {
    stopped,
    exited,
    signalled,
};

pub const StopReason = union(enum) {
    breakpoint: u64,
    step,
    signal: u8,
    exited: u8,
    signalled: u8,
    none,
};

pub const Error = error{
    PtraceFailed,
    ForkFailed,
    WaitFailed,
    ExecFailed,
    MemoryReadFailed,
    MemoryWriteFailed,
    UnknownProcess,
};

pub const Debugger = struct {
    pid: linux.pid_t = -1,
    regs: Registers = undefined,
    state: State = .stopped,
    stop_signal: u8 = 0,
    exit_code: u8 = 0,
    term_signal: u8 = 0,
    mem_fd: linux.fd_t = -1,

    breakpoints: std.ArrayList(Breakpoint) = .empty,
    pending_hit: ?u64 = null,
    stepping: bool = false,

    pub fn init() Debugger {
        return .{};
    }

    pub fn deinit(self: *Debugger, allocator: std.mem.Allocator) void {
        self.detach();
        self.breakpoints.deinit(allocator);
        self.* = undefined;
    }

    pub fn spawn(
        self: *Debugger,
        path: [*:0]const u8,
        argv: [*:null]const ?[*:0]const u8,
        envp: [*:null]const ?[*:0]const u8,
        output_fd: linux.fd_t,
    ) !void {
        const rc = linux.fork();
        if (linux.errno(rc) != .SUCCESS) return Error.ForkFailed;
        const pid: linux.pid_t = @intCast(rc);

        if (pid == 0) {
            const trace = linux.ptrace(linux.PTRACE.TRACEME, 0, 0, 0, 0);
            if (linux.errno(trace) != .SUCCESS) linux.exit(127);

            const devnull = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDONLY }, 0);
            if (linux.errno(devnull) == .SUCCESS) {
                _ = linux.dup2(@intCast(devnull), linux.STDIN_FILENO);
                if (devnull > 2) _ = linux.close(@intCast(devnull));
            }
            if (output_fd >= 0) {
                _ = linux.dup2(output_fd, linux.STDOUT_FILENO);
                _ = linux.dup2(output_fd, linux.STDERR_FILENO);
                if (output_fd > 2) _ = linux.close(output_fd);
            }

            _ = linux.execve(path, argv, envp);
            linux.exit(127);
        }

        self.pid = pid;

        var status: u32 = 0;
        const wr = linux.waitpid(pid, @ptrCast(&status), 0);
        if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
        if (!linux.W.IFSTOPPED(status)) return Error.ExecFailed;

        const opts = linux.PTRACE.O.EXITKILL;
        const opt_rc = linux.ptrace(linux.PTRACE.SETOPTIONS, pid, 0, opts, 0);
        if (linux.errno(opt_rc) != .SUCCESS) return Error.PtraceFailed;

        try self.refreshRegs();
        self.openMem();
        self.state = .stopped;
    }

    pub fn detach(self: *Debugger) void {
        if (self.mem_fd >= 0) {
            _ = linux.close(self.mem_fd);
            self.mem_fd = -1;
        }
        if (self.pid > 0) {
            _ = linux.ptrace(linux.PTRACE.DETACH, self.pid, 0, 0, 0);
            self.pid = -1;
        }
    }

    fn openMem(self: *Debugger) void {
        var buf: [64]u8 = @splat(0);
        const path = std.fmt.bufPrint(buf[0..63], "/proc/{d}/mem", .{self.pid}) catch return;
        buf[path.len] = 0;
        const z: [*:0]const u8 = @ptrCast(&buf);
        const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(rc) == .SUCCESS) {
            self.mem_fd = @intCast(rc);
            return;
        }
        const rc2 = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(rc2) == .SUCCESS) self.mem_fd = @intCast(rc2);
    }

    pub fn refreshRegs(self: *Debugger) !void {
        const rc = linux.ptrace(linux.PTRACE.GETREGS, self.pid, 0, @intFromPtr(&self.regs), 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
    }

    pub fn writeRegs(self: *Debugger) !void {
        const rc = linux.ptrace(linux.PTRACE.SETREGS, self.pid, 0, @intFromPtr(&self.regs), 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
    }

    pub fn setRip(self: *Debugger, rip: u64) !void {
        self.regs.rip = rip;
        try self.writeRegs();
    }

    fn wait(self: *Debugger) !void {
        var status: u32 = 0;
        const wr = linux.waitpid(self.pid, @ptrCast(&status), 0);
        if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
        try self.applyStatus(status);
    }

    fn applyStatus(self: *Debugger, status: u32) !void {
        if (linux.W.IFEXITED(status)) {
            self.state = .exited;
            self.exit_code = linux.W.EXITSTATUS(status);
            return;
        }
        if (linux.W.IFSIGNALED(status)) {
            self.state = .signalled;
            self.term_signal = @intCast(@intFromEnum(linux.W.TERMSIG(status)));
            return;
        }
        if (linux.W.IFSTOPPED(status)) {
            self.state = .stopped;
            self.stop_signal = @intCast(@intFromEnum(linux.W.STOPSIG(status)));
            try self.refreshRegs();
        }
    }

    pub fn stopReason(self: *Debugger) !StopReason {
        return self.handleStop();
    }

    pub fn resumeAsync(self: *Debugger, sig: u8) !void {
        try self.skipPendingBreakpoint();
        if (self.state != .stopped) return;
        try self.resumeWithSignal(sig);
    }

    fn skipPendingBreakpoint(self: *Debugger) !void {
        if (self.pending_hit == null) return;
        self.stepping = true;
        const rc = linux.ptrace(linux.PTRACE.SINGLESTEP, self.pid, 0, 0, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
        try self.wait();
        _ = try self.handleStop();
    }

    pub fn pollStop(self: *Debugger) !enum { running, done } {
        var status: u32 = 0;
        const wr = linux.waitpid(self.pid, @ptrCast(&status), linux.W.NOHANG);
        if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
        if (wr == 0) return .running;
        try self.applyStatus(status);
        return .done;
    }

    pub fn interrupt(self: *Debugger) void {
        if (self.pid > 0) _ = linux.kill(self.pid, .STOP);
    }

    fn handleStop(self: *Debugger) !StopReason {
        if (self.state != .stopped) {
            return switch (self.state) {
                .exited => .{ .exited = self.exit_code },
                .signalled => .{ .signalled = self.term_signal },
                .stopped => .none,
            };
        }

        if (self.stepping) {
            self.stepping = false;
            if (self.pending_hit) |addr| {
                try self.insertBreakpoint(addr);
                self.pending_hit = null;
            }
            return .step;
        }

        if (self.stop_signal == @intFromEnum(linux.SIG.TRAP)) {
            const addr = self.regs.rip -% 1;
            for (self.breakpoints.items, 0..) |bp, i| {
                if (bp.addr == addr and bp.enabled) {
                    _ = i;
                    try self.writeByte(addr, bp.original);
                    self.regs.rip = addr;
                    try self.writeRegs();
                    self.pending_hit = addr;
                    return .{ .breakpoint = addr };
                }
            }
        }

        return .{ .signal = self.stop_signal };
    }

    pub fn step(self: *Debugger) !StopReason {
        if (self.state != .stopped) return .none;

        if (self.pending_hit != null) {
            self.stepping = true;
        } else {
            if (self.pending_hit) |addr| {
                try self.insertBreakpoint(addr);
                self.pending_hit = null;
            }
        }

        const rc = linux.ptrace(linux.PTRACE.SINGLESTEP, self.pid, 0, 0, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
        try self.wait();
        return self.handleStop();
    }

    pub fn cont(self: *Debugger) !StopReason {
        if (self.state != .stopped) return .none;

        try self.skipPendingBreakpoint();
        if (self.state != .stopped) {
            return switch (self.state) {
                .exited => .{ .exited = self.exit_code },
                .signalled => .{ .signalled = self.term_signal },
                .stopped => .none,
            };
        }

        try self.resumeWithSignal(0);
        try self.wait();
        return self.handleStop();
    }

    pub fn resumeSignal(self: *Debugger, sig: u8) !StopReason {
        if (self.state != .stopped) return .none;
        try self.skipPendingBreakpoint();
        if (self.state != .stopped) {
            return switch (self.state) {
                .exited => .{ .exited = self.exit_code },
                .signalled => .{ .signalled = self.term_signal },
                .stopped => .none,
            };
        }
        try self.resumeWithSignal(sig);
        try self.wait();
        return self.handleStop();
    }

    fn resumeWithSignal(self: *Debugger, sig: u8) !void {
        const rc = linux.ptrace(linux.PTRACE.CONT, self.pid, 0, sig, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
    }

    pub fn kill(self: *Debugger) void {
        if (self.pid > 0) {
            _ = linux.ptrace(linux.PTRACE.KILL, self.pid, 0, 0, 0);
            _ = linux.kill(self.pid, .KILL);
            self.pid = -1;
        }
    }

    pub fn findBreakpoint(self: *Debugger, addr: u64) ?*Breakpoint {
        for (self.breakpoints.items) |*bp| {
            if (bp.addr == addr) return bp;
        }
        return null;
    }

    pub fn toggleBreakpoint(self: *Debugger, allocator: std.mem.Allocator, addr: u64) !bool {
        if (self.findBreakpoint(addr)) |bp| {
            if (bp.enabled) {
                try self.writeByte(addr, bp.original);
                bp.enabled = false;
                return false;
            }
            try self.insertBreakpoint(addr);
            bp.enabled = true;
            return true;
        }

        const original = try self.readByte(addr);
        try self.breakpoints.append(allocator, .{
            .addr = addr,
            .original = original,
            .enabled = true,
        });
        try self.insertBreakpoint(addr);
        return true;
    }

    pub fn removeBreakpoint(self: *Debugger, addr: u64) !void {
        for (self.breakpoints.items, 0..) |bp, i| {
            if (bp.addr == addr) {
                if (bp.enabled) try self.writeByte(addr, bp.original);
                _ = self.breakpoints.orderedRemove(i);
                return;
            }
        }
    }

    pub fn insertBreakpoint(self: *Debugger, addr: u64) !void {
        const bp = self.findBreakpoint(addr) orelse return;
        if (!bp.enabled) return;
        try self.writeByte(addr, 0xCC);
    }

    pub fn readByte(self: *Debugger, addr: u64) !u8 {
        var b: [1]u8 = undefined;
        const n = try self.readMemory(addr, &b);
        if (n != 1) return Error.MemoryReadFailed;
        return b[0];
    }

    pub fn writeByte(self: *Debugger, addr: u64, value: u8) !void {
        const n = try self.writeMemory(addr, &[_]u8{value});
        if (n != 1) return Error.MemoryWriteFailed;
    }

    pub fn readMemory(self: *Debugger, addr: u64, out: []u8) !usize {
        if (out.len == 0) return 0;
        if (self.mem_fd >= 0) {
            const rc = linux.pread(self.mem_fd, out.ptr, out.len, @intCast(addr));
            if (linux.errno(rc) == .SUCCESS and rc > 0) return rc;
        }
        return self.peekMemory(addr, out);
    }

    pub fn writeMemory(self: *Debugger, addr: u64, data: []const u8) !usize {
        if (data.len == 0) return 0;
        if (self.mem_fd >= 0) {
            const rc = linux.pwrite(self.mem_fd, data.ptr, data.len, @intCast(addr));
            if (linux.errno(rc) == .SUCCESS) return rc;
        }

        var done: usize = 0;
        while (done < data.len) {
            const a = addr + done;
            const word_addr = a & ~@as(u64, 7);
            const shift: u6 = @intCast((a & 7) * 8);
            var word = try self.peekWord(word_addr);
            const mask = ~(@as(usize, 0xFF) << shift);
            word = (word & mask) | (@as(usize, data[done]) << shift);
            const rc = linux.ptrace(linux.PTRACE.POKEDATA, self.pid, @intCast(word_addr), word, 0);
            if (linux.errno(rc) != .SUCCESS) return done;
            done += 1;
        }
        return done;
    }

    fn peekMemory(self: *Debugger, addr: u64, out: []u8) !usize {
        var done: usize = 0;
        while (done < out.len) {
            const a = addr + done;
            const word_addr = a & ~@as(u64, 7);
            const off: usize = @intCast(a & 7);
            const word = self.peekWord(word_addr) catch break;
            const bytes: [8]u8 = @bitCast(word);
            const n = @min(8 - off, out.len - done);
            @memcpy(out[done..][0..n], bytes[off..][0..n]);
            done += n;
        }
        if (done == 0) return Error.MemoryReadFailed;
        return done;
    }

    fn peekWord(self: *Debugger, addr: u64) !usize {
        const rc = linux.ptrace(linux.PTRACE.PEEKDATA, self.pid, @intCast(addr), 0, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.MemoryReadFailed;
        return rc;
    }

    pub fn readFileAlloc(
        allocator: std.mem.Allocator,
        path: []const u8,
        max_size: usize,
    ) ![]u8 {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        if (path.len >= buf.len) return error.NameTooLong;
        @memcpy(buf[0..path.len], path);
        buf[path.len] = 0;
        const z: [*:0]const u8 = @ptrCast(&buf);

        const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(rc) != .SUCCESS) return error.FileNotFound;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);

        const end = linux.lseek(fd, 0, linux.SEEK.END);
        const size: usize = @intCast(@min(end, max_size));
        _ = linux.lseek(fd, 0, linux.SEEK.SET);

        const data = try allocator.alloc(u8, size);
        errdefer allocator.free(data);

        var total: usize = 0;
        while (total < size) {
            const n = linux.read(fd, data.ptr + total, size - total);
            if (linux.errno(n) != .SUCCESS) break;
            if (n == 0) break;
            total += n;
        }
        if (total == 0) {
            allocator.free(data);
            return data[0..0];
        }
        return try allocator.realloc(data, total);
    }
};

test "register struct size" {
    try std.testing.expectEqual(@as(usize, 27 * 8), @sizeOf(Registers));
}

test "debugger declarations" {
    std.testing.refAllDecls(Debugger);
}
