const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

const WALL: u32 = 0x40000000;
const dr_base: usize = 0x350;
const dr6_offset: usize = 0x380;
const dr7_offset: usize = 0x388;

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

pub const FpRegs = extern struct {
    cwd: u16,
    swd: u16,
    ftw: u16,
    fop: u16,
    rip: u64,
    rdp: u64,
    mxcsr: u32,
    mxcr_mask: u32,
    st_space: [32]u32,
    xmm_space: [64]u32,
    padding: [24]u32,
};

pub const Iovec = extern struct {
    base: ?[*]u8,
    len: usize,
};

pub const CoreSegment = struct {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    memsz: u64,
    perms: u8,
};

const CoreThread = struct {
    tid: linux.pid_t,
    regs: Registers,
    fp: FpRegs,
};

const CoreTriple = struct {
    start: u64,
    end: u64,
    off: u64,
    path: []const u8,
};

pub const CoreFileMap = struct {
    start: u64,
    end: u64,
    off: u64,
    path: []u8,
    fd: linux.fd_t = -1,
};

pub const Breakpoint = struct {
    addr: u64,
    original: u8,
    enabled: bool,
    hits: u64 = 0,
    cond: ?[]u8 = null,
};

pub const WatchKind = enum {
    write,
    read_write,
};

pub const Watchpoint = struct {
    addr: u64,
    size: u8,
    kind: WatchKind,
    index: u8,
    enabled: bool,
};

pub const State = enum {
    stopped,
    running,
    exited,
    signalled,
};

pub const ThreadState = enum {
    stopped,
    running,
    exited,
};

pub const Thread = struct {
    tid: linux.pid_t,
    regs: Registers = undefined,
    fp: FpRegs = std.mem.zeroes(FpRegs),
    state: ThreadState = .stopped,
    stop_signal: u8 = 0,
    event: u16 = 0,
    pending_hit: ?u64 = null,
    stepping: bool = false,
    auto_resume: bool = false,
    newly_discovered: bool = false,
};

pub const StopReason = union(enum) {
    breakpoint: u64,
    watchpoint: u64,
    step,
    exec,
    fork: linux.pid_t,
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
    NoFreeWatchpoint,
    InvalidWatchpoint,
};

pub const Debugger = struct {
    pid: linux.pid_t = -1,
    tid: linux.pid_t = -1,
    regs: Registers = undefined,
    fp: FpRegs = std.mem.zeroes(FpRegs),
    state: State = .stopped,
    stop_signal: u8 = 0,
    exit_code: u8 = 0,
    term_signal: u8 = 0,
    mem_fd: linux.fd_t = -1,
    seized: bool = false,
    allocator: std.mem.Allocator = undefined,

    breakpoints: std.ArrayList(Breakpoint) = .empty,
    watchpoints: std.ArrayList(Watchpoint) = .empty,
    threads: std.ArrayList(Thread) = .empty,
    pending_detach: std.ArrayList(linux.pid_t) = .empty,

    pending_hit: ?u64 = null,
    stepping: bool = false,
    last_reason: StopReason = .none,
    follow_exec: bool = true,
    follow_fork_child: bool = false,
    passthrough_signals: bool = false,
    pass_signals: bool = false,
    core_mode: bool = false,
    core_map_addr: usize = 0,
    core_map_len: usize = 0,
    core_segments: []CoreSegment = &.{},
    core_maps_text: []u8 = &.{},
    core_xstate: []u8 = &.{},
    core_files: []CoreFileMap = &.{},

    pub fn init(allocator: std.mem.Allocator) Debugger {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Debugger, allocator: std.mem.Allocator) void {
        if (self.core_mode) {
            if (self.core_map_addr != 0 and self.core_map_len != 0) {
                const ptr: [*]const u8 = @ptrFromInt(self.core_map_addr);
                _ = linux.munmap(ptr, self.core_map_len);
            }
            if (self.core_segments.len > 0) allocator.free(self.core_segments);
            if (self.core_maps_text.len > 0) allocator.free(self.core_maps_text);
            if (self.core_xstate.len > 0) allocator.free(self.core_xstate);
            for (self.core_files) |fm| {
                if (fm.fd >= 0) _ = linux.close(fm.fd);
                allocator.free(fm.path);
            }
            if (self.core_files.len > 0) allocator.free(self.core_files);
        } else {
            self.detach();
        }
        for (self.breakpoints.items) |bp| {
            if (bp.cond) |c| allocator.free(c);
        }
        self.breakpoints.deinit(allocator);
        self.watchpoints.deinit(allocator);
        self.threads.deinit(allocator);
        self.pending_detach.deinit(allocator);
        self.* = undefined;
    }

    pub fn coreMaps(self: *Debugger) []const u8 {
        return self.core_maps_text;
    }

    pub fn loadCore(self: *Debugger, core_path: []const u8, exe_override: ?[]const u8) ![:0]u8 {
        const alloc = self.allocator;
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (core_path.len >= pbuf.len) return error.NameTooLong;
        @memcpy(pbuf[0..core_path.len], core_path);
        pbuf[core_path.len] = 0;
        const z: [*:0]const u8 = @ptrCast(&pbuf);
        const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(rc) != .SUCCESS) return error.FileNotFound;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);

        const size_raw = linux.lseek(fd, 0, linux.SEEK.END);
        if (linux.errno(size_raw) != .SUCCESS or size_raw == 0) return error.BadCore;
        _ = linux.lseek(fd, 0, linux.SEEK.SET);
        const map_len: usize = @intCast(size_raw);
        const mr = linux.mmap(null, map_len, .{ .READ = true }, .{ .TYPE = .PRIVATE }, fd, 0);
        if (linux.errno(mr) != .SUCCESS or mr == 0) return error.BadCore;
        const map_ptr: [*]const u8 = @ptrFromInt(mr);
        errdefer _ = linux.munmap(map_ptr, map_len);
        const bytes = map_ptr[0..map_len];

        if (map_len < 64 or !std.mem.eql(u8, bytes[0..4], "\x7fELF") or bytes[4] != 2 or bytes[5] != 1) return error.BadCore;
        if ((cu16(bytes, 16) orelse return error.BadCore) != 4) return error.BadCore;
        if ((cu16(bytes, 18) orelse return error.BadCore) != 62) return error.BadCore;

        const phoff = cu64(bytes, 32) orelse return error.BadCore;
        const phentsize = cu16(bytes, 54) orelse return error.BadCore;
        const phnum = cu16(bytes, 56) orelse return error.BadCore;

        var segs = std.ArrayList(CoreSegment).empty;
        errdefer segs.deinit(alloc);
        const NoteRange = struct { off: usize, len: usize };
        var note_ranges: [16]NoteRange = undefined;
        var note_count: usize = 0;

        var i: u16 = 0;
        while (i < phnum) : (i += 1) {
            const off64 = phoff + @as(u64, i) * phentsize;
            if (off64 + 56 > map_len) break;
            const off: usize = @intCast(off64);
            const p_type = cu32(bytes, off) orelse break;
            const p_flags = cu32(bytes, off + 4) orelse break;
            const p_offset = cu64(bytes, off + 8) orelse break;
            const p_vaddr = cu64(bytes, off + 16) orelse break;
            const p_filesz = cu64(bytes, off + 32) orelse break;
            const p_memsz = cu64(bytes, off + 40) orelse break;
            if (p_type == 1) {
                var perms: u8 = 0;
                if ((p_flags & 4) != 0) perms |= 1;
                if ((p_flags & 2) != 0) perms |= 2;
                if ((p_flags & 1) != 0) perms |= 4;
                try segs.append(alloc, .{
                    .vaddr = p_vaddr,
                    .offset = p_offset,
                    .filesz = p_filesz,
                    .memsz = p_memsz,
                    .perms = perms,
                });
            } else if (p_type == 4 and note_count < note_ranges.len) {
                if (p_offset >= map_len) continue;
                const noff: usize = @intCast(p_offset);
                const nlen: usize = @intCast(@min(p_filesz, map_len - noff));
                note_ranges[note_count] = .{ .off = noff, .len = nlen };
                note_count += 1;
            }
        }

        var statuses = std.ArrayList(CoreThread).empty;
        defer statuses.deinit(alloc);
        var fps = std.ArrayList(FpRegs).empty;
        defer fps.deinit(alloc);
        var file_note: ?[]const u8 = null;
        var auxv_note: ?[]const u8 = null;
        var prpsinfo_note: ?[]const u8 = null;
        var xstate_slice: ?[]const u8 = null;

        var ni: usize = 0;
        while (ni < note_count) : (ni += 1) {
            var pos = note_ranges[ni].off;
            const end = note_ranges[ni].off + note_ranges[ni].len;
            while (pos + 12 <= end) {
                const namesz = cu32(bytes, pos) orelse break;
                const descsz = cu32(bytes, pos + 4) orelse break;
                const ntype = cu32(bytes, pos + 8) orelse break;
                pos += 12;
                if (pos + namesz > end) break;
                const name_raw = bytes[pos .. pos + namesz];
                pos += align4(namesz);
                if (pos + descsz > end) break;
                const desc = bytes[pos .. pos + descsz];
                pos += align4(descsz);

                var nm = name_raw;
                while (nm.len > 0 and nm[nm.len - 1] == 0) nm = nm[0 .. nm.len - 1];

                if (std.mem.eql(u8, nm, "CORE")) {
                    switch (ntype) {
                        1 => {
                            if (desc.len >= 336) {
                                var regs: Registers = undefined;
                                const rb = std.mem.asBytes(&regs);
                                @memcpy(rb[0..@sizeOf(Registers)], desc[112..][0..@sizeOf(Registers)]);
                                const tid = cu32(desc, 32) orelse 0;
                                try statuses.append(alloc, .{
                                    .tid = @intCast(tid),
                                    .regs = regs,
                                    .fp = std.mem.zeroes(FpRegs),
                                });
                            }
                        },
                        2 => {
                            if (desc.len >= @sizeOf(FpRegs)) {
                                var fp: FpRegs = undefined;
                                @memcpy(std.mem.asBytes(&fp)[0..@sizeOf(FpRegs)], desc[0..@sizeOf(FpRegs)]);
                                try fps.append(alloc, fp);
                            }
                        },
                        3 => prpsinfo_note = desc,
                        6 => auxv_note = desc,
                        0x46494c45 => file_note = desc,
                        else => {},
                    }
                } else if (std.mem.eql(u8, nm, "LINUX") and ntype == 0x202) {
                    xstate_slice = desc;
                }
            }
        }

        for (statuses.items, 0..) |*st, idx| {
            if (idx < fps.items.len) st.fp = fps.items[idx];
        }

        var triples = std.ArrayList(CoreTriple).empty;
        defer triples.deinit(alloc);
        if (file_note) |fn_desc| {
            if (fn_desc.len >= 16) {
                const count = cu64(fn_desc, 0) orelse 0;
                var page_size = cu64(fn_desc, 8) orelse 1;
                if (page_size == 0) page_size = 1;
                var pos: usize = 16;
                var k: u64 = 0;
                while (k < count and pos + 24 <= fn_desc.len) : (k += 1) {
                    const st = cu64(fn_desc, pos) orelse 0;
                    const en = cu64(fn_desc, pos + 8) orelse 0;
                    const ofp = cu64(fn_desc, pos + 16) orelse 0;
                    pos += 24;
                    try triples.append(alloc, .{ .start = st, .end = en, .off = ofp * page_size, .path = "" });
                }
                for (triples.items) |*tr| {
                    if (pos >= fn_desc.len) break;
                    const p0 = pos;
                    while (pos < fn_desc.len and fn_desc[pos] != 0) pos += 1;
                    tr.path = fn_desc[p0..pos];
                    if (pos < fn_desc.len) pos += 1;
                }
            }
        }

        var maps_buf = std.ArrayList(u8).empty;
        errdefer maps_buf.deinit(alloc);

        for (triples.items) |tr| {
            var perms: u8 = 0;
            for (segs.items) |seg| {
                if (tr.start < seg.vaddr +% seg.memsz and tr.end > seg.vaddr) {
                    perms = seg.perms;
                    break;
                }
            }
            var pstr: [3]u8 = .{ '-', '-', '-' };
            if ((perms & 1) != 0) pstr[0] = 'r';
            if ((perms & 2) != 0) pstr[1] = 'w';
            if ((perms & 4) != 0) pstr[2] = 'x';
            try coreAppendFmt(&maps_buf, alloc, "{x}-{x} {s} {x} 00:00 0 {s}\n", .{
                tr.start, tr.end, pstr[0..3], tr.off, tr.path,
            });
        }

        for (segs.items) |seg| {
            var covered = false;
            for (triples.items) |tr| {
                if (tr.start < seg.vaddr +% seg.memsz and tr.end > seg.vaddr) {
                    covered = true;
                    break;
                }
            }
            if (covered) continue;
            var pstr: [3]u8 = .{ '-', '-', '-' };
            if ((seg.perms & 1) != 0) pstr[0] = 'r';
            if ((seg.perms & 2) != 0) pstr[1] = 'w';
            if ((seg.perms & 4) != 0) pstr[2] = 'x';
            try coreAppendFmt(&maps_buf, alloc, "{x}-{x} {s} 0 00:00 0 \n", .{
                seg.vaddr, seg.vaddr +% seg.memsz, pstr[0..3],
            });
        }

        var aux_val: ?u64 = null;
        if (auxv_note) |av| {
            var pos: usize = 0;
            var phdr: ?u64 = null;
            var entry: ?u64 = null;
            while (pos + 16 <= av.len) : (pos += 16) {
                const at = cu64(av, pos) orelse break;
                const val = cu64(av, pos + 8) orelse break;
                if (at == 0) break;
                if (at == 3) phdr = val;
                if (at == 9) entry = val;
            }
            if (phdr) |v| aux_val = v;
            if (aux_val == null) aux_val = entry;
        }

        var exe_path: ?[]const u8 = null;
        if (aux_val) |v| {
            for (triples.items) |tr| {
                if (v >= tr.start and v < tr.end) {
                    exe_path = tr.path;
                    break;
                }
            }
        }
        if (exe_path == null) {
            if (prpsinfo_note) |pi| {
                if (pi.len >= 56) {
                    const fname_raw = pi[40..56];
                    var flen: usize = 0;
                    while (flen < fname_raw.len and fname_raw[flen] != 0) flen += 1;
                    const fname = fname_raw[0..flen];
                    for (triples.items) |tr| {
                        if (std.mem.eql(u8, std.fs.path.basename(tr.path), fname)) {
                            exe_path = tr.path;
                            break;
                        }
                    }
                }
            }
        }
        if (exe_path == null and triples.items.len > 0) exe_path = triples.items[0].path;

        const chosen_exe = exe_override orelse exe_path orelse return error.BadCore;
        const exe_ret = try alloc.dupeSentinel(u8, chosen_exe, 0);
        errdefer alloc.free(exe_ret);

        var xst_owned: []u8 = &.{};
        if (xstate_slice) |xs| {
            xst_owned = try alloc.dupe(u8, xs);
        }
        errdefer if (xst_owned.len > 0) alloc.free(xst_owned);

        var core_files_list = std.ArrayList(CoreFileMap).empty;
        errdefer {
            for (core_files_list.items) |fm| alloc.free(fm.path);
            core_files_list.deinit(alloc);
        }
        for (triples.items) |tr| {
            if (tr.path.len == 0) continue;
            const p = try alloc.dupe(u8, tr.path);
            core_files_list.append(alloc, .{ .start = tr.start, .end = tr.end, .off = tr.off, .path = p }) catch |err| {
                alloc.free(p);
                return err;
            };
        }

        if (statuses.items.len == 0) return error.BadCore;

        var new_threads = std.ArrayList(Thread).empty;
        errdefer new_threads.deinit(alloc);
        for (statuses.items) |st| {
            try new_threads.append(alloc, .{
                .tid = st.tid,
                .regs = st.regs,
                .fp = st.fp,
                .state = .stopped,
            });
        }

        const owned_segs = try segs.toOwnedSlice(alloc);
        errdefer alloc.free(owned_segs);
        const maps_owned = try maps_buf.toOwnedSlice(alloc);
        errdefer alloc.free(maps_owned);
        const core_files_owned = try core_files_list.toOwnedSlice(alloc);
        errdefer {
            for (core_files_owned) |fm| alloc.free(fm.path);
            alloc.free(core_files_owned);
        }

        self.core_mode = true;
        self.core_map_addr = mr;
        self.core_map_len = map_len;
        self.core_segments = owned_segs;
        self.core_maps_text = maps_owned;
        self.core_xstate = xst_owned;
        self.core_files = core_files_owned;
        self.threads = new_threads;
        const first = statuses.items[0];
        var proc_pid: linux.pid_t = first.tid;
        if (prpsinfo_note) |pi| {
            if (pi.len >= 28) {
                const v = cu32(pi, 24) orelse 0;
                if (v != 0) proc_pid = @intCast(v);
            }
        }
        self.pid = proc_pid;
        self.state = .stopped;
        self.last_reason = .none;
        self.loadThread(first.tid);
        return exe_ret;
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
            _ = linux.syscall1(.personality, 0x0040000);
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

        const opts = linux.PTRACE.O.EXITKILL | linux.PTRACE.O.TRACECLONE | linux.PTRACE.O.TRACEEXEC |
            linux.PTRACE.O.TRACEFORK | linux.PTRACE.O.TRACEVFORK;
        const opt_rc = linux.ptrace(linux.PTRACE.SETOPTIONS, pid, 0, opts, 0);
        if (linux.errno(opt_rc) != .SUCCESS) return Error.PtraceFailed;

        const t = try self.ensureThread(pid);
        const gr = linux.ptrace(linux.PTRACE.GETREGS, pid, 0, @intFromPtr(&t.regs), 0);
        if (linux.errno(gr) != .SUCCESS) return Error.PtraceFailed;

        self.loadThread(pid);
        self.openMem();
        self.state = .stopped;
        self.last_reason = .none;
    }

    pub fn attach(self: *Debugger, allocator: std.mem.Allocator, pid: linux.pid_t) !void {
        self.pid = pid;
        self.seized = true;

        const tids = try listTasks(allocator, pid);
        defer allocator.free(tids);

        const opts = linux.PTRACE.O.EXITKILL | linux.PTRACE.O.TRACECLONE | linux.PTRACE.O.TRACEEXEC |
            linux.PTRACE.O.TRACEFORK | linux.PTRACE.O.TRACEVFORK;
        var seized_count: usize = 0;
        for (tids) |tid| {
            const rc = linux.ptrace(linux.PTRACE.SEIZE, tid, 0, opts, 0);
            if (linux.errno(rc) == .SUCCESS) {
                _ = try self.ensureThread(tid);
                seized_count += 1;
            }
        }
        if (seized_count == 0) return Error.UnknownProcess;

        for (self.threads.items) |t| {
            _ = linux.ptrace(linux.PTRACE.INTERRUPT, t.tid, 0, 0, 0);
        }

        var waited: usize = 0;
        while (waited < seized_count) {
            var status: u32 = 0;
            const wr = linux.waitpid(-1, @ptrCast(&status), WALL);
            if (linux.errno(wr) != .SUCCESS) break;
            try self.collectStop(@intCast(wr), status);
            waited += 1;
        }

        if (self.findThread(pid) != null) {
            self.loadThread(pid);
        } else if (self.threads.items.len > 0) {
            self.loadThread(self.threads.items[0].tid);
        } else {
            return Error.UnknownProcess;
        }

        self.openMem();
        self.state = .stopped;
        self.last_reason = .none;
    }

    pub fn detach(self: *Debugger) void {
        if (self.core_mode) return;
        if (self.mem_fd >= 0) {
            _ = linux.close(self.mem_fd);
            self.mem_fd = -1;
        }
        for (self.threads.items) |t| {
            if (t.state == .stopped) {
                _ = linux.ptrace(linux.PTRACE.DETACH, t.tid, 0, 0, 0);
            }
        }
        self.threads.clearRetainingCapacity();
        self.pid = -1;
        self.tid = -1;
    }

    pub fn reopenMem(self: *Debugger) void {
        if (self.mem_fd >= 0) {
            _ = linux.close(self.mem_fd);
            self.mem_fd = -1;
        }
        self.openMem();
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

    pub fn setFollowExec(self: *Debugger, on: bool) void {
        self.follow_exec = on;
    }

    pub fn setFollowForkChild(self: *Debugger, on: bool) void {
        self.follow_fork_child = on;
    }

    pub fn setPassSignals(self: *Debugger, on: bool) void {
        self.pass_signals = on;
    }

    pub fn clearBreakpoints(self: *Debugger, allocator: std.mem.Allocator) void {
        for (self.breakpoints.items) |bp| {
            if (bp.cond) |c| allocator.free(c);
        }
        self.breakpoints.clearRetainingCapacity();
        self.pending_hit = null;
        for (self.threads.items) |*t| t.pending_hit = null;
    }

    pub fn reapplyWatchpoints(self: *Debugger) !void {
        if (self.watchpoints.items.len == 0) return;
        try self.applyWatchpoints();
    }

    pub fn findThread(self: *Debugger, tid: linux.pid_t) ?*Thread {
        for (self.threads.items) |*t| {
            if (t.tid == tid) return t;
        }
        return null;
    }

    fn ensureThread(self: *Debugger, tid: linux.pid_t) !*Thread {
        if (self.findThread(tid)) |t| return t;
        try self.threads.append(self.allocator, .{ .tid = tid, .fp = std.mem.zeroes(FpRegs) });
        return &self.threads.items[self.threads.items.len - 1];
    }

    fn loadThread(self: *Debugger, tid: linux.pid_t) void {
        const t = self.findThread(tid) orelse return;
        self.tid = tid;
        self.regs = t.regs;
        self.fp = t.fp;
        self.pending_hit = t.pending_hit;
        self.stepping = t.stepping;
        self.stop_signal = t.stop_signal;
    }

    fn saveThread(self: *Debugger) void {
        const t = self.findThread(self.tid) orelse return;
        t.regs = self.regs;
        t.pending_hit = self.pending_hit;
        t.stepping = self.stepping;
        t.stop_signal = self.stop_signal;
    }

    pub fn selectThread(self: *Debugger, tid: linux.pid_t) bool {
        const t = self.findThread(tid) orelse return false;
        if (t.state != .stopped) return false;
        self.loadThread(tid);
        return true;
    }

    pub fn currentThreadIndex(self: *Debugger) ?usize {
        for (self.threads.items, 0..) |t, i| {
            if (t.tid == self.tid) return i;
        }
        return null;
    }

    pub fn threadCount(self: *Debugger) usize {
        var n: usize = 0;
        for (self.threads.items) |t| {
            if (t.state != .exited) n += 1;
        }
        return n;
    }

    pub fn refreshRegs(self: *Debugger) !void {
        if (self.core_mode) return;
        const rc = linux.ptrace(linux.PTRACE.GETREGS, self.tid, 0, @intFromPtr(&self.regs), 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
        self.saveThread();
    }

    pub fn writeRegs(self: *Debugger) !void {
        if (self.core_mode) return Error.PtraceFailed;
        const rc = linux.ptrace(linux.PTRACE.SETREGS, self.tid, 0, @intFromPtr(&self.regs), 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
        self.saveThread();
    }

    pub fn setRip(self: *Debugger, rip: u64) !void {
        self.regs.rip = rip;
        try self.writeRegs();
    }

    fn collectStop(self: *Debugger, tid: linux.pid_t, status: u32) !void {
        const was_known = self.findThread(tid) != null;
        const t = try self.ensureThread(tid);
        if (!was_known) t.newly_discovered = true;
        if (linux.W.IFEXITED(status)) {
            t.state = .exited;
            if (tid == self.pid) {
                self.state = .exited;
                self.exit_code = linux.W.EXITSTATUS(status);
            }
            return;
        }
        if (linux.W.IFSIGNALED(status)) {
            t.state = .exited;
            if (tid == self.pid) {
                self.state = .signalled;
                self.term_signal = @intCast(@intFromEnum(linux.W.TERMSIG(status)));
            }
            return;
        }
        if (linux.W.IFSTOPPED(status)) {
            t.state = .stopped;
            t.stop_signal = @intCast(@intFromEnum(linux.W.STOPSIG(status)));
            t.event = @intCast(status >> 16);
            const rc = linux.ptrace(linux.PTRACE.GETREGS, tid, 0, @intFromPtr(&t.regs), 0);
            if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
            const frc = linux.ptrace(linux.PTRACE.GETFPREGS, tid, 0, @intFromPtr(&t.fp), 0);
            if (linux.errno(frc) != .SUCCESS) t.fp = std.mem.zeroes(FpRegs);
        }
    }

    pub fn readXstate(self: *Debugger, out: []u8) !void {
        if (self.core_mode) {
            if (self.core_xstate.len == 0) return Error.PtraceFailed;
            const n = @min(out.len, self.core_xstate.len);
            @memcpy(out[0..n], self.core_xstate[0..n]);
            if (n < 832) return Error.PtraceFailed;
            return;
        }
        var iov = Iovec{ .base = out.ptr, .len = out.len };
        const rc = linux.ptrace(linux.PTRACE.GETREGSET, self.tid, 0x202, @intFromPtr(&iov), 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
        if (iov.len < 832) return Error.PtraceFailed;
    }

    fn markRunning(self: *Debugger, tid: linux.pid_t) void {
        if (self.findThread(tid)) |t| t.state = .running;
    }

    fn anyRunning(self: *Debugger) bool {
        for (self.threads.items) |t| {
            if (t.state == .running) return true;
        }
        return false;
    }

    fn stopAllExcept(self: *Debugger, except: linux.pid_t) !void {
        for (self.threads.items) |t| {
            if (t.tid == except or t.state != .running) continue;
            if (self.seized) {
                _ = linux.ptrace(linux.PTRACE.INTERRUPT, t.tid, 0, 0, 0);
            } else {
                _ = linux.kill(t.tid, .STOP);
            }
        }

        while (self.anyRunning()) {
            var status: u32 = 0;
            const wr = linux.waitpid(-1, @ptrCast(&status), WALL);
            if (linux.errno(wr) != .SUCCESS) break;
            try self.collectStop(@intCast(wr), status);
        }
    }

    fn resumeThread(self: *Debugger, tid: linux.pid_t, sig: u8) !void {
        const rc = linux.ptrace(linux.PTRACE.CONT, tid, 0, sig, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
        self.markRunning(tid);
    }

    fn resumeAll(self: *Debugger, sig: u8) !void {
        for (self.threads.items) |t| {
            if (t.state != .stopped) continue;
            try self.resumeThread(t.tid, sig);
        }
    }

    fn isTransparent(sig: u8) bool {
        return sig == @intFromEnum(linux.SIG.CHLD) or
            sig == @intFromEnum(linux.SIG.WINCH) or
            sig == @intFromEnum(linux.SIG.PIPE) or
            sig == @intFromEnum(linux.SIG.URG) or
            sig == @intFromEnum(linux.SIG.CONT);
    }

    fn processEvent(self: *Debugger, tid: linux.pid_t, status: u32) !enum { running, done } {
        try self.collectStop(tid, status);
        const t = self.findThread(tid) orelse return .running;

        if (t.state == .exited) {
            if (tid == self.pid) {
                self.last_reason = switch (self.state) {
                    .signalled => .{ .signalled = self.term_signal },
                    else => .{ .exited = self.exit_code },
                };
                return .done;
            }
            return .running;
        }

        const event = t.event;

        if (t.newly_discovered) {
            t.newly_discovered = false;
            if (event == 0 and (t.stop_signal == @intFromEnum(linux.SIG.STOP) or t.stop_signal == @intFromEnum(linux.SIG.TRAP))) {
                _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
                self.markRunning(tid);
                return .running;
            }
            if (event == linux.PTRACE.EVENT.STOP) {
                _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
                self.markRunning(tid);
                return .running;
            }
        }

        if (self.takePendingDetach(tid)) {
            self.detachForkedChild(tid);
            return .running;
        }

        if (event == linux.PTRACE.EVENT.FORK or event == linux.PTRACE.EVENT.VFORK) {
            var msg: usize = 0;
            const rc = linux.ptrace(linux.PTRACE.GETEVENTMSG, tid, 0, @intFromPtr(&msg), 0);
            if (linux.errno(rc) != .SUCCESS) {
                _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
                self.markRunning(tid);
                return .running;
            }
            const ntid: linux.pid_t = @intCast(msg);

            if (self.follow_fork_child) {
                if (try self.switchToForkedChild(tid, ntid)) {
                    return .done;
                }
            }

            _ = try self.ensureThread(ntid);
            try self.pending_detach.append(self.allocator, ntid);
            _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
            self.markRunning(tid);
            return .running;
        }

        if (event == linux.PTRACE.EVENT.CLONE) {
            var msg: usize = 0;
            const rc = linux.ptrace(linux.PTRACE.GETEVENTMSG, tid, 0, @intFromPtr(&msg), 0);
            if (linux.errno(rc) == .SUCCESS) {
                const ntid: linux.pid_t = @intCast(msg);
                const nt = try self.ensureThread(ntid);
                if (nt.state != .running) nt.auto_resume = true;
                if (self.watchpoints.items.len > 0) self.applyWatchpointsToTid(ntid) catch {};
            }
            _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
            self.markRunning(tid);
            return .running;
        }

        if (t.auto_resume) {
            t.auto_resume = false;
            _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
            self.markRunning(tid);
            return .running;
        }

        if (event == linux.PTRACE.EVENT.EXEC) {
            if (!self.follow_exec) {
                _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
                self.markRunning(tid);
                return .running;
            }
            self.threads.clearRetainingCapacity();
            const nt = try self.ensureThread(tid);
            const gr = linux.ptrace(linux.PTRACE.GETREGS, tid, 0, @intFromPtr(&nt.regs), 0);
            if (linux.errno(gr) != .SUCCESS) return Error.PtraceFailed;
            const fr = linux.ptrace(linux.PTRACE.GETFPREGS, tid, 0, @intFromPtr(&nt.fp), 0);
            if (linux.errno(fr) != .SUCCESS) nt.fp = std.mem.zeroes(FpRegs);
            nt.state = .stopped;
            self.reopenMem();
            self.loadThread(tid);
            self.pending_hit = null;
            self.stepping = false;
            self.state = .stopped;
            self.last_reason = .exec;
            return .done;
        }

        if (t.stop_signal != @intFromEnum(linux.SIG.TRAP) and isTransparent(t.stop_signal)) {
            try self.resumeThread(tid, t.stop_signal);
            return .running;
        }

        if (self.passthrough_signals) {
            if (event == linux.PTRACE.EVENT.STOP) {
                _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
                self.markRunning(tid);
                return .running;
            }
            if (t.stop_signal != @intFromEnum(linux.SIG.STOP)) {
                try self.resumeThread(tid, t.stop_signal);
                return .running;
            }
        }

        if (self.pass_signals) {
            if (event == linux.PTRACE.EVENT.STOP) {
                _ = linux.ptrace(linux.PTRACE.CONT, tid, 0, 0, 0);
                self.markRunning(tid);
                return .running;
            }
            if (event == 0 and
                t.stop_signal != @intFromEnum(linux.SIG.TRAP) and
                t.stop_signal != @intFromEnum(linux.SIG.STOP))
            {
                try self.resumeThread(tid, t.stop_signal);
                return .running;
            }
        }

        self.loadThread(tid);
        try self.stopAllExcept(tid);
        self.loadThread(tid);
        const reason = try self.handleStopFor(tid);

        if (reason == .breakpoint) {
            const addr = reason.breakpoint;
            if (self.findBreakpoint(addr)) |bp| {
                if (bp.cond) |cond| {
                    const tt = self.findThread(tid);
                    if (tt != null and !evalCondition(tt.?.regs, cond)) {
                        try self.skipPendingAll();
                        try self.resumeAll(0);
                        self.state = .running;
                        self.last_reason = .none;
                        return .running;
                    }
                }
            }
        }

        self.last_reason = reason;
        self.state = .stopped;
        return .done;
    }

    fn waitForEvent(self: *Debugger) !void {
        while (true) {
            var status: u32 = 0;
            const wr = linux.waitpid(-1, @ptrCast(&status), WALL);
            if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
            const result = try self.processEvent(@intCast(wr), status);
            if (result == .done) return;
        }
    }

    pub fn pollStop(self: *Debugger) !enum { running, done } {
        while (true) {
            var status: u32 = 0;
            const wr = linux.waitpid(-1, @ptrCast(&status), WALL | linux.W.NOHANG);
            if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
            if (wr == 0) return .running;
            const result = try self.processEvent(@intCast(wr), status);
            if (result == .done) return .done;
        }
    }

    pub fn stopReason(self: *Debugger) !StopReason {
        return self.last_reason;
    }

    pub fn beginAgentPump(self: *Debugger) !void {
        if (self.state != .stopped) return;
        try self.skipPendingAll();
        if (self.state != .stopped) return;
        self.passthrough_signals = true;
        try self.resumeAll(0);
        self.state = .running;
    }

    pub fn pumpAgentEvents(self: *Debugger) !enum { running, stopped } {
        while (true) {
            var status: u32 = 0;
            const wr = linux.waitpid(-1, @ptrCast(&status), WALL | linux.W.NOHANG);
            if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
            if (wr == 0) return .running;
            const result = try self.processEvent(@intCast(wr), status);
            if (result == .done) {
                self.passthrough_signals = false;
                return .stopped;
            }
        }
    }

    pub fn endAgentPump(self: *Debugger) !void {
        self.passthrough_signals = false;
        if (self.state != .running) return;
        self.interrupt();
        while (self.state == .running) {
            var status: u32 = 0;
            const wr = linux.waitpid(-1, @ptrCast(&status), WALL);
            if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
            const result = try self.processEvent(@intCast(wr), status);
            if (result == .done) break;
        }
    }

    pub fn resumeAsync(self: *Debugger, sig: u8) !void {
        try self.skipPendingAll();
        if (self.state != .stopped) return;
        try self.resumeAll(sig);
        self.state = .running;
    }

    fn skipPendingAll(self: *Debugger) !void {
        var addrs: [64]u64 = undefined;
        var n: usize = 0;

        for (self.threads.items) |*t| {
            if (t.pending_hit == null or t.state != .stopped) continue;
            const addr = t.pending_hit.?;
            const tid = t.tid;
            if (n < addrs.len) {
                addrs[n] = addr;
                n += 1;
            }

            t.stepping = true;
            const rc = linux.ptrace(linux.PTRACE.SINGLESTEP, tid, 0, 0, 0);
            if (linux.errno(rc) != .SUCCESS) continue;

            var status: u32 = 0;
            const wr = linux.waitpid(tid, @ptrCast(&status), WALL);
            if (linux.errno(wr) != .SUCCESS) continue;
            try self.collectStop(tid, status);

            const tt = self.findThread(tid) orelse continue;
            tt.stepping = false;
            tt.pending_hit = null;
        }

        self.pending_hit = null;
        self.stepping = false;

        var i: usize = 0;
        while (i < n) : (i += 1) {
            var dup = false;
            var j: usize = 0;
            while (j < i) : (j += 1) {
                if (addrs[j] == addrs[i]) dup = true;
            }
            if (!dup) self.insertBreakpoint(addrs[i]) catch {};
        }
    }

    pub fn clearPending(self: *Debugger) void {
        for (self.threads.items) |*t| t.pending_hit = null;
        self.pending_hit = null;
    }

    pub fn step(self: *Debugger) !StopReason {
        if (self.state != .stopped) return .none;
        const tid = self.tid;
        const t = self.findThread(tid) orelse return .none;
        if (t.state != .stopped) return .none;

        const had_pending = t.pending_hit;
        t.stepping = true;

        const rc = linux.ptrace(linux.PTRACE.SINGLESTEP, tid, 0, 0, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;

        var status: u32 = 0;
        const wr = linux.waitpid(tid, @ptrCast(&status), WALL);
        if (linux.errno(wr) != .SUCCESS) return Error.WaitFailed;
        try self.collectStop(tid, status);

        const tt = self.findThread(tid) orelse return .none;
        if (tt.state == .exited) {
            self.state = if (tid == self.pid) .exited else self.state;
            self.last_reason = .{ .exited = self.exit_code };
            return self.last_reason;
        }

        tt.stepping = false;
        if (had_pending) |addr| {
            tt.pending_hit = null;
            self.insertBreakpoint(addr) catch {};
            self.loadThread(tt.tid);
            self.last_reason = .step;
            return .step;
        }

        self.loadThread(tt.tid);
        if (tt.stop_signal == @intFromEnum(linux.SIG.TRAP) and tt.event == 0) {
            const addr = tt.regs.rip -% 1;
            if (self.findBreakpoint(addr)) |bp| {
                if (bp.enabled) {
                    self.last_reason = try self.handleStopFor(tt.tid);
                    self.state = .stopped;
                    return self.last_reason;
                }
            }
        }

        self.last_reason = .step;
        self.state = .stopped;
        return .step;
    }

    pub fn cont(self: *Debugger) !StopReason {
        if (self.state != .stopped) return .none;
        try self.skipPendingAll();
        if (self.state != .stopped) {
            return switch (self.state) {
                .exited => .{ .exited = self.exit_code },
                .signalled => .{ .signalled = self.term_signal },
                else => .none,
            };
        }
        try self.resumeAll(0);
        self.state = .running;
        try self.waitForEvent();
        return self.last_reason;
    }

    pub fn resumeSignal(self: *Debugger, sig: u8) !StopReason {
        if (self.state != .stopped) return .none;
        try self.skipPendingAll();
        if (self.state != .stopped) return self.last_reason;
        try self.resumeThread(self.tid, sig);
        self.state = .running;
        try self.waitForEvent();
        return self.last_reason;
    }

    pub fn interrupt(self: *Debugger) void {
        if (self.core_mode) return;
        for (self.threads.items) |t| {
            if (t.state != .running) continue;
            if (self.seized) {
                _ = linux.ptrace(linux.PTRACE.INTERRUPT, t.tid, 0, 0, 0);
            } else {
                _ = linux.kill(t.tid, .STOP);
            }
        }
    }

    pub fn kill(self: *Debugger) void {
        if (self.core_mode) {
            self.pid = -1;
            self.tid = -1;
            return;
        }
        if (self.pid > 0) {
            for (self.threads.items) |t| {
                _ = linux.ptrace(linux.PTRACE.KILL, t.tid, 0, 0, 0);
            }
            _ = linux.kill(self.pid, .KILL);
            self.pid = -1;
            self.tid = -1;
        }
    }

    fn switchToForkedChild(self: *Debugger, parent_tid: linux.pid_t, child_pid: linux.pid_t) !bool {
        var tids: [256]linux.pid_t = undefined;
        var n: usize = 0;
        for (self.threads.items) |t| {
            if (n >= tids.len) break;
            tids[n] = t.tid;
            n += 1;
        }

        for (tids[0..n]) |t| {
            if (t == parent_tid) continue;
            if (self.findThread(t)) |th| {
                if (th.state != .running) continue;
            } else continue;
            if (self.seized) {
                _ = linux.ptrace(linux.PTRACE.INTERRUPT, t, 0, 0, 0);
            } else {
                _ = linux.kill(t, .STOP);
            }
        }

        for (tids[0..n]) |t| {
            if (t == parent_tid) continue;
            const th = self.findThread(t) orelse continue;
            if (th.state != .running) continue;
            var status: u32 = 0;
            const wr = linux.waitpid(t, @ptrCast(&status), WALL);
            if (linux.errno(wr) != .SUCCESS) continue;
            self.collectStop(t, status) catch {};
        }

        if (self.mem_fd >= 0) {
            for (self.breakpoints.items) |bp| {
                if (!bp.enabled) continue;
                var one = [_]u8{bp.original};
                _ = linux.pwrite(self.mem_fd, one[0..].ptr, 1, @intCast(bp.addr));
            }
        }

        for (tids[0..n]) |t| {
            self.pokeUserTid(t, dr6_offset, 0) catch {};
            self.pokeUserTid(t, dr7_offset, 0) catch {};
            _ = linux.ptrace(linux.PTRACE.DETACH, t, 0, 0, 0);
        }

        self.threads.clearRetainingCapacity();
        self.pending_detach.clearRetainingCapacity();
        self.pending_hit = null;
        self.stepping = false;
        self.pid = child_pid;
        self.tid = child_pid;
        self.seized = false;
        self.reopenMem();

        var status: u32 = 0;
        const wr = linux.waitpid(child_pid, @ptrCast(&status), WALL);
        if (linux.errno(wr) != .SUCCESS) return false;
        try self.collectStop(child_pid, status);
        const th = self.findThread(child_pid) orelse return false;
        if (th.state != .stopped) return false;
        self.loadThread(child_pid);

        for (self.breakpoints.items) |*bp| {
            if (bp.enabled) {
                self.writeByte(bp.addr, 0xCC) catch {};
            }
        }
        self.applyWatchpoints() catch {};

        self.state = .stopped;
        self.last_reason = .{ .fork = child_pid };
        return true;
    }

    fn takePendingDetach(self: *Debugger, tid: linux.pid_t) bool {
        var i: usize = 0;
        while (i < self.pending_detach.items.len) : (i += 1) {
            if (self.pending_detach.items[i] == tid) {
                _ = self.pending_detach.orderedRemove(i);
                return true;
            }
        }
        return false;
    }

    fn detachForkedChild(self: *Debugger, tid: linux.pid_t) void {
        var path_buf: [64]u8 = @splat(0);
        const path = std.fmt.bufPrint(path_buf[0..63], "/proc/{d}/mem", .{tid}) catch {
            _ = linux.ptrace(linux.PTRACE.DETACH, tid, 0, 0, 0);
            return;
        };
        path_buf[path.len] = 0;
        const z: [*:0]const u8 = @ptrCast(&path_buf);
        const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(rc) == .SUCCESS) {
            const fd: linux.fd_t = @intCast(rc);
            for (self.breakpoints.items) |bp| {
                if (!bp.enabled) continue;
                var one = [_]u8{bp.original};
                _ = linux.pwrite(fd, one[0..].ptr, 1, @intCast(bp.addr));
            }
            _ = linux.close(fd);
        }

        _ = linux.ptrace(linux.PTRACE.DETACH, tid, 0, 0, 0);
        var i: usize = 0;
        while (i < self.threads.items.len) : (i += 1) {
            if (self.threads.items[i].tid == tid) {
                _ = self.threads.orderedRemove(i);
                break;
            }
        }
    }

    fn handleStopFor(self: *Debugger, tid: linux.pid_t) !StopReason {
        const t = self.findThread(tid) orelse return .none;
        if (t.state != .stopped) {
            if (t.state == .exited) return .{ .exited = self.exit_code };
            return .none;
        }

        if (t.stop_signal == @intFromEnum(linux.SIG.TRAP) and t.event == 0) {
            const addr = t.regs.rip -% 1;
            if (self.findBreakpoint(addr)) |bp| {
                if (bp.enabled) {
                    try self.writeByte(addr, bp.original);
                    t.regs.rip = addr;
                    const rc = linux.ptrace(linux.PTRACE.SETREGS, tid, 0, @intFromPtr(&t.regs), 0);
                    if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
                    t.pending_hit = addr;
                    if (self.findBreakpoint(addr)) |hit_bp| hit_bp.hits += 1;
                    if (tid == self.tid) {
                        self.regs = t.regs;
                        self.pending_hit = addr;
                    }
                    return .{ .breakpoint = addr };
                }
            }

            const dr6 = self.peekUserTid(tid, dr6_offset) catch 0;
            if ((dr6 & 0xF) != 0) {
                _ = self.pokeUserTid(tid, dr6_offset, 0) catch {};
                var i: usize = 0;
                while (i < 4) : (i += 1) {
                    if ((dr6 & (@as(usize, 1) << @intCast(i))) != 0) {
                        for (self.watchpoints.items) |wp| {
                            if (wp.index == i) return .{ .watchpoint = wp.addr };
                        }
                    }
                }
                return .{ .watchpoint = 0 };
            }
        }

        return .{ .signal = t.stop_signal };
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
                if (bp.cond) |c| self.allocator.free(c);
                _ = self.breakpoints.orderedRemove(i);
                return;
            }
        }
    }

    pub fn setBreakpointCondition(self: *Debugger, allocator: std.mem.Allocator, addr: u64, text: []const u8) !bool {
        const bp = self.findBreakpoint(addr) orelse return false;
        if (bp.cond) |c| allocator.free(c);
        bp.cond = null;
        if (text.len > 0) {
            bp.cond = try allocator.dupe(u8, text);
        }
        return true;
    }

    pub fn setBreakpointEnabled(self: *Debugger, index: usize, enabled: bool) !void {
        if (index >= self.breakpoints.items.len) return;
        const bp = &self.breakpoints.items[index];
        if (bp.enabled == enabled) return;
        if (enabled) {
            try self.insertBreakpoint(bp.addr);
        } else {
            try self.writeByte(bp.addr, bp.original);
        }
        bp.enabled = enabled;
    }

    pub fn insertBreakpoint(self: *Debugger, addr: u64) !void {
        const bp = self.findBreakpoint(addr) orelse return;
        if (!bp.enabled) return;
        try self.writeByte(addr, 0xCC);
    }

    pub fn addWatchpoint(self: *Debugger, allocator: std.mem.Allocator, addr: u64, size_in: u8, kind: WatchKind) !usize {
        if (size_in != 1 and size_in != 2 and size_in != 4 and size_in != 8) return Error.InvalidWatchpoint;
        var size = size_in;
        while (size > 1 and (addr % size) != 0) size /= 2;

        var index: usize = 0;
        while (index < 4) : (index += 1) {
            var used = false;
            for (self.watchpoints.items) |wp| {
                if (wp.enabled and wp.index == index) used = true;
            }
            if (!used) break;
        }
        if (index >= 4) return Error.NoFreeWatchpoint;

        try self.watchpoints.append(allocator, .{
            .addr = addr,
            .size = size,
            .kind = kind,
            .index = @intCast(index),
            .enabled = true,
        });
        self.applyWatchpoints() catch |err| {
            _ = self.watchpoints.pop();
            return err;
        };
        return index;
    }

    pub fn removeWatchpoint(self: *Debugger, index: usize) !void {
        for (self.watchpoints.items, 0..) |wp, i| {
            if (wp.index == index) {
                _ = self.watchpoints.orderedRemove(i);
                try self.applyWatchpoints();
                return;
            }
        }
    }

    fn applyWatchpoints(self: *Debugger) !void {
        var dr7: u64 = 0;
        for (self.watchpoints.items) |wp| {
            if (!wp.enabled) continue;
            const i: u6 = @intCast(wp.index);
            dr7 |= @as(u64, 1) << (@as(u6, 2) * i);
            const rw: u64 = switch (wp.kind) {
                .write => 1,
                .read_write => 3,
            };
            const len: u64 = switch (wp.size) {
                1 => 0,
                2 => 1,
                4 => 3,
                8 => 2,
                else => 0,
            };
            dr7 |= rw << (16 + @as(u6, 4) * i);
            dr7 |= len << (18 + @as(u6, 4) * i);
        }

        for (self.threads.items) |t| {
            if (t.state == .exited) continue;
            try self.applyWatchpointsToTidDr7(t.tid, dr7);
        }
    }

    fn applyWatchpointsToTid(self: *Debugger, tid: linux.pid_t) !void {
        var dr7: u64 = 0;
        for (self.watchpoints.items) |wp| {
            if (!wp.enabled) continue;
            const i: u6 = @intCast(wp.index);
            dr7 |= @as(u64, 1) << (@as(u6, 2) * i);
            const rw: u64 = switch (wp.kind) {
                .write => 1,
                .read_write => 3,
            };
            const len: u64 = switch (wp.size) {
                1 => 0,
                2 => 1,
                4 => 3,
                8 => 2,
                else => 0,
            };
            dr7 |= rw << (16 + @as(u6, 4) * i);
            dr7 |= len << (18 + @as(u6, 4) * i);
        }
        try self.applyWatchpointsToTidDr7(tid, dr7);
    }

    fn applyWatchpointsToTidDr7(self: *Debugger, tid: linux.pid_t, dr7: u64) !void {
        for (self.watchpoints.items) |wp| {
            if (!wp.enabled) continue;
            try self.pokeUserTid(tid, dr_base + @as(usize, wp.index) * 8, @intCast(wp.addr));
        }
        try self.pokeUserTid(tid, dr6_offset, 0);
        try self.pokeUserTid(tid, dr7_offset, @intCast(dr7));
    }

    fn peekUserTid(self: *Debugger, tid: linux.pid_t, off: usize) !usize {
        _ = self;
        var value: usize = 0;
        const rc = linux.ptrace(linux.PTRACE.PEEKUSER, tid, off, @intFromPtr(&value), 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
        return value;
    }

    fn pokeUserTid(self: *Debugger, tid: linux.pid_t, off: usize, value: usize) !void {
        _ = self;
        const rc = linux.ptrace(linux.PTRACE.POKEUSER, tid, off, value, 0);
        if (linux.errno(rc) != .SUCCESS) return Error.PtraceFailed;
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

    fn coreReadMemory(self: *Debugger, addr: u64, out: []u8) !usize {
        if (self.core_map_addr == 0 or self.core_map_len == 0) return Error.MemoryReadFailed;
        const map_ptr: [*]const u8 = @ptrFromInt(self.core_map_addr);
        const map = map_ptr[0..self.core_map_len];
        var done: usize = 0;
        while (done < out.len) {
            const a = addr + done;
            var progress: usize = 0;

            for (self.core_segments) |seg| {
                if (a < seg.vaddr) continue;
                const off = a - seg.vaddr;
                if (off >= seg.memsz) continue;
                if (off < seg.filesz) {
                    const avail: usize = @intCast(@min(out.len - done, seg.filesz - off));
                    const fo: usize = @intCast(seg.offset + off);
                    if (fo + avail <= map.len) {
                        @memcpy(out[done..][0..avail], map[fo..][0..avail]);
                        progress = avail;
                    }
                }
                break;
            }

            if (progress == 0) {
                for (self.core_files) |*fm| {
                    if (a < fm.start or a >= fm.end) continue;
                    const max_len: usize = @intCast(@min(out.len - done, fm.end - a));
                    if (fm.fd < 0) {
                        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
                        if (fm.path.len >= pbuf.len) break;
                        @memcpy(pbuf[0..fm.path.len], fm.path);
                        pbuf[fm.path.len] = 0;
                        const z: [*:0]const u8 = @ptrCast(&pbuf);
                        const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDONLY }, 0);
                        if (linux.errno(rc) != .SUCCESS) break;
                        fm.fd = @intCast(rc);
                    }
                    const file_off: u64 = fm.off + (a - fm.start);
                    const n = linux.pread(fm.fd, out[done..].ptr, max_len, @intCast(file_off));
                    if (linux.errno(n) == .SUCCESS and n > 0) {
                        progress = n;
                    }
                    break;
                }
            }

            if (progress == 0) {
                var in_seg = false;
                for (self.core_segments) |seg| {
                    if (a < seg.vaddr) continue;
                    const off = a - seg.vaddr;
                    if (off >= seg.memsz) continue;
                    const avail: usize = @intCast(@min(out.len - done, seg.memsz - off));
                    @memset(out[done..][0..avail], 0);
                    progress = avail;
                    in_seg = true;
                    break;
                }
                if (!in_seg) break;
            }

            done += progress;
        }
        if (done == 0) return Error.MemoryReadFailed;
        return done;
    }

    pub fn readMemory(self: *Debugger, addr: u64, out: []u8) !usize {
        if (out.len == 0) return 0;
        if (self.core_mode) return self.coreReadMemory(addr, out);
        if (self.mem_fd >= 0) {
            const rc = linux.pread(self.mem_fd, out.ptr, out.len, @intCast(addr));
            if (linux.errno(rc) == .SUCCESS and rc > 0) return rc;
        }
        return self.peekMemory(addr, out);
    }

    pub fn writeMemory(self: *Debugger, addr: u64, data: []const u8) !usize {
        if (data.len == 0) return 0;
        if (self.core_mode) return Error.MemoryWriteFailed;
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
            const rc = linux.ptrace(linux.PTRACE.POKEDATA, self.tid, @intCast(word_addr), word, 0);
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
        var value: usize = 0;
        const rc = linux.ptrace(linux.PTRACE.PEEKDATA, self.tid, @intCast(addr), @intFromPtr(&value), 0);
        if (linux.errno(rc) != .SUCCESS) return Error.MemoryReadFailed;
        return value;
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

fn evalCondition(regs: Registers, cond: []const u8) bool {
    const ops = [_][]const u8{ "==", "!=", "<=", ">=", "<", ">" };
    var op_index: ?usize = null;
    var op_len: usize = 0;
    for (ops) |op| {
        if (std.mem.indexOf(u8, cond, op)) |idx| {
            if (op_index == null or idx < op_index.?) {
                op_index = idx;
                op_len = op.len;
            }
        }
    }
    const idx = op_index orelse return true;
    const lhs = std.mem.trim(u8, cond[0..idx], " \t");
    const rhs = std.mem.trim(u8, cond[idx + op_len ..], " \t");
    const a = condValue(regs, lhs) orelse return true;
    const b = condValue(regs, rhs) orelse return true;
    const op = cond[idx .. idx + op_len];

    if (std.mem.eql(u8, op, "==")) return a == b;
    if (std.mem.eql(u8, op, "!=")) return a != b;
    if (std.mem.eql(u8, op, "<=")) return a <= b;
    if (std.mem.eql(u8, op, ">=")) return a >= b;
    if (std.mem.eql(u8, op, "<")) return a < b;
    if (std.mem.eql(u8, op, ">")) return a > b;
    return true;
}

fn condValue(regs: Registers, text_in: []const u8) ?u64 {
    const text = if (text_in.len > 0 and text_in[0] == '$') text_in[1..] else text_in;
    if (text.len == 0) return null;

    if (regValueByName(regs, text)) |v| return v;

    if (std.mem.startsWith(u8, text, "0x") or std.mem.startsWith(u8, text, "0X")) {
        return std.fmt.parseInt(u64, text[2..], 16) catch null;
    }
    return std.fmt.parseInt(u64, text, 10) catch null;
}

fn regValueByName(regs: Registers, name: []const u8) ?u64 {
    if (std.mem.eql(u8, name, "rax")) return regs.rax;
    if (std.mem.eql(u8, name, "rbx")) return regs.rbx;
    if (std.mem.eql(u8, name, "rcx")) return regs.rcx;
    if (std.mem.eql(u8, name, "rdx")) return regs.rdx;
    if (std.mem.eql(u8, name, "rsi")) return regs.rsi;
    if (std.mem.eql(u8, name, "rdi")) return regs.rdi;
    if (std.mem.eql(u8, name, "rbp")) return regs.rbp;
    if (std.mem.eql(u8, name, "rsp")) return regs.rsp;
    if (std.mem.eql(u8, name, "rip")) return regs.rip;
    if (std.mem.eql(u8, name, "r8")) return regs.r8;
    if (std.mem.eql(u8, name, "r9")) return regs.r9;
    if (std.mem.eql(u8, name, "r10")) return regs.r10;
    if (std.mem.eql(u8, name, "r11")) return regs.r11;
    if (std.mem.eql(u8, name, "r12")) return regs.r12;
    if (std.mem.eql(u8, name, "r13")) return regs.r13;
    if (std.mem.eql(u8, name, "r14")) return regs.r14;
    if (std.mem.eql(u8, name, "r15")) return regs.r15;
    if (std.mem.eql(u8, name, "eflags") or std.mem.eql(u8, name, "rflags")) return regs.eflags;
    return null;
}

fn align4(n: u32) usize {
    return @intCast((n + 3) & ~@as(u32, 3));
}

fn cu16(data: []const u8, off: usize) ?u16 {
    if (off + 2 > data.len) return null;
    return std.mem.readInt(u16, data[off..][0..2], .little);
}

fn cu32(data: []const u8, off: usize) ?u32 {
    if (off + 4 > data.len) return null;
    return std.mem.readInt(u32, data[off..][0..4], .little);
}

fn cu64(data: []const u8, off: usize) ?u64 {
    if (off + 8 > data.len) return null;
    return std.mem.readInt(u64, data[off..][0..8], .little);
}

fn coreAppendFmt(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) !void {
    var tmp: [512]u8 = undefined;
    const out = std.fmt.bufPrint(&tmp, fmt, args) catch return error.NameTooLong;
    try buf.appendSlice(allocator, out);
}

fn listTasks(allocator: std.mem.Allocator, pid: linux.pid_t) ![]linux.pid_t {
    var path_buf: [64]u8 = @splat(0);
    const path = std.fmt.bufPrint(path_buf[0..63], "/proc/{d}/task", .{pid}) catch return Error.UnknownProcess;
    path_buf[path.len] = 0;
    const z: [*:0]const u8 = @ptrCast(&path_buf);

    const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return Error.UnknownProcess;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var list = std.ArrayList(linux.pid_t).empty;
    errdefer list.deinit(allocator);

    var buf: [4096]u8 = undefined;
    while (true) {
        const n = linux.getdents64(fd, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
            const name_off = off + @offsetOf(linux.dirent64, "name");
            const name_ptr: [*:0]const u8 = @ptrCast(&buf[name_off]);
            const name = std.mem.span(name_ptr);
            if (name.len > 0 and std.ascii.isDigit(name[0])) {
                const tid = std.fmt.parseInt(linux.pid_t, name, 10) catch 0;
                if (tid > 0) try list.append(allocator, tid);
            }
            if (d.reclen == 0) break;
            off += d.reclen;
        }
    }

    return list.toOwnedSlice(allocator);
}

test "register struct size" {
    try std.testing.expectEqual(@as(usize, 27 * 8), @sizeOf(Registers));
}

test "debugger declarations" {
    std.testing.refAllDecls(Debugger);
}
