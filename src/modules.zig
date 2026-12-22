const std = @import("std");
const linux = std.os.linux;
const elfmod = @import("elf.zig");
const debugger = @import("debugger.zig");
const dwarf = @import("dwarf.zig");

pub const MapRange = struct {
    start: u64,
    end: u64,
    offset: u64,
    perms: u8,
    path: []const u8,
};

pub const Range = struct {
    start: u64,
    end: u64,
    offset: u64,
    perms: u8,
    file: usize,
};

pub const Loaded = struct {
    path: []u8,
    base: u64,
    data: ?[]u8,
    elf: ?elfmod.Elf,
    lines: ?dwarf.LineTable = null,
    lines_tried: bool = false,
};

pub const PerfSymbol = struct {
    start: u64,
    size: u64,
    name: []const u8,
};

pub const Hit = struct {
    name: []const u8,
    offset: u64,
    module: []const u8,
    start: u64,
};

pub const Modules = struct {
    allocator: std.mem.Allocator,
    files: std.ArrayList(Loaded) = .empty,
    ranges: std.ArrayList(Range) = .empty,
    all_ranges: std.ArrayList(MapRange) = .empty,
    maps_data: []u8 = &.{},
    perf_symbols: std.ArrayList(PerfSymbol) = .empty,
    perf_data: []u8 = &.{},
    java_data: []u8 = &.{},
    perf_loaded: bool = false,

    pub fn init(allocator: std.mem.Allocator) Modules {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Modules) void {
        for (self.files.items) |*f| {
            if (f.lines) |*lt| lt.deinit();
            if (f.elf) |*e| e.deinit(self.allocator);
            if (f.data) |d| self.allocator.free(d);
            self.allocator.free(f.path);
        }
        self.files.deinit(self.allocator);
        self.ranges.deinit(self.allocator);
        self.all_ranges.deinit(self.allocator);
        if (self.maps_data.len > 0) self.allocator.free(self.maps_data);
        self.perf_symbols.deinit(self.allocator);
        if (self.perf_data.len > 0) self.allocator.free(self.perf_data);
        if (self.java_data.len > 0) self.allocator.free(self.java_data);
        self.* = undefined;
    }

    pub fn refresh(self: *Modules, pid: i32) !void {
        self.clear();
        try self.loadMaps(pid);
        self.loadPerf(pid);
    }

    pub fn refreshFromMapsText(self: *Modules, maps_text: []const u8, pid: i32) !void {
        self.clear();
        const copy = try self.allocator.dupe(u8, maps_text);
        self.maps_data = copy;
        try self.parseMaps(self.maps_data);
        self.loadPerf(pid);
    }

    pub fn refreshPerf(self: *Modules, pid: i32) void {
        self.loadPerf(pid);
    }

    fn clear(self: *Modules) void {
        for (self.files.items) |*f| {
            if (f.lines) |*lt| lt.deinit();
            if (f.elf) |*e| e.deinit(self.allocator);
            if (f.data) |d| self.allocator.free(d);
            self.allocator.free(f.path);
        }
        self.files.clearRetainingCapacity();
        self.ranges.clearRetainingCapacity();
        self.all_ranges.clearRetainingCapacity();
        if (self.maps_data.len > 0) {
            self.allocator.free(self.maps_data);
            self.maps_data = &.{};
        }
        self.perf_symbols.clearRetainingCapacity();
        if (self.perf_data.len > 0) {
            self.allocator.free(self.perf_data);
            self.perf_data = &.{};
        }
        if (self.java_data.len > 0) {
            self.allocator.free(self.java_data);
            self.java_data = &.{};
        }
        self.perf_loaded = false;
    }

    fn loadMaps(self: *Modules, pid: i32) !void {
        var path_buf: [64]u8 = @splat(0);
        const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/maps", .{pid}) catch return error.NameTooLong;
        const maps = try debugger.Debugger.readFileAlloc(self.allocator, path, 32 * 1024 * 1024);
        self.maps_data = maps;
        try self.parseMaps(self.maps_data);
    }

    fn parseMaps(self: *Modules, maps_slice: []const u8) !void {
        var lines = std.mem.splitScalar(u8, maps_slice, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            var fields = std.mem.tokenizeAny(u8, line, " \t");
            const range = fields.next() orelse continue;
            const perms_s = fields.next() orelse continue;
            const offset_s = fields.next() orelse continue;
            _ = fields.next() orelse continue;
            _ = fields.next() orelse continue;
            var pathname = std.mem.trim(u8, fields.rest(), " \t");
            if (std.mem.endsWith(u8, pathname, " (deleted)")) {
                pathname = std.mem.trimEnd(u8, pathname[0 .. pathname.len - " (deleted)".len], " \t");
            }

            const dash = std.mem.indexOfScalar(u8, range, '-') orelse continue;
            const start = std.fmt.parseInt(u64, range[0..dash], 16) catch continue;
            const end = std.fmt.parseInt(u64, range[dash + 1 ..], 16) catch continue;
            const offset = std.fmt.parseInt(u64, offset_s, 16) catch continue;

            var perms: u8 = 0;
            if (perms_s.len >= 3) {
                if (perms_s[0] == 'r') perms |= 1;
                if (perms_s[1] == 'w') perms |= 2;
                if (perms_s[2] == 'x') perms |= 4;
            }

            try self.all_ranges.append(self.allocator, .{
                .start = start,
                .end = end,
                .offset = offset,
                .perms = perms,
                .path = pathname,
            });

            if (pathname.len == 0 or pathname[0] != '/') continue;

            const file_index = self.findOrLoadFile(pathname, start - offset) catch continue;
            try self.ranges.append(self.allocator, .{
                .start = start,
                .end = end,
                .offset = offset,
                .perms = perms,
                .file = file_index,
            });
        }
    }

    fn findOrLoadFile(self: *Modules, path: []const u8, base: u64) !usize {
        for (self.files.items, 0..) |f, i| {
            if (std.mem.eql(u8, f.path, path)) return i;
        }

        const path_copy = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(path_copy);

        const data = debugger.Debugger.readFileAlloc(self.allocator, path, 512 * 1024 * 1024) catch {
            try self.files.append(self.allocator, .{
                .path = path_copy,
                .base = base,
                .data = null,
                .elf = null,
            });
            return self.files.items.len - 1;
        };
        errdefer self.allocator.free(data);

        const parsed = elfmod.Elf.init(self.allocator, data) catch {
            self.allocator.free(data);
            try self.files.append(self.allocator, .{
                .path = path_copy,
                .base = base,
                .data = null,
                .elf = null,
            });
            return self.files.items.len - 1;
        };

        try self.files.append(self.allocator, .{
            .path = path_copy,
            .base = base,
            .data = data,
            .elf = parsed,
        });
        return self.files.items.len - 1;
    }

    fn loadPerf(self: *Modules, pid: i32) void {
        self.perf_symbols.clearRetainingCapacity();
        if (self.perf_data.len > 0) {
            self.allocator.free(self.perf_data);
            self.perf_data = &.{};
        }
        if (self.java_data.len > 0) {
            self.allocator.free(self.java_data);
            self.java_data = &.{};
        }

        var path_buf: [64]u8 = @splat(0);
        if (std.fmt.bufPrint(&path_buf, "/tmp/perf-{d}.map", .{pid})) |path| {
            self.readPerfFile(path, &self.perf_data);
        } else |_| {}
        if (std.fmt.bufPrint(&path_buf, "/tmp/rebug-java-{d}.map", .{pid})) |path| {
            self.readPerfFile(path, &self.java_data);
        } else |_| {}
        self.perf_loaded = self.perf_symbols.items.len > 0;
    }

    fn readPerfFile(self: *Modules, path: []const u8, data_out: *[]u8) void {
        const data = debugger.Debugger.readFileAlloc(self.allocator, path, 64 * 1024 * 1024) catch return;
        data_out.* = data;
        parsePerf(self.allocator, data, &self.perf_symbols) catch {};
    }

    pub fn lookupName(self: *Modules, addr: u64) ?Hit {
        if (self.lookupPerfName(addr)) |hit| return hit;
        for (self.ranges.items) |r| {
            if (addr < r.start or addr >= r.end) continue;
            const f = &self.files.items[r.file];
            const elf = if (f.elf) |*e| e else continue;
            const rel = addr - f.base;
            const sym = elf.lookupName(rel) orelse continue;
            return .{
                .name = sym.name,
                .offset = rel - sym.value,
                .module = f.path,
                .start = f.base + sym.value,
            };
        }
        return null;
    }

    fn lookupPerfName(self: *Modules, addr: u64) ?Hit {
        if (self.perf_symbols.items.len == 0) return null;
        var lo: usize = 0;
        var hi: usize = self.perf_symbols.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.perf_symbols.items[mid].start <= addr) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo == 0) return null;
        const sym = self.perf_symbols.items[lo - 1];
        if (sym.size != 0 and addr >= sym.start + sym.size) return null;
        return .{
            .name = sym.name,
            .offset = addr - sym.start,
            .module = "[jit]",
            .start = sym.start,
        };
    }

    pub fn lookupAddress(self: *Modules, name: []const u8) ?u64 {
        for (self.perf_symbols.items) |sym| {
            if (std.mem.eql(u8, sym.name, name)) return sym.start;
        }
        for (self.files.items) |f| {
            const elf = if (f.elf) |*e| e else continue;
            if (elf.lookupAddress(name)) |value| return f.base + value;
        }
        return null;
    }

    pub fn lookupAddressLoose(self: *Modules, name: []const u8) ?u64 {
        if (self.lookupAddress(name)) |addr| return addr;
        for (self.perf_symbols.items) |sym| {
            if (looseMatch(sym.name, name)) return sym.start;
        }
        for (self.files.items) |f| {
            const elf = if (f.elf) |*e| e else continue;
            for (elf.symbols) |sym| {
                if (looseMatch(sym.name, name)) return f.base + sym.value;
            }
        }
        return null;
    }

    pub fn fileForAddr(self: *Modules, addr: u64) ?*Loaded {
        for (self.ranges.items) |r| {
            if (addr < r.start or addr >= r.end) continue;
            return &self.files.items[r.file];
        }
        return null;
    }

    fn ensureLines(self: *Modules, f: *Loaded) void {
        if (!f.lines_tried) {
            f.lines_tried = true;
            if (f.elf) |e| f.lines = dwarf.parse(self.allocator, e) catch null;
        }
    }

    pub fn addressForLine(self: *Modules, path: []const u8, line: u32) ?u64 {
        for (self.files.items) |*f| {
            self.ensureLines(f);
            if (f.lines) |*lt| {
                if (lt.addressForLine(path, line)) |off| return f.base + off;
            }
        }
        return null;
    }

    pub fn nextLine(self: *Modules, addr: u64) ?u64 {
        const f = self.fileForAddr(addr) orelse return null;
        self.ensureLines(f);
        if (f.lines) |*lt| {
            if (lt.nextLineAddress(addr - f.base)) |off| return f.base + off;
        }
        return null;
    }

    pub fn location(self: *Modules, addr: u64) ?dwarf.Location {
        const f = self.fileForAddr(addr) orelse return null;
        self.ensureLines(f);
        if (f.lines) |*lt| return lt.lookup(addr - f.base);
        return null;
    }

    pub fn fileCount(self: *Modules) usize {
        return self.files.items.len;
    }
};

fn looseMatch(sym_name: []const u8, query: []const u8) bool {
    if (query.len == 0) return false;
    if (std.mem.indexOf(u8, sym_name, query) != null) return true;

    var pos: usize = 0;
    var it = std.mem.tokenizeAny(u8, query, ".:/;$<>()[]");
    var any = false;
    while (it.next()) |token| {
        any = true;
        const found = std.mem.indexOfPos(u8, sym_name, pos, token) orelse return false;
        pos = found + token.len;
    }
    return any;
}

fn parsePerf(allocator: std.mem.Allocator, data: []const u8, out: *std.ArrayList(PerfSymbol)) !void {
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const sp1 = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
        const rest = line[sp1 + 1 ..];
        const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse continue;
        const start_s = line[0..sp1];
        const size_s = rest[0..sp2];
        const name = std.mem.trim(u8, rest[sp2 + 1 ..], " \t\r");
        if (name.len == 0) continue;
        const start = std.fmt.parseInt(u64, start_s, 16) catch continue;
        const size = std.fmt.parseInt(u64, size_s, 16) catch continue;
        try out.append(allocator, .{ .start = start, .size = size, .name = name });
    }
    std.mem.sort(PerfSymbol, out.items, {}, perfLessThan);
}

fn perfLessThan(_: void, a: PerfSymbol, b: PerfSymbol) bool {
    return a.start < b.start;
}

test "parse perf map" {
    const data = "7f00 10 Lfoo;bar()V\n7f10 20 jit_method\n";
    var list = std.ArrayList(PerfSymbol).empty;
    defer list.deinit(std.testing.allocator);
    try parsePerf(std.testing.allocator, data, &list);
    try std.testing.expectEqual(@as(usize, 2), list.items.len);
    try std.testing.expectEqual(@as(u64, 0x7f00), list.items[0].start);
    try std.testing.expectEqualStrings("Lfoo;bar()V", list.items[0].name);
    try std.testing.expectEqual(@as(u64, 0x7f10), list.items[1].start);
}

fn writeTempFile(path: []const u8, data: []const u8) !void {
    var buf: [128]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const z: [*:0]const u8 = @ptrCast(&buf);
    const rc = linux.openat(linux.AT.FDCWD, z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (linux.errno(rc) != .SUCCESS) return error.FileCreateFailed;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    _ = linux.write(fd, data.ptr, data.len);
}

test "loose match handles java symbols and dotted names" {
    try std.testing.expect(looseMatch("Ljava/lang/String;hashCode()I", "hashCode"));
    try std.testing.expect(looseMatch("LJSleep;work(I)J", "work"));
    try std.testing.expect(looseMatch("LJSleep;work(I)J", "JSleep.work"));
    try std.testing.expect(looseMatch("Lpkg/Class;method()V", "pkg.Class.method"));
    try std.testing.expect(!looseMatch("LJSleep;work(I)J", "sleep"));
}

test "load both perf and java maps" {
    const alloc = std.testing.allocator;
    const perf_path = "/tmp/perf-999991.map";
    const java_path = "/tmp/rebug-java-999991.map";
    try writeTempFile(perf_path, "1000 10 native_sym\n");
    try writeTempFile(java_path, "2000 20 LJSleep;work(I)J\n");
    defer _ = linux.unlink(@ptrCast(perf_path.ptr));
    defer _ = linux.unlink(@ptrCast(java_path.ptr));

    var mods = Modules.init(alloc);
    defer mods.deinit();
    mods.loadPerf(999991);
    try std.testing.expectEqual(@as(usize, 2), mods.perf_symbols.items.len);
    try std.testing.expectEqual(@as(?u64, 0x2000), mods.lookupAddressLoose("work"));
    try std.testing.expectEqual(@as(?u64, 0x1000), mods.lookupAddressLoose("native_sym"));
}

test "modules declarations" {
    std.testing.refAllDecls(Modules);
}
