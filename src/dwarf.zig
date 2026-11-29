const std = @import("std");
const elfmod = @import("elf.zig");

pub const Location = struct {
    path: []const u8,
    line: u32,
    column: u16,
};

const Row = struct {
    addr: u64,
    file: u64,
    line: u32,
    column: u16,
    is_stmt: bool,
    end_seq: bool,
};

const FileEntry = struct {
    path: []u8,
};

const DirEntry = struct {
    path: []const u8,
};

const FileNameEntry = struct {
    path: []const u8,
    dir: u64,
};

pub const LineTable = struct {
    allocator: std.mem.Allocator,
    rows: []Row,
    files: []FileEntry,

    pub fn deinit(self: *LineTable) void {
        for (self.files) |f| self.allocator.free(f.path);
        self.allocator.free(self.files);
        self.allocator.free(self.rows);
        self.* = undefined;
    }

    pub fn addressForLine(self: *LineTable, path_query: []const u8, line: u32) ?u64 {
        for (self.rows) |row| {
            if (row.end_seq or row.line != line or row.file >= self.files.len) continue;
            if (pathMatches(self.files[row.file].path, path_query)) return row.addr;
        }
        return null;
    }

    pub fn nextLineAddress(self: *LineTable, addr: u64) ?u64 {
        if (self.rows.len == 0) return null;
        var lo: usize = 0;
        var hi: usize = self.rows.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.rows[mid].addr <= addr) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo == 0) return null;
        const cur = self.rows[lo - 1];
        if (cur.end_seq) return null;

        var i = lo;
        while (i < self.rows.len) : (i += 1) {
            const row = self.rows[i];
            if (row.end_seq) return null;
            if (row.file != cur.file or row.line != cur.line) return row.addr;
        }
        return null;
    }

    pub fn lookup(self: *LineTable, addr: u64) ?Location {
        if (self.rows.len == 0) return null;
        var lo: usize = 0;
        var hi: usize = self.rows.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.rows[mid].addr <= addr) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo == 0) return null;
        const row = self.rows[lo - 1];
        if (row.end_seq) return null;
        if (row.file >= self.files.len) return null;
        return .{
            .path = self.files[row.file].path,
            .line = row.line,
            .column = row.column,
        };
    }
};

const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    fn read8(self: *Reader) !u8 {
        if (self.pos + 1 > self.data.len) return error.Truncated;
        const v = self.data[self.pos];
        self.pos += 1;
        return v;
    }

    fn read16(self: *Reader) !u16 {
        if (self.pos + 2 > self.data.len) return error.Truncated;
        const v = std.mem.readInt(u16, self.data[self.pos..][0..2], .little);
        self.pos += 2;
        return v;
    }

    fn read32(self: *Reader) !u32 {
        if (self.pos + 4 > self.data.len) return error.Truncated;
        const v = std.mem.readInt(u32, self.data[self.pos..][0..4], .little);
        self.pos += 4;
        return v;
    }

    fn read64(self: *Reader) !u64 {
        if (self.pos + 8 > self.data.len) return error.Truncated;
        const v = std.mem.readInt(u64, self.data[self.pos..][0..8], .little);
        self.pos += 8;
        return v;
    }

    fn uleb(self: *Reader) !u64 {
        var result: u64 = 0;
        var shift: u6 = 0;
        while (self.pos < self.data.len) {
            const b = self.data[self.pos];
            self.pos += 1;
            result |= @as(u64, b & 0x7F) << shift;
            if ((b & 0x80) == 0) return result;
            if (shift >= 63) return error.BadData;
            shift += 7;
        }
        return error.Truncated;
    }

    fn sleb(self: *Reader) !i64 {
        var result: i64 = 0;
        var shift: u6 = 0;
        var b: u8 = 0;
        while (self.pos < self.data.len) {
            b = self.data[self.pos];
            self.pos += 1;
            result |= @as(i64, @intCast(b & 0x7F)) << shift;
            shift += 7;
            if ((b & 0x80) == 0) break;
            if (shift >= 63) return error.BadData;
        } else {
            return error.Truncated;
        }
        if (shift < 64 and (b & 0x40) != 0) result |= @as(i64, -1) << shift;
        return result;
    }

    fn cstr(self: *Reader) ![]const u8 {
        const start = self.pos;
        while (self.pos < self.data.len and self.data[self.pos] != 0) self.pos += 1;
        if (self.pos >= self.data.len) return error.Truncated;
        const s = self.data[start..self.pos];
        self.pos += 1;
        return s;
    }

    fn bytes(self: *Reader, n: usize) ![]const u8 {
        if (self.pos + n > self.data.len) return error.Truncated;
        const s = self.data[self.pos .. self.pos + n];
        self.pos += n;
        return s;
    }
};

pub fn parse(allocator: std.mem.Allocator, elf: elfmod.Elf) !?LineTable {
    const line_sec = elf.findSection(".debug_line") orelse return null;
    const data = elf.sectionData(line_sec) orelse return null;
    if (data.len == 0) return null;

    const line_str = if (elf.findSection(".debug_line_str")) |s| elf.sectionData(s) else null;
    const debug_str = if (elf.findSection(".debug_str")) |s| elf.sectionData(s) else null;

    var rows = std.ArrayList(Row).empty;
    errdefer rows.deinit(allocator);
    var files = std.ArrayList(FileEntry).empty;
    errdefer {
        for (files.items) |f| allocator.free(f.path);
        files.deinit(allocator);
    }

    var r = Reader{ .data = data };
    while (r.pos + 4 <= data.len) {
        const unit_start = r.pos;
        const length32 = try r.read32();
        if (length32 == 0) break;

        var length: u64 = length32;
        if (length32 == 0xFFFFFFFF) length = try r.read64();
        const unit_end = r.pos + length;
        if (unit_end > data.len or unit_end < r.pos) break;

        parseUnit(allocator, &r, unit_end, line_str, debug_str, &rows, &files) catch {
            r.pos = unit_end;
            if (unit_end <= unit_start) break;
            continue;
        };

        r.pos = unit_end;
    }

    if (rows.items.len == 0) {
        rows.deinit(allocator);
        for (files.items) |f| allocator.free(f.path);
        files.deinit(allocator);
        return null;
    }

    std.mem.sort(Row, rows.items, {}, rowLessThan);
    const owned_rows = try rows.toOwnedSlice(allocator);
    errdefer allocator.free(owned_rows);
    const owned_files = try files.toOwnedSlice(allocator);

    return .{
        .allocator = allocator,
        .rows = owned_rows,
        .files = owned_files,
    };
}

fn pathMatches(full: []const u8, query: []const u8) bool {
    if (query.len == 0) return false;
    if (std.mem.eql(u8, full, query)) return true;
    if (std.mem.endsWith(u8, full, query)) {
        if (full.len == query.len) return true;
        const ch = full[full.len - query.len - 1];
        if (ch == '/' or query[0] == '/') return true;
    }
    const base = std.fs.path.basename(full);
    return std.mem.eql(u8, base, query);
}

fn rowLessThan(_: void, a: Row, b: Row) bool {
    if (a.addr != b.addr) return a.addr < b.addr;
    if (a.end_seq != b.end_seq) return a.end_seq;
    return a.line < b.line;
}

fn parseUnit(
    allocator: std.mem.Allocator,
    r: *Reader,
    unit_end: usize,
    line_str: ?[]const u8,
    debug_str: ?[]const u8,
    rows: *std.ArrayList(Row),
    files: *std.ArrayList(FileEntry),
) !void {
    const version = try r.read16();
    if (version < 2 or version > 5) return error.Unsupported;

    var address_size: u8 = 8;
    if (version >= 5) {
        address_size = try r.read8();
        _ = try r.read8();
    }

    const header_length = try r.read32();
    const header_start = r.pos;
    const program_start = header_start + header_length;
    if (program_start > unit_end or program_start < header_start) return error.Truncated;

    const min_inst_len = try r.read8();
    const max_ops: u8 = if (version >= 4) try r.read8() else 1;
    const default_is_stmt = try r.read8();
    const line_base: i8 = @bitCast(try r.read8());
    const line_range = try r.read8();
    const opcode_base = try r.read8();

    var std_opcode_lengths: [256]u8 = @splat(0);
    var i: usize = 1;
    while (i < opcode_base) : (i += 1) {
        std_opcode_lengths[i] = try r.read8();
    }

    var dirs = std.ArrayList(DirEntry).empty;
    defer dirs.deinit(allocator);
    var file_entries = std.ArrayList(FileNameEntry).empty;
    defer file_entries.deinit(allocator);

    if (version >= 5) {
        try parseTablesV5(allocator, r, line_str, debug_str, &dirs, &file_entries);
    } else {
        while (true) {
            const dir = try r.cstr();
            if (dir.len == 0) break;
            try dirs.append(allocator, .{ .path = dir });
        }
        while (true) {
            const name = try r.cstr();
            if (name.len == 0) break;
            const dir = try r.uleb();
            _ = try r.uleb();
            _ = try r.uleb();
            try file_entries.append(allocator, .{ .path = name, .dir = dir });
        }
    }

    const file_base = files.items.len;
    for (file_entries.items) |fe| {
        var path_buf = std.ArrayList(u8).empty;
        errdefer path_buf.deinit(allocator);

        if (fe.path.len > 0 and fe.path[0] == '/') {
            try path_buf.appendSlice(allocator, fe.path);
        } else {
            var dir_index: ?usize = null;
            if (version >= 5) {
                if (fe.dir < dirs.items.len) dir_index = @intCast(fe.dir);
            } else if (fe.dir > 0) {
                const idx = fe.dir - 1;
                if (idx < dirs.items.len) dir_index = @intCast(idx);
            }

            if (dir_index) |di| {
                const d = dirs.items[di].path;
                if (d.len > 0) {
                    try path_buf.appendSlice(allocator, d);
                    if (path_buf.items[path_buf.items.len - 1] != '/') try path_buf.append(allocator, '/');
                }
            }
            try path_buf.appendSlice(allocator, fe.path);
        }

        const owned = try path_buf.toOwnedSlice(allocator);
        try files.append(allocator, .{ .path = owned });
    }

    r.pos = program_start;

    var address: u64 = 0;
    var op_index: u64 = 0;
    var file: u64 = 1;
    var line: i64 = 1;
    var column: u64 = 0;
    var is_stmt = default_is_stmt != 0;

    while (r.pos < unit_end) {
        const op = try r.read8();
        if (op >= opcode_base) {
            const adjusted = op - opcode_base;
            const adv = adjusted / line_range;
            line += line_base + @as(i64, @intCast(adjusted % line_range));
            address = advanceAddress(address, op_index, adv, min_inst_len, max_ops);
            op_index = 0;
            try emit(allocator, rows, version, file_base, file, address, line, column, is_stmt, false);
            continue;
        }

        switch (op) {
            0 => {
                const len = try r.uleb();
                const sub_end = r.pos + len;
                if (sub_end > unit_end) {
                    r.pos = unit_end;
                    break;
                }
                const sub = try r.read8();
                switch (sub) {
                    1 => {
                        try emit(allocator, rows, version, file_base, file, address, line, column, is_stmt, true);
                        address = 0;
                        op_index = 0;
                        file = 1;
                        line = 1;
                        column = 0;
                        is_stmt = default_is_stmt != 0;
                    },
                    2 => {
                        address = try readAddr(r, address_size);
                        op_index = 0;
                    },
                    3 => {
                        _ = try r.cstr();
                        _ = try r.uleb();
                        _ = try r.uleb();
                        _ = try r.uleb();
                    },
                    4 => {
                        _ = try r.uleb();
                    },
                    else => {},
                }
                r.pos = sub_end;
            },
            1 => {
                try emit(allocator, rows, version, file_base, file, address, line, column, is_stmt, false);
            },
            2 => {
                const adv = try r.uleb();
                address = advanceAddress(address, op_index, adv, min_inst_len, max_ops);
                op_index = 0;
            },
            3 => {
                line += try r.sleb();
            },
            4 => {
                file = try r.uleb();
            },
            5 => {
                column = try r.uleb();
            },
            6 => {
                is_stmt = !is_stmt;
            },
            7 => {},
            8 => {
                const adv = (255 - opcode_base) / line_range;
                address = advanceAddress(address, op_index, adv, min_inst_len, max_ops);
                op_index = 0;
            },
            9 => {
                const v = try r.read16();
                address +%= v;
                op_index = 0;
            },
            10 => {},
            11 => {},
            12 => {
                _ = try r.uleb();
            },
            else => {
                var n: usize = 1;
                if (op < std_opcode_lengths.len) n = std_opcode_lengths[op];
                var k: usize = 0;
                while (k < n) : (k += 1) _ = try r.uleb();
            },
        }
    }
}

fn advanceAddress(address: u64, op_index: u64, adv: u64, min_inst_len: u8, max_ops: u8) u64 {
    const ops: u64 = if (max_ops == 0) 1 else max_ops;
    const total = op_index + adv;
    return address +% (@as(u64, min_inst_len) * (total / ops));
}

fn emit(
    allocator: std.mem.Allocator,
    rows: *std.ArrayList(Row),
    version: u16,
    file_base: usize,
    file: u64,
    address: u64,
    line: i64,
    column: u64,
    is_stmt: bool,
    end_seq: bool,
) !void {
    const mapped: u64 = if (version >= 5) file else if (file > 0) file - 1 else 0;
    const row_file: u64 = @as(u64, @intCast(file_base)) + mapped;
    const line_u: u32 = if (line < 0) 0 else @intCast(line);
    const col_u: u16 = if (column > 65535) 65535 else @intCast(column);
    try rows.append(allocator, .{
        .addr = address,
        .file = row_file,
        .line = line_u,
        .column = col_u,
        .is_stmt = is_stmt,
        .end_seq = end_seq,
    });
}

fn parseTablesV5(
    allocator: std.mem.Allocator,
    r: *Reader,
    line_str: ?[]const u8,
    debug_str: ?[]const u8,
    dirs: *std.ArrayList(DirEntry),
    files: *std.ArrayList(FileNameEntry),
) !void {
    const DirFormat = struct { content: u64, form: u64 };
    var dir_formats: [32]DirFormat = undefined;
    const dir_fmt_count = try r.read8();
    if (dir_fmt_count > dir_formats.len) return error.Unsupported;
    var i: usize = 0;
    while (i < dir_fmt_count) : (i += 1) {
        dir_formats[i] = .{ .content = try r.uleb(), .form = try r.uleb() };
    }
    const dir_count = try r.uleb();
    var d: usize = 0;
    while (d < dir_count) : (d += 1) {
        var path: []const u8 = "";
        i = 0;
        while (i < dir_fmt_count) : (i += 1) {
            const fmt = dir_formats[i];
            const s = try readFormString(r, fmt.form, line_str, debug_str);
            if (fmt.content == 1) path = s orelse "";
        }
        try dirs.append(allocator, .{ .path = path });
    }

    const FileFormat = struct { content: u64, form: u64 };
    var file_formats: [32]FileFormat = undefined;
    const file_fmt_count = try r.read8();
    if (file_fmt_count > file_formats.len) return error.Unsupported;
    i = 0;
    while (i < file_fmt_count) : (i += 1) {
        file_formats[i] = .{ .content = try r.uleb(), .form = try r.uleb() };
    }
    const file_count = try r.uleb();
    var f: usize = 0;
    while (f < file_count) : (f += 1) {
        var path: []const u8 = "";
        var dir_index: u64 = 0;
        i = 0;
        while (i < file_fmt_count) : (i += 1) {
            const fmt = file_formats[i];
            if (fmt.content == 1) {
                path = (try readFormString(r, fmt.form, line_str, debug_str)) orelse "";
            } else if (fmt.content == 2) {
                dir_index = (try readFormUint(r, fmt.form)) orelse 0;
            } else {
                _ = try readFormString(r, fmt.form, line_str, debug_str);
            }
        }
        try files.append(allocator, .{ .path = path, .dir = dir_index });
    }
}

fn readFormString(r: *Reader, form: u64, line_str: ?[]const u8, debug_str: ?[]const u8) !?[]const u8 {
    return switch (form) {
        0x08 => try r.cstr(),
        0x1f => blk: {
            const off = try r.read32();
            if (line_str) |s| {
                if (off < s.len) break :blk cstrAt(s, off);
            }
            break :blk null;
        },
        0x0e => blk: {
            const off = try r.read32();
            if (debug_str) |s| {
                if (off < s.len) break :blk cstrAt(s, off);
            }
            break :blk null;
        },
        else => blk: {
            _ = try readFormUint(r, form);
            break :blk null;
        },
    };
}

fn readFormUint(r: *Reader, form: u64) !?u64 {
    return switch (form) {
        0x0b => try r.read8(),
        0x05 => try r.read16(),
        0x06 => try r.read32(),
        0x07 => try r.read64(),
        0x0f => try r.uleb(),
        0x0d => @bitCast(try r.sleb()),
        0x09 => blk: {
            const len = try r.uleb();
            _ = try r.bytes(@intCast(len));
            break :blk null;
        },
        0x1a, 0x1b, 0x21 => try r.uleb(),
        0x1c, 0x1d => try r.read32(),
        0x1e => blk: {
            _ = try r.read16();
            break :blk null;
        },
        0x20 => blk: {
            _ = try r.read64();
            break :blk null;
        },
        else => null,
    };
}

fn readAddr(r: *Reader, size: u8) !u64 {
    return switch (size) {
        4 => try r.read32(),
        8 => try r.read64(),
        else => error.Unsupported,
    };
}

fn cstrAt(data: []const u8, off: u64) []const u8 {
    const start: usize = @intCast(off);
    if (start >= data.len) return "";
    const rest = data[start..];
    const end = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
    return rest[0..end];
}

test "line table declarations" {
    std.testing.refAllDecls(@This());
}
