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

pub const LocalKind = enum {
    signed_int,
    unsigned_int,
    float,
    pointer,
    other,
};

pub const LocalVar = struct {
    name: []const u8,
    type_name: []const u8,
    byte_size: u8,
    kind: LocalKind,
    loc: []const u8,
    is_param: bool,
};

pub const LocalsInfo = struct {
    allocator: std.mem.Allocator,
    vars: []LocalVar,
    frame_base: []const u8,

    pub fn deinit(self: *LocalsInfo) void {
        self.allocator.free(self.vars);
        self.* = undefined;
    }
};

const TypeKind = enum { unknown, base, pointer, struct_, array, typedef, qualifier, enum_, ref };
const TypeInfo = struct {
    kind: TypeKind,
    name: []const u8 = "",
    byte_size: u64 = 0,
    encoding: u64 = 0,
    type_ref: ?u64 = null,
};
const FormVal = struct {
    kind: enum { none, u, s, str, ref, block, flag, addr } = .none,
    u: u64 = 0,
    s: i64 = 0,
    str: []const u8 = "",
    ref: u64 = 0,
    block: []const u8 = &.{},
    flag: bool = false,
};
const AbbrevAttr = struct { attr: u64, form: u64, implicit: i64 = 0 };
const AbbrevEntry = struct { code: u64, tag: u64, children: bool, attr_start: usize, attr_len: usize };
const VarTemp = struct { name: []const u8, type_ref: ?u64, loc: []const u8, is_param: bool };

fn formNumeric(v: FormVal) ?u64 {
    return switch (v.kind) {
        .u => v.u,
        .addr => v.u,
        .ref => v.ref,
        .s => if (v.s >= 0) @intCast(v.s) else null,
        else => null,
    };
}

fn typeTagKind(tag: u64) TypeKind {
    return switch (tag) {
        0x24 => .base,
        0x0f, 0x10 => .pointer,
        0x13, 0x02, 0x17 => .struct_,
        0x01 => .array,
        0x16 => .typedef,
        0x26, 0x35, 0x37 => .qualifier,
        0x04, 0x08 => .enum_,
        else => .unknown,
    };
}

fn parseAbbrevTable(
    allocator: std.mem.Allocator,
    r: *Reader,
    entries: *std.ArrayList(AbbrevEntry),
    attrs: *std.ArrayList(AbbrevAttr),
) !void {
    while (true) {
        const code = try r.uleb();
        if (code == 0) break;
        const tag = try r.uleb();
        if (r.pos >= r.data.len) return error.Truncated;
        const children = r.data[r.pos] != 0;
        r.pos += 1;
        const start = attrs.items.len;
        while (true) {
            const attr = try r.uleb();
            const form = try r.uleb();
            if (attr == 0 and form == 0) break;
            var implicit: i64 = 0;
            if (form == 0x21) implicit = try r.sleb();
            try attrs.append(allocator, .{ .attr = attr, .form = form, .implicit = implicit });
        }
        try entries.append(allocator, .{
            .code = code,
            .tag = tag,
            .children = children,
            .attr_start = start,
            .attr_len = attrs.items.len - start,
        });
    }
}

fn findAbbrev(entries: []const AbbrevEntry, code: u64) ?AbbrevEntry {
    for (entries) |e| {
        if (e.code == code) return e;
    }
    return null;
}

fn readForm(
    r: *Reader,
    form: u64,
    implicit: i64,
    addr_size: u8,
    offset_size: u8,
    unit_start: usize,
    str_data: ?[]const u8,
    line_str: ?[]const u8,
) !FormVal {
    switch (form) {
        0x01 => return .{ .kind = .addr, .u = try readAddrSize(r, addr_size) },
        0x03 => {
            const len = try r.read16();
            return .{ .kind = .block, .block = try r.bytes(len) };
        },
        0x04 => {
            const len = try r.read32();
            return .{ .kind = .block, .block = try r.bytes(len) };
        },
        0x05 => return .{ .kind = .u, .u = try r.read16() },
        0x06 => return .{ .kind = .u, .u = try r.read32() },
        0x07 => return .{ .kind = .u, .u = try r.read64() },
        0x08 => return .{ .kind = .str, .str = try r.cstr() },
        0x09 => {
            const len = try r.uleb();
            return .{ .kind = .block, .block = try r.bytes(@intCast(len)) };
        },
        0x0a => {
            const len = try r.read8();
            return .{ .kind = .block, .block = try r.bytes(len) };
        },
        0x0b => return .{ .kind = .u, .u = try r.read8() },
        0x0c => return .{ .kind = .flag, .flag = (try r.read8()) != 0 },
        0x0d => return .{ .kind = .s, .s = try r.sleb() },
        0x0e => {
            const off = try readOffSize(r, offset_size);
            var s: []const u8 = "";
            if (str_data) |sd| {
                if (off < sd.len) s = cstrAt(sd, off);
            }
            return .{ .kind = .str, .str = s };
        },
        0x0f => return .{ .kind = .u, .u = try r.uleb() },
        0x10 => return .{ .kind = .ref, .ref = try readOffSize(r, offset_size) },
        0x11 => return .{ .kind = .ref, .ref = unit_start + @as(usize, @intCast(try r.read8())) },
        0x12 => return .{ .kind = .ref, .ref = unit_start + @as(usize, @intCast(try r.read16())) },
        0x13 => return .{ .kind = .ref, .ref = unit_start + @as(usize, @intCast(try r.read32())) },
        0x14 => return .{ .kind = .ref, .ref = unit_start + @as(usize, @intCast(try r.read64())) },
        0x15 => return .{ .kind = .ref, .ref = unit_start + @as(usize, @intCast(try r.uleb())) },
        0x16 => {
            const real_form = try r.uleb();
            return try readForm(r, real_form, 0, addr_size, offset_size, unit_start, str_data, line_str);
        },
        0x17 => return .{ .kind = .u, .u = try readOffSize(r, offset_size) },
        0x18 => {
            const len = try r.uleb();
            return .{ .kind = .block, .block = try r.bytes(@intCast(len)) };
        },
        0x19 => return .{ .kind = .flag, .flag = true },
        0x1a => {
            _ = try r.uleb();
            return .{};
        },
        0x1b => return .{ .kind = .u, .u = try r.uleb() },
        0x1c, 0x1d => {
            _ = try r.read32();
            return .{};
        },
        0x1e => return .{ .kind = .block, .block = try r.bytes(16) },
        0x1f => {
            const off = try readOffSize(r, offset_size);
            var s: []const u8 = "";
            if (line_str) |sd| {
                if (off < sd.len) s = cstrAt(sd, off);
            }
            return .{ .kind = .str, .str = s };
        },
        0x20 => {
            _ = try r.read64();
            return .{};
        },
        0x21 => return .{ .kind = .s, .s = implicit },
        else => return error.UnsupportedForm,
    }
}

fn readAddrSize(r: *Reader, size: u8) !u64 {
    return switch (size) {
        4 => try r.read32(),
        8 => try r.read64(),
        else => error.Unsupported,
    };
}

fn readOffSize(r: *Reader, size: u8) !u64 {
    return switch (size) {
        4 => try r.read32(),
        8 => try r.read64(),
        else => error.Unsupported,
    };
}

fn resolveType(types: *const std.AutoHashMap(u64, TypeInfo), start_ref: u64) ?TypeInfo {
    var ref = start_ref;
    var depth: usize = 0;
    while (depth < 12) : (depth += 1) {
        const ti = types.get(ref) orelse return null;
        switch (ti.kind) {
            .typedef, .qualifier => {
                if (ti.type_ref) |next| {
                    if (next == ref) return ti;
                    ref = next;
                    continue;
                }
                return ti;
            },
            else => return ti,
        }
    }
    return null;
}

fn classifyType(ti: TypeInfo) LocalKind {
    return switch (ti.kind) {
        .pointer, .ref => .pointer,
        .base => switch (ti.encoding) {
            0x03, 0x04 => .float,
            0x05, 0x06 => .signed_int,
            else => .unsigned_int,
        },
        else => .other,
    };
}

pub fn parseLocals(allocator: std.mem.Allocator, elf: elfmod.Elf, pc_rel: u64) !?LocalsInfo {
    const info_sec = elf.findSection(".debug_info") orelse return null;
    const info = elf.sectionData(info_sec) orelse return null;
    const ab_sec = elf.findSection(".debug_abbrev") orelse return null;
    const ab = elf.sectionData(ab_sec) orelse return null;
    const str_data = if (elf.findSection(".debug_str")) |s| elf.sectionData(s) else null;
    const line_str = if (elf.findSection(".debug_line_str")) |s| elf.sectionData(s) else null;

    var types = std.AutoHashMap(u64, TypeInfo).init(allocator);
    defer types.deinit();

    var vars = std.ArrayList(VarTemp).empty;
    defer vars.deinit(allocator);

    var found = false;
    var frame_base: []const u8 = "";

    var r = Reader{ .data = info };
    while (r.pos + 4 <= info.len) {
        const unit_start = r.pos;
        const length32 = r.read32() catch break;
        if (length32 == 0) break;
        var length: u64 = length32;
        var offset_size: u8 = 4;
        if (length32 == 0xFFFFFFFF) {
            length = r.read64() catch break;
            offset_size = 8;
        }
        const unit_end = r.pos + length;
        if (unit_end > info.len or unit_end < r.pos) break;

        const version = r.read16() catch break;
        var addr_size: u8 = 8;
        var abbrev_off: u64 = 0;
        if (version >= 5) {
            _ = r.read8() catch break;
            addr_size = r.read8() catch break;
            abbrev_off = if (offset_size == 8) (r.read64() catch break) else (r.read32() catch break);
        } else {
            abbrev_off = if (offset_size == 8) (r.read64() catch break) else (r.read32() catch break);
            addr_size = r.read8() catch break;
        }
        if (abbrev_off >= ab.len) {
            r.pos = unit_end;
            continue;
        }

        var ab_r = Reader{ .data = ab, .pos = @intCast(abbrev_off) };
        var ab_entries = std.ArrayList(AbbrevEntry).empty;
        defer ab_entries.deinit(allocator);
        var ab_attrs = std.ArrayList(AbbrevAttr).empty;
        defer ab_attrs.deinit(allocator);
        parseAbbrevTable(allocator, &ab_r, &ab_entries, &ab_attrs) catch {
            r.pos = unit_end;
            continue;
        };

        var depth: usize = 0;
        var in_target = false;
        var target_depth: usize = 0;
        while (r.pos < unit_end) {
            const die_off = r.pos;
            const code = r.uleb() catch break;
            if (code == 0) {
                if (depth > 0) depth -= 1;
                if (in_target and depth <= target_depth) in_target = false;
                continue;
            }
            const abe = findAbbrev(ab_entries.items, code) orelse break;

            var name: []const u8 = "";
            var type_ref: ?u64 = null;
            var loc: []const u8 = "";
            var low_pc: ?u64 = null;
            var high_val: ?u64 = null;
            var high_is_addr = false;
            var fb: []const u8 = "";
            var byte_size: u64 = 0;
            var encoding: u64 = 0;

            var ok = true;
            var ai: usize = 0;
            while (ai < abe.attr_len) : (ai += 1) {
                const at = ab_attrs.items[abe.attr_start + ai];
                const val = readForm(&r, at.form, at.implicit, addr_size, offset_size, unit_start, str_data, line_str) catch {
                    ok = false;
                    break;
                };
                switch (at.attr) {
                    0x03 => if (val.kind == .str) {
                        name = val.str;
                    },
                    0x49 => if (val.kind == .ref) {
                        type_ref = val.ref;
                    },
                    0x02 => if (val.kind == .block) {
                        loc = val.block;
                    },
                    0x11 => {
                        low_pc = formNumeric(val);
                    },
                    0x12 => {
                        high_val = formNumeric(val);
                        high_is_addr = val.kind == .addr;
                    },
                    0x40 => if (val.kind == .block) {
                        fb = val.block;
                    },
                    0x0b => {
                        byte_size = formNumeric(val) orelse 0;
                    },
                    0x3e => {
                        encoding = formNumeric(val) orelse 0;
                    },
                    else => {},
                }
            }
            if (!ok) break;

            const tk = typeTagKind(abe.tag);
            if (tk != .unknown) {
                types.put(die_off, .{
                    .kind = tk,
                    .name = name,
                    .byte_size = byte_size,
                    .encoding = encoding,
                    .type_ref = type_ref,
                }) catch {};
            }

            if (abe.tag == 0x2e and !found) {
                if (low_pc != null and high_val != null) {
                    const low = low_pc.?;
                    const end_addr = if (high_is_addr) high_val.? else low + high_val.?;
                    if (pc_rel >= low and pc_rel < end_addr) {
                        found = true;
                        in_target = true;
                        target_depth = depth;
                        frame_base = fb;
                    }
                }
            } else if (in_target and (abe.tag == 0x05 or abe.tag == 0x34)) {
                if (name.len > 0 and loc.len > 0) {
                    try vars.append(allocator, .{
                        .name = name,
                        .type_ref = type_ref,
                        .loc = loc,
                        .is_param = abe.tag == 0x05,
                    });
                }
            }

            if (abe.children) depth += 1;
        }
        r.pos = unit_end;
    }

    if (!found) return null;

    var out = try allocator.alloc(LocalVar, vars.items.len);
    errdefer allocator.free(out);
    for (vars.items, 0..) |v, i| {
        var kind: LocalKind = .other;
        var tname: []const u8 = "";
        var size: u64 = 8;
        if (v.type_ref) |tr| {
            if (resolveType(&types, tr)) |ti| {
                kind = classifyType(ti);
                tname = ti.name;
                if (ti.byte_size > 0) size = ti.byte_size;
            }
        }
        if (size > 64) size = 64;
        out[i] = .{
            .name = v.name,
            .type_name = tname,
            .byte_size = @intCast(if (size == 0) 8 else size),
            .kind = kind,
            .loc = v.loc,
            .is_param = v.is_param,
        };
    }
    return .{
        .allocator = allocator,
        .vars = out,
        .frame_base = frame_base,
    };
}

test "locals declarations" {
    std.testing.refAllDecls(@This());
}
