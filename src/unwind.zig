const std = @import("std");
const elfmod = @import("elf.zig");

pub const RegCount = 17;

pub const Regs = [RegCount]u64;

pub const Error = error{
    NoInfo,
    Truncated,
    Unsupported,
    BadEncoding,
};

pub const Step = struct {
    cfa: u64,
    ra_location: u64,
    ra_same: bool,
    rbp_location: ?u64,
    rbp_same: bool,
    rbp_undefined: bool,
};

const Rule = struct {
    kind: enum { none, offset, same, register, undefined } = .none,
    value: i64 = 0,
};

const Cie = struct {
    code_align: u64,
    data_align: i64,
    ra_reg: u64,
    fde_encoding: u8,
    has_z: bool,
    instr: []const u8,
};

const Fde = struct {
    pc_begin: u64,
    pc_end: u64,
    cie: Cie,
    instr: []const u8,
};

pub fn compute(elf: elfmod.Elf, base: u64, regs: Regs) Error!Step {
    const fde = findFde(elf, base, regs[16]) orelse return Error.NoInfo;

    const Snap = struct {
        cfa_reg: u64 = 7,
        cfa_offset: i64 = 8,
        has_cfa: bool = false,
        rules: [RegCount]Rule = @splat(.{}),
    };
    const State = struct {
        cfa_reg: u64 = 7,
        cfa_offset: i64 = 8,
        has_cfa: bool = false,
        rules: [RegCount]Rule = @splat(.{}),
        stack: [16]Snap = undefined,
        depth: usize = 0,
    };

    var state = State{};
    runCfi(fde.cie.instr, fde.cie.code_align, fde.cie.data_align, 0, regs[16], &state) catch {};
    runCfi(fde.instr, fde.cie.code_align, fde.cie.data_align, fde.pc_begin, regs[16], &state) catch {};

    if (!state.has_cfa) return Error.NoInfo;

    const cfa_reg_val = regValue(regs, state.cfa_reg) orelse return Error.Unsupported;
    const cfa_signed = @as(i128, cfa_reg_val) + state.cfa_offset;
    if (cfa_signed < 0) return Error.BadEncoding;
    const cfa: u64 = @intCast(cfa_signed);

    const ra_rule = state.rules[fde.cie.ra_reg];
    var ra_location: u64 = 0;
    var ra_same = false;
    switch (ra_rule.kind) {
        .offset => {
            const loc = @as(i128, cfa) + ra_rule.value;
            if (loc < 0) return Error.BadEncoding;
            ra_location = @intCast(loc);
        },
        .same => ra_same = true,
        .undefined, .none => {
            ra_location = cfa -% 8;
        },
        .register => ra_location = 0,
    }

    var rbp_location: ?u64 = null;
    var rbp_same = false;
    var rbp_undefined = false;
    const rbp_rule = state.rules[6];
    switch (rbp_rule.kind) {
        .offset => {
            const loc = @as(i128, cfa) + rbp_rule.value;
            if (loc >= 0) rbp_location = @intCast(loc);
        },
        .same => rbp_same = true,
        .undefined => rbp_undefined = true,
        else => {},
    }

    return .{
        .cfa = cfa,
        .ra_location = ra_location,
        .ra_same = ra_same,
        .rbp_location = rbp_location,
        .rbp_same = rbp_same,
        .rbp_undefined = rbp_undefined,
    };
}

fn regValue(regs: Regs, reg: u64) ?u64 {
    if (reg >= RegCount) return null;
    return regs[reg];
}

fn runCfi(instr: []const u8, code_align: u64, data_align: i64, start_loc: u64, pc: u64, state: anytype) !void {
    var pos: usize = 0;
    var loc = start_loc;

    while (pos < instr.len) {
        if (loc > pc) break;
        const op = instr[pos];
        pos += 1;

        const hi = op & 0xC0;
        const lo = op & 0x3F;

        if (hi == 0x40) {
            loc +%= @as(u64, lo) * code_align;
            continue;
        }
        if (hi == 0x80) {
            const off = try uleb(instr, &pos);
            try setRule(state, lo, .{ .kind = .offset, .value = @as(i64, @intCast(off)) * data_align });
            continue;
        }
        if (hi == 0xC0) {
            state.rules[lo] = .{};
            continue;
        }

        switch (op) {
            0x00 => {},
            0x01 => {
                if (pos + 8 > instr.len) return Error.Truncated;
                loc = std.mem.readInt(u64, instr[pos..][0..8], .little);
                pos += 8;
            },
            0x02 => {
                if (pos + 1 > instr.len) return Error.Truncated;
                loc +%= @as(u64, instr[pos]) * code_align;
                pos += 1;
            },
            0x03 => {
                if (pos + 2 > instr.len) return Error.Truncated;
                loc +%= @as(u64, std.mem.readInt(u16, instr[pos..][0..2], .little)) * code_align;
                pos += 2;
            },
            0x04 => {
                if (pos + 4 > instr.len) return Error.Truncated;
                loc +%= @as(u64, std.mem.readInt(u32, instr[pos..][0..4], .little)) * code_align;
                pos += 4;
            },
            0x05 => {
                const reg = try uleb(instr, &pos);
                const off = try uleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .offset, .value = @as(i64, @intCast(off)) * data_align });
            },
            0x06 => {
                const reg = try uleb(instr, &pos);
                if (reg < RegCount) state.rules[reg] = .{};
            },
            0x07 => {
                const reg = try uleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .undefined });
            },
            0x08 => {
                const reg = try uleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .same });
            },
            0x09 => {
                const reg = try uleb(instr, &pos);
                const reg2 = try uleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .register, .value = @intCast(reg2) });
            },
            0x0A => {
                if (state.depth < state.stack.len) {
                    state.stack[state.depth] = .{
                        .cfa_reg = state.cfa_reg,
                        .cfa_offset = state.cfa_offset,
                        .has_cfa = state.has_cfa,
                        .rules = state.rules,
                    };
                    state.depth += 1;
                }
            },
            0x0B => {
                if (state.depth > 0) {
                    state.depth -= 1;
                    const snap = state.stack[state.depth];
                    state.cfa_reg = snap.cfa_reg;
                    state.cfa_offset = snap.cfa_offset;
                    state.has_cfa = snap.has_cfa;
                    state.rules = snap.rules;
                }
            },
            0x0C => {
                state.cfa_reg = try uleb(instr, &pos);
                state.cfa_offset = @intCast(try uleb(instr, &pos));
                state.has_cfa = true;
            },
            0x0D => {
                state.cfa_reg = try uleb(instr, &pos);
                state.has_cfa = true;
            },
            0x0E => {
                state.cfa_offset = @intCast(try uleb(instr, &pos));
                state.has_cfa = true;
            },
            0x0F => {
                const len = try uleb(instr, &pos);
                pos += len;
            },
            0x10 => {
                const reg = try uleb(instr, &pos);
                const len = try uleb(instr, &pos);
                pos += len;
                if (reg < RegCount) state.rules[reg] = .{};
            },
            0x11 => {
                const reg = try uleb(instr, &pos);
                const off = try sleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .offset, .value = off * data_align });
            },
            0x12 => {
                state.cfa_reg = try uleb(instr, &pos);
                state.cfa_offset = try sleb(instr, &pos);
                state.has_cfa = true;
            },
            0x13 => {
                state.cfa_offset = try sleb(instr, &pos);
                state.has_cfa = true;
            },
            0x14 => {
                const reg = try uleb(instr, &pos);
                const off = try uleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .offset, .value = @as(i64, @intCast(off)) * data_align });
            },
            0x15 => {
                const reg = try uleb(instr, &pos);
                const off = try sleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .offset, .value = off * data_align });
            },
            0x16 => {
                const reg = try uleb(instr, &pos);
                const len = try uleb(instr, &pos);
                pos += len;
                if (reg < RegCount) state.rules[reg] = .{};
            },
            0x2E => {
                _ = try uleb(instr, &pos);
            },
            0x2F => {
                const reg = try uleb(instr, &pos);
                const off = try uleb(instr, &pos);
                try setRule(state, reg, .{ .kind = .offset, .value = -@as(i64, @intCast(off)) * data_align });
            },
            else => {},
        }
    }
}

fn setRule(state: anytype, reg: u64, rule: Rule) !void {
    if (reg >= RegCount) return;
    state.rules[reg] = rule;
}

fn findFde(elf: elfmod.Elf, base: u64, pc: u64) ?Fde {
    const sec = elf.findSection(".eh_frame") orelse return null;
    const data = elf.sectionData(sec) orelse return null;
    const sec_runtime = base +% sec.addr;

    var pos: usize = 0;
    while (pos + 4 <= data.len) {
        const entry_off = pos;
        const length = std.mem.readInt(u32, data[pos..][0..4], .little);
        pos += 4;
        if (length == 0) return null;

        var content_len: usize = length;
        var id_size: usize = 4;
        if (length == 0xFFFFFFFF) {
            if (pos + 8 > data.len) return null;
            const len64 = std.mem.readInt(u64, data[pos..][0..8], .little);
            pos += 8;
            content_len = @intCast(len64);
            id_size = 8;
        }

        const id_pos = pos;
        if (id_pos + id_size > data.len) return null;
        const id: u64 = if (id_size == 8)
            std.mem.readInt(u64, data[id_pos..][0..8], .little)
        else
            std.mem.readInt(u32, data[id_pos..][0..4], .little);

        const content_start = id_pos + id_size;
        const content_end = id_pos + content_len;
        if (content_end > data.len or content_end < content_start) return null;

        if (id != 0) {
            if (id_pos < id) return null;
            const cie_off: usize = id_pos - @as(usize, @intCast(id));
            if (cie_off < data.len) {
                const cie = parseCie(data, cie_off) catch {
                    pos = content_end;
                    continue;
                };
                const fde = parseFde(data, content_start, content_end, sec_runtime, cie) catch {
                    pos = content_end;
                    continue;
                };
                if (pc >= fde.pc_begin and pc < fde.pc_end) return fde;
            }
        }

        pos = content_end;
        _ = entry_off;
    }

    return null;
}

fn parseCie(data: []const u8, offset: usize) Error!Cie {
    if (offset + 4 > data.len) return Error.Truncated;
    var pos = offset;
    const length = std.mem.readInt(u32, data[pos..][0..4], .little);
    pos += 4;
    if (length == 0 or length == 0xFFFFFFFF) return Error.Unsupported;

    const content_start = pos + 4;
    const content_end = pos + length;
    if (content_end > data.len or content_end < content_start) return Error.Truncated;
    const version = data[content_start];
    var p = content_start + 1;

    var aug_buf: [32]u8 = @splat(0);
    var aug_len: usize = 0;
    while (p < content_end and data[p] != 0 and aug_len < aug_buf.len) : (p += 1) {
        aug_buf[aug_len] = data[p];
        aug_len += 1;
    }
    if (p >= content_end or data[p] != 0) return Error.Truncated;
    p += 1;
    const aug = aug_buf[0..aug_len];

    const code_align = try uleb(data, &p);
    const data_align = try sleb(data, &p);
    const ra_reg: u64 = if (version == 1) blk: {
        if (p >= content_end) return Error.Truncated;
        const v = data[p];
        p += 1;
        break :blk v;
    } else try uleb(data, &p);

    var fde_encoding: u8 = 0;
    var has_z = false;

    if (aug.len > 0 and aug[0] == 'z') {
        has_z = true;
        const aug_data_len = try uleb(data, &p);
        const aug_end = p + aug_data_len;
        if (aug_end > content_end) return Error.Truncated;

        var ai: usize = 1;
        while (ai < aug.len) : (ai += 1) {
            switch (aug[ai]) {
                'R' => {
                    if (p >= aug_end) return Error.Truncated;
                    fde_encoding = data[p];
                    p += 1;
                },
                'L' => {
                    if (p >= aug_end) return Error.Truncated;
                    p += 1;
                },
                'P' => {
                    if (p >= aug_end) return Error.Truncated;
                    const enc = data[p];
                    p += 1;
                    _ = try readEncoded(data, &p, enc, 0, false);
                },
                'S' => {},
                else => return Error.Unsupported,
            }
        }
        p = aug_end;
    } else if (aug.len == 2 and aug[0] == 'e' and aug[1] == 'h') {
        p += 8;
    }

    if (p > content_end) return Error.Truncated;

    return .{
        .code_align = code_align,
        .data_align = data_align,
        .ra_reg = ra_reg,
        .fde_encoding = fde_encoding,
        .has_z = has_z,
        .instr = data[p..content_end],
    };
}

fn parseFde(
    data: []const u8,
    content_start: usize,
    content_end: usize,
    sec_runtime: u64,
    cie: Cie,
) Error!Fde {
    var p = content_start;
    if (p > content_end) return Error.Truncated;

    const field_addr = sec_runtime +% p;
    const initial = try readEncoded(data, &p, cie.fde_encoding, field_addr, false);
    const range = try readEncoded(data, &p, cie.fde_encoding, 0, true);
    if (p > content_end) return Error.Truncated;

    if (cie.has_z) {
        const aug_len = try uleb(data, &p);
        p += aug_len;
        if (p > content_end) return Error.Truncated;
    }

    const begin: u64 = if ((cie.fde_encoding & 0x70) == 0) initial else @bitCast(initial);
    const size: u64 = range;

    return .{
        .pc_begin = begin,
        .pc_end = begin +% size,
        .cie = cie,
        .instr = data[p..content_end],
    };
}

fn readEncoded(data: []const u8, pos: *usize, enc: u8, field_addr: u64, is_range: bool) Error!u64 {
    if (enc == 0xFF) return 0;

    const fmt = enc & 0x0F;
    const app = enc & 0x70;

    var val: i128 = 0;
    switch (fmt) {
        0x00 => {
            if (pos.* + 8 > data.len) return Error.Truncated;
            val = @intCast(std.mem.readInt(u64, data[pos.*..][0..8], .little));
            pos.* += 8;
        },
        0x01 => val = @intCast(try uleb(data, pos)),
        0x02 => {
            if (pos.* + 2 > data.len) return Error.Truncated;
            val = @intCast(std.mem.readInt(u16, data[pos.*..][0..2], .little));
            pos.* += 2;
        },
        0x03 => {
            if (pos.* + 4 > data.len) return Error.Truncated;
            val = @intCast(std.mem.readInt(u32, data[pos.*..][0..4], .little));
            pos.* += 4;
        },
        0x04 => {
            if (pos.* + 8 > data.len) return Error.Truncated;
            val = @intCast(std.mem.readInt(u64, data[pos.*..][0..8], .little));
            pos.* += 8;
        },
        0x09 => val = try sleb(data, pos),
        0x0A => {
            if (pos.* + 2 > data.len) return Error.Truncated;
            val = std.mem.readInt(i16, data[pos.*..][0..2], .little);
            pos.* += 2;
        },
        0x0B => {
            if (pos.* + 4 > data.len) return Error.Truncated;
            val = std.mem.readInt(i32, data[pos.*..][0..4], .little);
            pos.* += 4;
        },
        0x0C => {
            if (pos.* + 8 > data.len) return Error.Truncated;
            val = std.mem.readInt(i64, data[pos.*..][0..8], .little);
            pos.* += 8;
        },
        else => return Error.BadEncoding,
    }

    if (!is_range) {
        switch (app) {
            0x00 => {},
            0x10 => val += @intCast(field_addr),
            else => return Error.Unsupported,
        }
    }

    if (val < 0) {
        return @bitCast(@as(i64, @intCast(val)));
    }
    return @intCast(val);
}

fn uleb(data: []const u8, pos: *usize) Error!u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (pos.* < data.len) {
        const b = data[pos.*];
        pos.* += 1;
        result |= @as(u64, b & 0x7F) << shift;
        if ((b & 0x80) == 0) return result;
        if (shift >= 63) return Error.BadEncoding;
        shift += 7;
    }
    return Error.Truncated;
}

fn sleb(data: []const u8, pos: *usize) Error!i64 {
    var result: i64 = 0;
    var shift: u6 = 0;
    var b: u8 = 0;
    while (pos.* < data.len) {
        b = data[pos.*];
        pos.* += 1;
        result |= @as(i64, @intCast(b & 0x7F)) << shift;
        shift += 7;
        if ((b & 0x80) == 0) break;
        if (shift >= 63) return Error.BadEncoding;
    } else {
        return Error.Truncated;
    }
    if (shift < 64 and (b & 0x40) != 0) {
        result |= @as(i64, -1) << shift;
    }
    return result;
}

test "uleb and sleb" {
    var p: usize = 0;
    try std.testing.expectEqual(@as(u64, 624485), try uleb(&.{ 0xE5, 0x8E, 0x26 }, &p));
    p = 0;
    try std.testing.expectEqual(@as(i64, -624485), try sleb(&.{ 0x9B, 0xF1, 0x59 }, &p));
}

test "unwind declarations" {
    std.testing.refAllDecls(@This());
}
