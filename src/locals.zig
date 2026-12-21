const std = @import("std");
const dwarf = @import("dwarf.zig");
const modulesmod = @import("modules.zig");
const debugger = @import("debugger.zig");
const unwind = @import("unwind.zig");

pub const EvalLocal = struct {
    name: []const u8,
    type_name: []const u8,
    value: [64]u8 = @splat(0),
    value_len: usize = 0,
    is_param: bool = false,
    kind: dwarf.LocalKind = .other,
    byte_size: u8 = 0,
};

pub const Result = struct {
    allocator: std.mem.Allocator,
    items: []EvalLocal,

    pub fn deinit(self: *Result) void {
        self.allocator.free(self.items);
        self.* = undefined;
    }
};

const LocResult = union(enum) {
    value: u64,
    address: u64,
    none,
};

pub fn evaluate(allocator: std.mem.Allocator, modules: *modulesmod.Modules, dbg: *debugger.Debugger) !?Result {
    const pc = dbg.regs.rip;
    const file = modules.fileForAddr(pc) orelse return null;
    const elf = file.elf orelse return null;
    var info = (try dwarf.parseLocals(allocator, elf, pc - file.base)) orelse return null;
    defer info.deinit();

    var cfa: ?u64 = null;
    const uregs = toUnwindRegs(dbg.regs);
    if (unwind.compute(elf, file.base, uregs)) |step| {
        cfa = step.cfa;
    } else |_| {}

    var frame_base: ?u64 = cfa;
    if (info.frame_base.len > 0) {
        switch (evalLoc(info.frame_base, dbg.regs, cfa, cfa)) {
            .value => |v| frame_base = v,
            .address => |v| frame_base = v,
            .none => {},
        }
    }

    var items = try allocator.alloc(EvalLocal, info.vars.len);
    errdefer allocator.free(items);

    for (info.vars, 0..) |v, i| {
        items[i] = evalVar(v, dbg, frame_base, cfa);
    }

    return .{ .allocator = allocator, .items = items };
}

fn evalVar(v: dwarf.LocalVar, dbg: *debugger.Debugger, frame_base: ?u64, cfa: ?u64) EvalLocal {
    var out = EvalLocal{
        .name = v.name,
        .type_name = v.type_name,
        .is_param = v.is_param,
        .kind = v.kind,
        .byte_size = v.byte_size,
    };

    const loc = evalLoc(v.loc, dbg.regs, frame_base, cfa);
    var bytes: [8]u8 = @splat(0);
    var nbytes: usize = 0;
    var raw: u64 = 0;
    var have_value = false;

    switch (loc) {
        .value => |val| {
            raw = val;
            const n = @min(@as(usize, v.byte_size), 8);
            const nb = if (n == 0) 8 else n;
            var k: usize = 0;
            while (k < nb) : (k += 1) {
                bytes[k] = @truncate(raw >> @intCast(k * 8));
            }
            nbytes = nb;
            have_value = true;
        },
        .address => |addr| {
            const want: usize = @min(@as(usize, if (v.byte_size == 0) 8 else v.byte_size), 8);
            const n = dbg.readMemory(addr, bytes[0..want]) catch 0;
            if (n >= want) {
                nbytes = want;
                var k: usize = 0;
                while (k < nbytes) : (k += 1) {
                    raw |= @as(u64, bytes[k]) << @intCast(k * 8);
                }
                have_value = true;
            }
        },
        .none => {},
    }

    if (!have_value) {
        const msg = "<expr>";
        @memcpy(out.value[0..msg.len], msg);
        out.value_len = msg.len;
        return out;
    }

    const text: []const u8 = switch (v.kind) {
        .signed_int => blk: {
            const sv = signExtend(bytes[0..nbytes]);
            break :blk std.fmt.bufPrint(&out.value, "{d}", .{sv}) catch "";
        },
        .float => blk: {
            if (nbytes == 4) {
                const f: f32 = @bitCast(@as(u32, @truncate(raw)));
                break :blk std.fmt.bufPrint(&out.value, "{d}", .{f}) catch "";
            } else if (nbytes == 8) {
                const f: f64 = @bitCast(raw);
                break :blk std.fmt.bufPrint(&out.value, "{d}", .{f}) catch "";
            }
            break :blk std.fmt.bufPrint(&out.value, "0x{x}", .{raw}) catch "";
        },
        .pointer, .unsigned_int, .other => blk: {
            if (nbytes < 8 and nbytes > 0) {
                const mask: u64 = (@as(u64, 1) << @intCast(nbytes * 8)) - 1;
                break :blk std.fmt.bufPrint(&out.value, "0x{x}", .{raw & mask}) catch "";
            }
            break :blk std.fmt.bufPrint(&out.value, "0x{x}", .{raw}) catch "";
        },
    };
    out.value_len = text.len;
    return out;
}

fn signExtend(bytes: []const u8) i64 {
    if (bytes.len == 0) return 0;
    var v: u64 = 0;
    for (bytes, 0..) |b, i| v |= @as(u64, b) << @intCast(i * 8);
    const bits = bytes.len * 8;
    if (bits < 64 and (v & (@as(u64, 1) << @intCast(bits - 1))) != 0) {
        v |= ~@as(u64, 0) << @intCast(bits);
    }
    return @bitCast(v);
}

fn evalLoc(expr: []const u8, regs: debugger.Registers, frame_base: ?u64, cfa: ?u64) LocResult {
    if (expr.len == 0) return .none;
    const op = expr[0];
    switch (op) {
        0x9c => return .{ .value = cfa orelse return .none },
        0x91 => {
            var pos: usize = 1;
            const off = readSleb(expr, &pos) orelse return .none;
            const base = frame_base orelse cfa orelse return .none;
            const addr = @as(i128, base) + off;
            if (addr < 0) return .none;
            return .{ .address = @intCast(addr) };
        },
        0x50...0x6f => {
            const val = regFromDwarf(regs, op - 0x50) orelse return .none;
            return .{ .value = val };
        },
        0x70...0x8f => {
            const reg = regFromDwarf(regs, op - 0x70) orelse return .none;
            var pos: usize = 1;
            const off = readSleb(expr, &pos) orelse return .none;
            const addr = @as(i128, reg) + off;
            if (addr < 0) return .none;
            return .{ .address = @intCast(addr) };
        },
        0x03 => {
            if (expr.len < 9) return .none;
            const addr = std.mem.readInt(u64, expr[1..9], .little);
            return .{ .address = addr };
        },
        else => return .none,
    }
}

fn readSleb(data: []const u8, pos: *usize) ?i64 {
    var result: i64 = 0;
    var shift: u6 = 0;
    var b: u8 = 0;
    while (pos.* < data.len) {
        b = data[pos.*];
        pos.* += 1;
        result |= @as(i64, @intCast(b & 0x7F)) << shift;
        shift += 7;
        if ((b & 0x80) == 0) break;
        if (shift >= 63) return null;
    } else return null;
    if (shift < 64 and (b & 0x40) != 0) result |= @as(i64, -1) << shift;
    return result;
}

fn regFromDwarf(r: debugger.Registers, reg: u8) ?u64 {
    return switch (reg) {
        0 => r.rax,
        1 => r.rdx,
        2 => r.rcx,
        3 => r.rbx,
        4 => r.rsi,
        5 => r.rdi,
        6 => r.rbp,
        7 => r.rsp,
        8 => r.r8,
        9 => r.r9,
        10 => r.r10,
        11 => r.r11,
        12 => r.r12,
        13 => r.r13,
        14 => r.r14,
        15 => r.r15,
        16 => r.rip,
        else => null,
    };
}

fn toUnwindRegs(r: debugger.Registers) unwind.Regs {
    var regs: unwind.Regs = @splat(0);
    regs[0] = r.rax;
    regs[1] = r.rdx;
    regs[2] = r.rcx;
    regs[3] = r.rbx;
    regs[4] = r.rsi;
    regs[5] = r.rdi;
    regs[6] = r.rbp;
    regs[7] = r.rsp;
    regs[8] = r.r8;
    regs[9] = r.r9;
    regs[10] = r.r10;
    regs[11] = r.r11;
    regs[12] = r.r12;
    regs[13] = r.r13;
    regs[14] = r.r14;
    regs[15] = r.r15;
    regs[16] = r.rip;
    return regs;
}

test "locals declarations" {
    std.testing.refAllDecls(@This());
}
