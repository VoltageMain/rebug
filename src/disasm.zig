const std = @import("std");

pub const max_instruction_len = 15;

pub const Instruction = struct {
    address: u64,
    length: u8,
    bytes: [max_instruction_len]u8 = @splat(0),
    text: [128]u8 = @splat(0),
    text_len: u8 = 0,

    is_branch: bool = false,
    is_call: bool = false,
    is_jump: bool = false,
    is_ret: bool = false,
    is_int3: bool = false,

    target: ?u64 = null,

    pub fn mnemonic(self: *const Instruction) []const u8 {
        return self.text[0..self.text_len];
    }
};

const Truncated = error{Truncated};

const Text = struct {
    buf: *[128]u8,
    len: usize = 0,

    fn add(self: *Text, s: []const u8) void {
        if (self.len >= self.buf.len) return;
        const n = @min(s.len, self.buf.len - self.len);
        @memcpy(self.buf[self.len..][0..n], s[0..n]);
        self.len += n;
    }

    fn ch(self: *Text, c: u8) void {
        if (self.len >= self.buf.len) return;
        self.buf[self.len] = c;
        self.len += 1;
    }

    fn print(self: *Text, comptime fmt: []const u8, args: anytype) void {
        const out = std.fmt.bufPrint(self.buf[self.len..], fmt, args) catch return;
        self.len += out.len;
    }

    fn slice(self: *Text) []const u8 {
        return self.buf[0..self.len];
    }
};

const Size = enum {
    b8,
    b16,
    b32,
    b64,
    xmm,
    ymm,
    zmm,
    mm,
    st,
    sreg,
    cr,
    dr,
};

const Mem = struct {
    seg: ?u8 = null,
    base: ?u8 = null,
    index: ?u8 = null,
    scale: u8 = 1,
    disp: i64 = 0,
    has_disp: bool = false,
    rip_rel: bool = false,
    abs: ?u64 = null,
};

const Operand = union(enum) {
    reg: struct { code: u8, size: Size, high8: bool },
    mem: Mem,
    imm: struct { value: u64, signed: bool, width: u8 },
    rel: struct { target: u64 },
    str: []const u8,
};

const ModRM = struct {
    mod: u8,
    reg: u8,
    rm: u8,
    reg_ext: u8,
    rm_ext: u8,
    mem: ?Mem = null,
    is_mem: bool,
};

const Decoder = struct {
    bytes: []const u8,
    addr: u64,
    pos: usize = 0,

    rex: u8 = 0,
    has_rex: bool = false,
    opsize: bool = false,
    addrsize: bool = false,
    rep: u8 = 0,
    lock: bool = false,
    seg: ?u8 = null,

    instr: Instruction = undefined,

    fn byte(self: *Decoder) Truncated!u8 {
        if (self.pos >= self.bytes.len or self.pos >= max_instruction_len) return error.Truncated;
        const b = self.bytes[self.pos];
        self.pos += 1;
        return b;
    }

    fn peek(self: *Decoder) Truncated!u8 {
        if (self.pos >= self.bytes.len or self.pos >= max_instruction_len) return error.Truncated;
        return self.bytes[self.pos];
    }

    fn read16(self: *Decoder) Truncated!u16 {
        const lo = try self.byte();
        const hi = try self.byte();
        return @as(u16, lo) | (@as(u16, hi) << 8);
    }

    fn read32(self: *Decoder) Truncated!u32 {
        const a = try self.read16();
        const b = try self.read16();
        return @as(u32, a) | (@as(u32, b) << 16);
    }

    fn read64(self: *Decoder) Truncated!u64 {
        const a = try self.read32();
        const b = try self.read32();
        return @as(u64, a) | (@as(u64, b) << 32);
    }

    fn rel8(self: *Decoder) Truncated!u64 {
        const v: i8 = @bitCast(try self.byte());
        const next = self.addr + self.pos;
        return @bitCast(@as(i64, @intCast(next)) +% v);
    }

    fn rel32(self: *Decoder) Truncated!u64 {
        const v: i32 = @bitCast(try self.read32());
        const next = self.addr + self.pos;
        return @bitCast(@as(i64, @intCast(next)) +% v);
    }

    fn rexB(self: Decoder) u8 {
        return if (self.has_rex) (self.rex & 1) else 0;
    }

    fn rexX(self: Decoder) u8 {
        return if (self.has_rex) ((self.rex >> 1) & 1) else 0;
    }

    fn rexR(self: Decoder) u8 {
        return if (self.has_rex) ((self.rex >> 2) & 1) else 0;
    }

    fn rexW(self: Decoder) bool {
        return self.has_rex and (self.rex & 8) != 0;
    }

    fn opSize(self: Decoder) Size {
        if (self.rexW()) return .b64;
        if (self.opsize) return .b16;
        return .b32;
    }

    fn modrm(self: *Decoder) Truncated!ModRM {
        const b = try self.byte();
        const mod: u8 = b >> 6;
        const reg: u8 = (b >> 3) & 7;
        const rm: u8 = b & 7;

        var info = ModRM{
            .mod = mod,
            .reg = reg,
            .rm = rm,
            .reg_ext = reg | (self.rexR() << 3),
            .rm_ext = rm | (self.rexB() << 3),
            .is_mem = mod != 3,
        };

        if (mod != 3) {
            var mem = Mem{ .seg = self.seg };
            if (rm == 4) {
                const sib = try self.byte();
                const scale_bits = sib >> 6;
                const index = (sib >> 3) & 7;
                const base = sib & 7;
                mem.scale = @as(u8, 1) << @intCast(scale_bits);

                if (index != 4) {
                    mem.index = index | (self.rexX() << 3);
                }

                if (base == 5 and mod == 0) {
                    mem.has_disp = true;
                    mem.disp = @as(i32, @bitCast(try self.read32()));
                } else {
                    mem.base = base | (self.rexB() << 3);
                }
            } else if (rm == 5 and mod == 0) {
                const disp = @as(i32, @bitCast(try self.read32()));
                if (self.addrsize) {
                    mem.has_disp = true;
                    mem.disp = disp;
                    mem.abs = @bitCast(@as(i64, disp));
                } else {
                    const next = self.addr + self.pos;
                    const target = @as(u64, @bitCast(@as(i64, @intCast(next)) +% disp));
                    mem.rip_rel = true;
                    mem.has_disp = true;
                    mem.disp = disp;
                    mem.abs = target;
                }
            } else {
                mem.base = rm | (self.rexB() << 3);
            }

            if (mod == 1) {
                mem.has_disp = true;
                mem.disp = @as(i8, @bitCast(try self.byte()));
            } else if (mod == 2) {
                mem.has_disp = true;
                mem.disp = @as(i32, @bitCast(try self.read32()));
            }

            info.mem = mem;
        }

        return info;
    }
};

pub fn decode(bytes: []const u8, address: u64) !Instruction {
    var d = Decoder{ .bytes = bytes, .addr = address };
    d.instr = .{ .address = address, .length = 0 };

    try parsePrefixes(&d);

    if (d.pos >= bytes.len) return error.Truncated;

    const op = try d.byte();
    try decodeOpcode(&d, op);

    if (d.pos == 0 or d.pos > max_instruction_len) return error.Truncated;

    d.instr.length = @intCast(d.pos);
    @memcpy(d.instr.bytes[0..d.pos], d.bytes[0..d.pos]);

    var tx = Text{ .buf = &d.instr.text };
    try formatInstruction(&d, &tx);
    d.instr.text_len = @intCast(tx.len);

    return d.instr;
}

fn parsePrefixes(d: *Decoder) Truncated!void {
    while (true) {
        const b = try d.peek();
        switch (b) {
            0xF0 => {
                d.lock = true;
                _ = try d.byte();
            },
            0xF2 => {
                d.rep = 0xF2;
                _ = try d.byte();
            },
            0xF3 => {
                d.rep = 0xF3;
                _ = try d.byte();
            },
            0x66 => {
                d.opsize = true;
                _ = try d.byte();
            },
            0x67 => {
                d.addrsize = true;
                _ = try d.byte();
            },
            0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65 => {
                d.seg = b;
                _ = try d.byte();
            },
            0x40...0x4F => {
                d.rex = b;
                d.has_rex = true;
                _ = try d.byte();
            },
            else => return,
        }
    }
}

const PrefixState = struct {
    lock: bool,
    rep: u8,
    opsize: bool,
    addrsize: bool,
    seg: ?u8,
};

fn savePrefix(d: *const Decoder) PrefixState {
    return .{
        .lock = d.lock,
        .rep = d.rep,
        .opsize = d.opsize,
        .addrsize = d.addrsize,
        .seg = d.seg,
    };
}

fn clearPrefix(d: *Decoder) void {
    d.lock = false;
    d.rep = 0;
}

fn restorePrefix(d: *Decoder, p: PrefixState) void {
    d.lock = p.lock;
    d.rep = p.rep;
    d.opsize = p.opsize;
    d.addrsize = p.addrsize;
    d.seg = p.seg;
}

fn needsModrm(op: u8) bool {
    if (op < 0x40) {
        const low = op & 7;
        if (low <= 3) return true;
        return false;
    }
    return switch (op) {
        0x62, 0x63, 0x69, 0x6B => true,
        0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F => true,
        0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF => true,
        0xF6, 0xF7, 0xFE, 0xFF => true,
        else => false,
    };
}

fn decodeOpcode(d: *Decoder, op: u8) Truncated!void {
    d.instr = .{ .address = d.addr, .length = 0 };

    if (op < 0x40) {
        const lo = op & 7;
        if (lo <= 5) {
            const group = op >> 3;
            const names = [_][]const u8{ "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp" };
            const name = if (group < names.len) names[group] else "???";
            d.instr.text[0] = 0;
            try setOp(d, name);
            switch (lo) {
                0 => {
                    const m = try d.modrm();
                    try operandsRmReg(d, m, .b8, .b8);
                },
                1 => {
                    const m = try d.modrm();
                    try operandsRmReg(d, m, d.opSize(), d.opSize());
                },
                2 => {
                    const m = try d.modrm();
                    try operandsRegRm(d, m, .b8, .b8);
                },
                3 => {
                    const m = try d.modrm();
                    try operandsRegRm(d, m, d.opSize(), d.opSize());
                },
                4 => {
                    const imm = try d.byte();
                    d.instr.text_len = 0;
                    try setOp(d, name);
                    try addOperand(d, .{ .reg = .{ .code = 0, .size = .b8, .high8 = false } });
                    try addComma(d);
                    try addOperand(d, .{ .imm = .{ .value = imm, .signed = false, .width = 8 } });
                },
                5 => {
                    const size = d.opSize();
                    const v = if (size == .b16) @as(u64, try d.read16()) else @as(u64, try d.read32());
                    try setOp(d, name);
                    try addOperand(d, .{ .reg = .{ .code = 0, .size = size, .high8 = false } });
                    try addComma(d);
                    try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = if (size == .b16) 16 else 32 } });
                },
                else => unreachable,
            }
            return;
        }
    }

    switch (op) {
        0x0F => return decodeTwoByte(d),
        0x27, 0x2F, 0x37, 0x3F => {
            try setOp(d, switch (op) {
                0x27 => "daa",
                0x2F => "das",
                0x37 => "aaa",
                else => "aas",
            });
        },
        0x50...0x57 => {
            try setOp(d, "push");
            try addOperand(d, .{ .reg = .{ .code = op & 7 | (d.rexB() << 3), .size = stackSize(d), .high8 = false } });
        },
        0x58...0x5F => {
            try setOp(d, "pop");
            try addOperand(d, .{ .reg = .{ .code = op & 7 | (d.rexB() << 3), .size = stackSize(d), .high8 = false } });
        },
        0x60, 0x61 => try setOp(d, "invalid"),
        0x62 => return decodeEvex(d),
        0x63 => {
            const m = try d.modrm();
            try setOp(d, if (d.rexW()) "movsxd" else "arpl");
            try operandsRegRm(d, m, d.opSize(), .b32);
        },
        0x68 => {
            const v: i32 = @bitCast(try d.read32());
            try setOp(d, "push");
            try addOperand(d, .{ .imm = .{ .value = @bitCast(@as(i64, v)), .signed = true, .width = 32 } });
        },
        0x69 => {
            const m = try d.modrm();
            const size = d.opSize();
            try setOp(d, "imul");
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, size), .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, size, d.has_rex));
            try addComma(d);
            const v = if (size == .b16) @as(u64, try d.read16()) else @as(u64, try d.read32());
            try addOperand(d, .{ .imm = .{ .value = v, .signed = true, .width = if (size == .b16) 16 else 32 } });
        },
        0x6A => {
            const v: i8 = @bitCast(try d.byte());
            try setOp(d, "push");
            try addOperand(d, .{ .imm = .{ .value = @bitCast(@as(i64, v)), .signed = true, .width = 8 } });
        },
        0x6B => {
            const m = try d.modrm();
            const size = d.opSize();
            const v: i8 = @bitCast(try d.byte());
            try setOp(d, "imul");
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, size), .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, size, d.has_rex));
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = @bitCast(@as(i64, v)), .signed = true, .width = 8 } });
        },
        0x6C => try setOp(d, "insb"),
        0x6D => try setOp(d, if (d.opsize) "insw" else "insd"),
        0x6E => try setOp(d, "outsb"),
        0x6F => try setOp(d, if (d.opsize) "outsw" else "outsd"),
        0x70...0x7F => {
            const names = [_][]const u8{ "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg" };
            const target = try d.rel8();
            try setOp(d, names[op & 0xF]);
            d.instr.is_branch = true;
            d.instr.is_jump = true;
            d.instr.target = target;
            try addOperand(d, .{ .rel = .{ .target = target } });
        },
        0x80, 0x81, 0x83 => return decodeGroup1(d, op),
        0x84, 0x85 => {
            const m = try d.modrm();
            const size: Size = if (op == 0x84) .b8 else d.opSize();
            try setOp(d, "test");
            try operandsRmReg(d, m, size, size);
        },
        0x86, 0x87 => {
            const m = try d.modrm();
            const size: Size = if (op == 0x86) .b8 else d.opSize();
            try setOp(d, "xchg");
            try operandsRmReg(d, m, size, size);
        },
        0x88, 0x89, 0x8A, 0x8B => {
            const m = try d.modrm();
            const size: Size = if (op == 0x88 or op == 0x8A) .b8 else d.opSize();
            try setOp(d, "mov");
            if (op == 0x88 or op == 0x89) {
                try operandsRmReg(d, m, size, size);
            } else {
                try operandsRegRm(d, m, size, size);
            }
        },
        0x8C => {
            const m = try d.modrm();
            try setOp(d, "mov");
            try addOperand(d, operandRm(m, .b16, d.has_rex));
            try addComma(d);
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .sreg, .high8 = false } });
        },
        0x8D => {
            const m = try d.modrm();
            try setOp(d, "lea");
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, d.opSize()), .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
        },
        0x8E => {
            const m = try d.modrm();
            try setOp(d, "mov");
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .sreg, .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, .b16, d.has_rex));
        },
        0x8F => {
            const m = try d.modrm();
            try setOp(d, "pop");
            try addOperand(d, operandRm(m, stackSize(d), d.has_rex));
        },
        0x90 => {
            if (d.rexB() != 0 or (d.has_rex and (d.rex & 0x7) != 0)) {
                try setOp(d, "xchg");
                try addOperand(d, .{ .reg = .{ .code = 0, .size = regSize(d, d.opSize()), .high8 = false } });
                try addComma(d);
                try addOperand(d, .{ .reg = .{ .code = @as(u8, 0) | (d.rexB() << 3), .size = regSize(d, d.opSize()), .high8 = false } });
            } else {
                try setOp(d, "nop");
            }
        },
        0x91...0x97 => {
            try setOp(d, "xchg");
            try addOperand(d, .{ .reg = .{ .code = 0, .size = regSize(d, d.opSize()), .high8 = false } });
            try addComma(d);
            try addOperand(d, .{ .reg = .{ .code = (op & 7) | (d.rexB() << 3), .size = regSize(d, d.opSize()), .high8 = false } });
        },
        0x98 => try setOp(d, if (d.rexW()) "cdqe" else if (d.opsize) "cbw" else "cwde"),
        0x99 => try setOp(d, if (d.rexW()) "cqo" else if (d.opsize) "cwd" else "cdq"),
        0x9A => try setOp(d, "callf"),
        0x9B => try setOp(d, "fwait"),
        0x9C => try setOp(d, if (d.rexW()) "pushfq" else if (d.opsize) "pushf" else "pushfd"),
        0x9D => try setOp(d, if (d.rexW()) "popfq" else if (d.opsize) "popf" else "popfd"),
        0x9E => try setOp(d, "sahf"),
        0x9F => try setOp(d, "lahf"),
        0xA0...0xA3 => {
            const size: Size = if (op == 0xA0 or op == 0xA2) .b8 else d.opSize();
            const addr_size: u8 = if (d.addrsize) 32 else 64;
            const off = if (addr_size == 32) @as(u64, try d.read32()) else try d.read64();
            try setOp(d, "mov");
            if (op == 0xA0 or op == 0xA1) {
                try addOperand(d, .{ .reg = .{ .code = 0, .size = size, .high8 = false } });
                try addComma(d);
            } else {
                try addOperand(d, .{ .mem = .{ .seg = d.seg, .has_disp = true, .disp = @bitCast(off), .abs = off } });
                try addComma(d);
            }
            if (op == 0xA0 or op == 0xA1) {
                try addOperand(d, .{ .mem = .{ .seg = d.seg, .has_disp = true, .disp = @bitCast(off), .abs = off } });
            } else {
                try addOperand(d, .{ .reg = .{ .code = 0, .size = size, .high8 = false } });
            }
        },
        0xA4 => try setOp(d, "movsb"),
        0xA5 => try setOp(d, if (d.rexW()) "movsq" else if (d.opsize) "movsw" else "movsd"),
        0xA6 => try setOp(d, "cmpsb"),
        0xA7 => try setOp(d, if (d.rexW()) "cmpsq" else if (d.opsize) "cmpsw" else "cmpsd"),
        0xA8 => {
            const v = try d.byte();
            try setOp(d, "test");
            try addOperand(d, .{ .reg = .{ .code = 0, .size = .b8, .high8 = false } });
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        },
        0xA9 => {
            const size = d.opSize();
            const v = if (size == .b16) @as(u64, try d.read16()) else @as(u64, try d.read32());
            try setOp(d, "test");
            try addOperand(d, .{ .reg = .{ .code = 0, .size = size, .high8 = false } });
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = if (size == .b16) 16 else 32 } });
        },
        0xAA => try setOp(d, "stosb"),
        0xAB => try setOp(d, if (d.rexW()) "stosq" else if (d.opsize) "stosw" else "stosd"),
        0xAC => try setOp(d, "lodsb"),
        0xAD => try setOp(d, if (d.rexW()) "lodsq" else if (d.opsize) "lodsw" else "lodsd"),
        0xAE => try setOp(d, "scasb"),
        0xAF => try setOp(d, if (d.rexW()) "scasq" else if (d.opsize) "scasw" else "scasd"),
        0xB0...0xB7 => {
            const v = try d.byte();
            try setOp(d, "mov");
            try addOperand(d, .{ .reg = .{ .code = (op & 7) | (d.rexB() << 3), .size = .b8, .high8 = !d.has_rex } });
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        },
        0xB8...0xBF => {
            const size = d.opSize();
            const v = if (size == .b64) try d.read64() else if (size == .b16) @as(u64, try d.read16()) else @as(u64, try d.read32());
            try setOp(d, if (size == .b64) "movabs" else "mov");
            try addOperand(d, .{ .reg = .{ .code = (op & 7) | (d.rexB() << 3), .size = regSize(d, size), .high8 = false } });
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = if (size == .b64) 64 else if (size == .b16) 16 else 32 } });
        },
        0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3 => return decodeGroup2(d, op),
        0xC2 => {
            const v = try d.read16();
            try setOp(d, "ret");
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 16 } });
            d.instr.is_ret = true;
        },
        0xC3 => {
            try setOp(d, "ret");
            d.instr.is_ret = true;
        },
        0xC4 => return decodeVex(d, 3),
        0xC5 => return decodeVex(d, 2),
        0xC6 => {
            const m = try d.modrm();
            const v = try d.byte();
            try setOp(d, "mov");
            try addOperand(d, operandRm(m, .b8, d.has_rex));
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        },
        0xC7 => {
            const m = try d.modrm();
            const size = d.opSize();
            const v = if (size == .b16) @as(u64, try d.read16()) else @as(u64, try d.read32());
            try setOp(d, "mov");
            try addOperand(d, operandRm(m, size, d.has_rex));
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = v, .signed = true, .width = if (size == .b16) 16 else 32 } });
        },
        0xC8 => {
            const a = try d.read16();
            const b = try d.byte();
            try setOp(d, "enter");
            try addOperand(d, .{ .imm = .{ .value = a, .signed = false, .width = 16 } });
            try addComma(d);
            try addOperand(d, .{ .imm = .{ .value = b, .signed = false, .width = 8 } });
        },
        0xC9 => try setOp(d, "leave"),
        0xCA => {
            const v = try d.read16();
            try setOp(d, "retf");
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 16 } });
            d.instr.is_ret = true;
        },
        0xCB => {
            try setOp(d, "retf");
            d.instr.is_ret = true;
        },
        0xCC => {
            try setOp(d, "int3");
            d.instr.is_int3 = true;
        },
        0xCD => {
            const v = try d.byte();
            try setOp(d, "int");
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        },
        0xCE => try setOp(d, "into"),
        0xCF => try setOp(d, "iret"),
        0xD4, 0xD5 => try setOp(d, "invalid"),
        0xD6 => try setOp(d, "salc"),
        0xD7 => try setOp(d, "xlat"),
        0xD8...0xDF => return decodeX87(d, op),
        0xE0...0xE3 => {
            const names = [_][]const u8{ "loopne", "loope", "loop", "jrcxz" };
            const target = try d.rel8();
            try setOp(d, names[op - 0xE0]);
            d.instr.is_branch = true;
            d.instr.is_jump = true;
            d.instr.target = target;
            try addOperand(d, .{ .rel = .{ .target = target } });
        },
        0xE4 => return decodeInOut(d, "in", true, true),
        0xE5 => return decodeInOut(d, "in", true, false),
        0xE6 => return decodeInOut(d, "out", true, true),
        0xE7 => return decodeInOut(d, "out", true, false),
        0xE8 => {
            const target = try d.rel32();
            try setOp(d, "call");
            d.instr.is_branch = true;
            d.instr.is_call = true;
            d.instr.target = target;
            try addOperand(d, .{ .rel = .{ .target = target } });
        },
        0xE9 => {
            const target = try d.rel32();
            try setOp(d, "jmp");
            d.instr.is_branch = true;
            d.instr.is_jump = true;
            d.instr.target = target;
            try addOperand(d, .{ .rel = .{ .target = target } });
        },
        0xEA => try setOp(d, "jmpf"),
        0xEB => {
            const target = try d.rel8();
            try setOp(d, "jmp");
            d.instr.is_branch = true;
            d.instr.is_jump = true;
            d.instr.target = target;
            try addOperand(d, .{ .rel = .{ .target = target } });
        },
        0xEC => return decodeInOut(d, "in", false, true),
        0xED => return decodeInOut(d, "in", false, false),
        0xEE => return decodeInOut(d, "out", false, true),
        0xEF => return decodeInOut(d, "out", false, false),
        0xF1 => try setOp(d, "int1"),
        0xF4 => try setOp(d, "hlt"),
        0xF5 => try setOp(d, "cmc"),
        0xF6, 0xF7 => return decodeGroup3(d, op),
        0xF8 => try setOp(d, "clc"),
        0xF9 => try setOp(d, "stc"),
        0xFA => try setOp(d, "cli"),
        0xFB => try setOp(d, "sti"),
        0xFC => try setOp(d, "cld"),
        0xFD => try setOp(d, "std"),
        0xFE => {
            const m = try d.modrm();
            try setOp(d, if (m.reg == 0) "inc" else "dec");
            try addOperand(d, operandRm(m, .b8, d.has_rex));
        },
        0xFF => {
            const m = try d.modrm();
            const names = [_][]const u8{ "inc", "dec", "call", "callf", "jmp", "jmpf", "push", "???" };
            const name = names[m.reg & 7];
            try setOp(d, name);
            if (m.reg == 2 or m.reg == 4) {
                d.instr.is_branch = true;
                if (m.reg == 2) d.instr.is_call = true else d.instr.is_jump = true;
            }
            try addOperand(d, operandRm(m, stackSize(d), d.has_rex));
        },
        else => try setOp(d, "db"),
    }
}

fn decodeGroup1(d: *Decoder, op: u8) Truncated!void {
    const m = try d.modrm();
    const names = [_][]const u8{ "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp" };
    const name = names[m.reg & 7];
    const size: Size = if (op == 0x80) .b8 else d.opSize();
    const width: u8 = if (op == 0x80) 8 else if (op == 0x83) 8 else if (size == .b16) 16 else 32;
    const v = if (op == 0x80 or op == 0x83) @as(u64, try d.byte()) else if (size == .b16) @as(u64, try d.read16()) else @as(u64, try d.read32());
    try setOp(d, name);
    try addOperand(d, operandRm(m, size, d.has_rex));
    try addComma(d);
    try addOperand(d, .{ .imm = .{ .value = v, .signed = op != 0x80, .width = width } });
}

fn decodeGroup2(d: *Decoder, op: u8) Truncated!void {
    const m = try d.modrm();
    const names = [_][]const u8{ "rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar" };
    const name = names[m.reg & 7];
    const size: Size = if (op == 0xC0 or op == 0xD0 or op == 0xD2) .b8 else d.opSize();
    const shift: ?u64 = switch (op) {
        0xC0, 0xC1 => try d.byte(),
        0xD0, 0xD1 => 1,
        0xD2, 0xD3 => null,
        else => null,
    };
    try setOp(d, name);
    try addOperand(d, operandRm(m, size, d.has_rex));
    if (op == 0xD2 or op == 0xD3) {
        try addComma(d);
        try addOperand(d, .{ .reg = .{ .code = 1, .size = .b8, .high8 = false } });
    } else if (shift) |s| {
        try addComma(d);
        try addOperand(d, .{ .imm = .{ .value = s, .signed = false, .width = 8 } });
    }
}

fn decodeGroup3(d: *Decoder, op: u8) Truncated!void {
    const m = try d.modrm();
    const names = [_][]const u8{ "test", "test", "not", "neg", "mul", "imul", "div", "idiv" };
    const name = names[m.reg & 7];
    const size: Size = if (op == 0xF6) .b8 else d.opSize();
    try setOp(d, name);
    try addOperand(d, operandRm(m, size, d.has_rex));
    if (m.reg & 7 == 0) {
        try addComma(d);
        const v = if (op == 0xF6) @as(u64, try d.byte()) else if (size == .b16) @as(u64, try d.read16()) else @as(u64, try d.read32());
        try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = if (op == 0xF6) 8 else if (size == .b16) 16 else 32 } });
    }
}

fn decodeInOut(d: *Decoder, name: []const u8, immediate: bool, byte: bool) Truncated!void {
    try setOp(d, name);
    const size: Size = if (byte) .b8 else d.opSize();
    try addOperand(d, .{ .reg = .{ .code = 0, .size = size, .high8 = false } });
    try addComma(d);
    if (immediate) {
        const v = try d.byte();
        try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
    } else {
        try addOperand(d, .{ .reg = .{ .code = 2, .size = .b16, .high8 = false } });
    }
}

fn decodeTwoByte(d: *Decoder) Truncated!void {
    const op = try d.byte();
    const p = savePrefix(d);
    clearPrefix(d);

    switch (op) {
        0x00 => return decodeGroup6(d),
        0x01 => return decodeGroup7(d),
        0x02, 0x03 => {
            const m = try d.modrm();
            try setOp(d, if (op == 0x02) "lar" else "lsl");
            try operandsRegRm(d, m, d.opSize(), d.opSize());
        },
        0x05 => try setOp(d, "syscall"),
        0x06 => try setOp(d, "clts"),
        0x07 => try setOp(d, "sysret"),
        0x08 => try setOp(d, "invd"),
        0x09 => try setOp(d, "wbinvd"),
        0x0B => try setOp(d, "ud2"),
        0x0D => {
            const m = try d.modrm();
            try setOp(d, "prefetch");
            try addOperand(d, operandRm(m, .b8, d.has_rex));
        },
        0x0F => try setOp(d, "3dnow"),
        0x10...0x17 => return decodeSseMov(d, op, p),
        0x18 => {
            const m = try d.modrm();
            try setOp(d, "prefetch");
            try addOperand(d, operandRm(m, .b8, d.has_rex));
        },
        0x19...0x1F => {
            if (op == 0x1E or op == 0x1F) {
                const m = try d.modrm();
                if (op == 0x1E and p.rep == 0xF3 and m.mod == 3 and m.reg == 7) {
                    try setOp(d, if (m.rm == 2) "endbr64" else if (m.rm == 3) "endbr32" else "nop");
                } else {
                    try setOp(d, "nop");
                    try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
                }
            } else {
                try setOp(d, "nop");
            }
        },
        0x20, 0x21, 0x22, 0x23 => {
            const m = try d.modrm();
            try setOp(d, "mov");
            if (op == 0x20 or op == 0x22) {
                try addOperand(d, .{ .reg = .{ .code = m.rm_ext, .size = if (op == 0x20 or op == 0x22) .cr else .dr, .high8 = false } });
                try addComma(d);
                try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, if (d.rexW()) .b64 else .b32), .high8 = false } });
            } else {
                try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, if (d.rexW()) .b64 else .b32), .high8 = false } });
                try addComma(d);
                try addOperand(d, .{ .reg = .{ .code = m.rm_ext, .size = if (op == 0x21 or op == 0x23) .dr else .cr, .high8 = false } });
            }
        },
        0x28...0x2F => return decodeSseMov(d, op, p),
        0x30 => try setOp(d, "wrmsr"),
        0x31 => try setOp(d, "rdtsc"),
        0x32 => try setOp(d, "rdmsr"),
        0x33 => try setOp(d, "rdpmc"),
        0x34 => try setOp(d, "sysenter"),
        0x35 => try setOp(d, "sysexit"),
        0x37 => try setOp(d, "getsec"),
        0x38 => return decodeThreeByte(d, 0x38, p),
        0x3A => return decodeThreeByte(d, 0x3A, p),
        0x40...0x4F => {
            const m = try d.modrm();
            const names = [_][]const u8{ "cmovo", "cmovno", "cmovb", "cmovae", "cmove", "cmovne", "cmovbe", "cmova", "cmovs", "cmovns", "cmovp", "cmovnp", "cmovl", "cmovge", "cmovle", "cmovg" };
            try setOp(d, names[op & 0xF]);
            try operandsRegRm(d, m, d.opSize(), d.opSize());
        },
        0x50...0x5F => return decodeSseMisc(d, op, p),
        0x60...0x6F => return decodeSseMmx(d, op, p),
        0x70...0x77 => return decodeSseShuffle(d, op, p),
        0x7C...0x7F => return decodeSseMov(d, op, p),
        0x80...0x8F => {
            const names = [_][]const u8{ "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg" };
            const target = try d.rel32();
            try setOp(d, names[op & 0xF]);
            d.instr.is_branch = true;
            d.instr.is_jump = true;
            d.instr.target = target;
            try addOperand(d, .{ .rel = .{ .target = target } });
        },
        0x90...0x9F => {
            const m = try d.modrm();
            const names = [_][]const u8{ "seto", "setno", "setb", "setae", "sete", "setne", "setbe", "seta", "sets", "setns", "setp", "setnp", "setl", "setge", "setle", "setg" };
            try setOp(d, names[op & 0xF]);
            try addOperand(d, operandRm(m, .b8, d.has_rex));
        },
        0xA0 => try setOp(d, "push fs"),
        0xA1 => try setOp(d, "pop fs"),
        0xA2 => try setOp(d, "cpuid"),
        0xA3, 0xAB, 0xB3, 0xBB => {
            const m = try d.modrm();
            const names = [_][]const u8{ "bt", "bts", "", "btr", "", "", "", "", "", "", "", "btc" };
            _ = names;
            const name = switch (op) {
                0xA3 => "bt",
                0xAB => "bts",
                0xB3 => "btr",
                0xBB => "btc",
                else => "bt",
            };
            try setOp(d, name);
            try operandsRmReg(d, m, d.opSize(), d.opSize());
        },
        0xA4, 0xA5, 0xAC, 0xAD => {
            const m = try d.modrm();
            const name = if (op == 0xA4 or op == 0xA5) "shld" else "shrd";
            try setOp(d, name);
            try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
            try addComma(d);
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, d.opSize()), .high8 = false } });
            try addComma(d);
            if (op == 0xA4 or op == 0xAC) {
                const v = try d.byte();
                try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
            } else {
                try addOperand(d, .{ .reg = .{ .code = 1, .size = .b8, .high8 = false } });
            }
        },
        0xA8 => try setOp(d, "push gs"),
        0xA9 => try setOp(d, "pop gs"),
        0xAA => try setOp(d, "rsm"),
        0xAE => return decodeGroup15(d),
        0xAF => {
            const m = try d.modrm();
            try setOp(d, "imul");
            try operandsRegRm(d, m, d.opSize(), d.opSize());
        },
        0xB0, 0xB1 => {
            const m = try d.modrm();
            try setOp(d, "cmpxchg");
            try operandsRmReg(d, m, if (op == 0xB0) .b8 else d.opSize(), if (op == 0xB0) .b8 else d.opSize());
        },
        0xB6, 0xB7, 0xBE, 0xBF => {
            const m = try d.modrm();
            const src: Size = if (op == 0xB6) .b8 else if (op == 0xB7) .b16 else if (op == 0xBE) .b8 else .b16;
            try setOp(d, if (op == 0xB6 or op == 0xB7) "movzx" else "movsx");
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, d.opSize()), .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, src, d.has_rex));
        },
        0xB8 => {
            if (d.rep == 0xF3) {
                const m = try d.modrm();
                try setOp(d, "popcnt");
                try operandsRegRm(d, m, d.opSize(), d.opSize());
            } else {
                const m = try d.modrm();
                try setOp(d, "jmpe");
                try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
            }
        },
        0xBA => {
            const m = try d.modrm();
            const names = [_][]const u8{ "", "", "", "", "bt", "bts", "btr", "btc" };
            try setOp(d, names[m.reg & 7]);
            try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
            try addComma(d);
            const v = try d.byte();
            try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        },
        0xBC, 0xBD => {
            const m = try d.modrm();
            try setOp(d, if (op == 0xBC) (if (d.rep == 0xF3) "tzcnt" else "bsf") else (if (d.rep == 0xF3) "lzcnt" else "bsr"));
            try operandsRegRm(d, m, d.opSize(), d.opSize());
        },
        0xC0, 0xC1 => {
            const m = try d.modrm();
            try setOp(d, "xadd");
            try operandsRmReg(d, m, if (op == 0xC0) .b8 else d.opSize(), if (op == 0xC0) .b8 else d.opSize());
        },
        0xC2 => return decodeSseCmp(d, p),
        0xC4, 0xC5, 0xC6 => return decodeSseShuffleImm(d, op, p),
        0xC3 => {
            const m = try d.modrm();
            try setOp(d, "movnti");
            try operandsRmReg(d, m, d.opSize(), d.opSize());
        },
        0xC8...0xCF => {
            try setOp(d, "bswap");
            try addOperand(d, .{ .reg = .{ .code = (op & 7) | (d.rexB() << 3), .size = regSize(d, d.opSize()), .high8 = false } });
        },
        0xD0...0xDF => return decodeSseMmx(d, op, p),
        0xE0...0xEF => return decodeSseMmx(d, op, p),
        0xF0...0xFF => return decodeSseMmx(d, op, p),
        else => try setOp(d, "db"),
    }
}

fn decodeThreeByte(d: *Decoder, escape: u8, p: PrefixState) Truncated!void {
    if (escape == 0x3A) {
        const m = try d.modrm();
        const v = try d.byte();
        try setOp(d, "p3");
        try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
        try addComma(d);
        try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        return;
    }
    _ = p;
    const m = try d.modrm();
    try setOp(d, "p38");
    try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
}

fn decodeGroup6(d: *Decoder) Truncated!void {
    const m = try d.modrm();
    const names = [_][]const u8{ "sldt", "str", "lldt", "ltr", "verr", "verw", "", "" };
    try setOp(d, names[m.reg & 7]);
    try addOperand(d, operandRm(m, .b16, d.has_rex));
}

fn decodeGroup7(d: *Decoder) Truncated!void {
    const m = try d.modrm();
    const names = [_][]const u8{ "sgdt", "sidt", "lgdt", "lidt", "smsw", "", "lmsw", "invlpg" };
    try setOp(d, names[m.reg & 7]);
    try addOperand(d, operandRm(m, d.opSize(), d.has_rex));
}

fn decodeGroup15(d: *Decoder) Truncated!void {
    const m = try d.modrm();
    const name: []const u8 = switch (m.reg & 7) {
        0 => "fxsave",
        1 => "fxrstor",
        2 => "ldmxcsr",
        3 => "stmxcsr",
        5 => if (m.mod == 3) "lfence" else "xrstor",
        6 => if (m.mod == 3) "mfence" else "xsave",
        7 => if (m.mod == 3) "sfence" else "clflush",
        else => "grp15",
    };
    try setOp(d, name);
    if (m.mod != 3 or (m.reg != 5 and m.reg != 6 and m.reg != 7)) {
        try addOperand(d, operandRm(m, .b8, d.has_rex));
    }
}

fn decodeSseMov(d: *Decoder, op: u8, p: PrefixState) Truncated!void {
    const m = try d.modrm();

    if (op >= 0x10 and op <= 0x17) {
        const name: []const u8 = switch (op) {
            0x10 => if (p.rep == 0xF3) "movss" else if (p.rep == 0xF2) "movsd" else if (p.opsize) "movupd" else "movups",
            0x11 => if (p.rep == 0xF3) "movss" else if (p.rep == 0xF2) "movsd" else if (p.opsize) "movupd" else "movups",
            0x12 => if (p.rep == 0xF3) "movsldup" else if (p.rep == 0xF2) "movddup" else if (p.opsize) "movlpd" else "movlps",
            0x13 => if (p.opsize) "movlpd" else "movlps",
            0x14 => if (p.rep == 0xF3) "unpcklps" else "unpcklpd",
            0x15 => if (p.rep == 0xF3) "unpckhps" else "unpckhpd",
            0x16 => if (p.rep == 0xF3) "movshdup" else if (p.opsize) "movhpd" else "movhps",
            0x17 => if (p.opsize) "movhpd" else "movhps",
            else => "mov",
        };
        try setOp(d, name);
        if (op == 0x11 or op == 0x13 or op == 0x17) {
            try addOperand(d, operandRm(m, .xmm, d.has_rex));
            try addComma(d);
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
        } else {
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, .xmm, d.has_rex));
        }
        restorePrefix(d, p);
        return;
    }

    const name: []const u8 = switch (op) {
        0x28 => if (p.opsize) "movapd" else "movaps",
        0x29 => if (p.opsize) "movapd" else "movaps",
        0x2A => if (p.rep == 0xF3) "cvtsi2ss" else if (p.rep == 0xF2) "cvtsi2sd" else if (p.opsize) "cvtpi2pd" else "cvtpi2ps",
        0x2B => if (p.opsize) "movntpd" else "movntps",
        0x2C => if (p.rep == 0xF3) "cvttss2si" else if (p.rep == 0xF2) "cvttsd2si" else if (p.opsize) "cvttpd2pi" else "cvttps2pi",
        0x2D => if (p.rep == 0xF3) "cvtss2si" else if (p.rep == 0xF2) "cvtsd2si" else if (p.opsize) "cvtpd2pi" else "cvtps2pi",
        0x2E => "ucomiss",
        0x2F => "comiss",
        else => "mov",
    };
    try setOp(d, name);
    if (op == 0x29 or op == 0x2B) {
        try addOperand(d, operandRm(m, .xmm, d.has_rex));
        try addComma(d);
        try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
    } else {
        try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
        try addComma(d);
        try addOperand(d, operandRm(m, .xmm, d.has_rex));
    }
    restorePrefix(d, p);
}

fn decodeSseMisc(d: *Decoder, op: u8, p: PrefixState) Truncated!void {
    const m = try d.modrm();
    const name: []const u8 = switch (op) {
        0x50 => "movmskps",
        0x51 => if (p.rep == 0xF3) "sqrtss" else if (p.rep == 0xF2) "sqrtsd" else if (p.opsize) "sqrtpd" else "sqrtps",
        0x52 => if (p.rep == 0xF3) "rsqrtss" else "rsqrtps",
        0x53 => if (p.rep == 0xF3) "rcpss" else "rcpps",
        0x54 => "andps",
        0x55 => "andnps",
        0x56 => "orps",
        0x57 => "xorps",
        0x58 => if (p.rep == 0xF3) "addss" else if (p.rep == 0xF2) "addsd" else if (p.opsize) "addpd" else "addps",
        0x59 => if (p.rep == 0xF3) "mulss" else if (p.rep == 0xF2) "mulsd" else if (p.opsize) "mulpd" else "mulps",
        0x5A => if (p.rep == 0xF3) "cvtss2sd" else if (p.rep == 0xF2) "cvtsd2ss" else if (p.opsize) "cvtpd2ps" else "cvtps2pd",
        0x5B => if (p.opsize) "cvtps2dq" else "cvtdq2ps",
        0x5C => if (p.rep == 0xF3) "subss" else if (p.rep == 0xF2) "subsd" else if (p.opsize) "subpd" else "subps",
        0x5D => if (p.rep == 0xF3) "minss" else if (p.rep == 0xF2) "minsd" else if (p.opsize) "minpd" else "minps",
        0x5E => if (p.rep == 0xF3) "divss" else if (p.rep == 0xF2) "divsd" else if (p.opsize) "divpd" else "divps",
        0x5F => if (p.rep == 0xF3) "maxss" else if (p.rep == 0xF2) "maxsd" else if (p.opsize) "maxpd" else "maxps",
        else => "sse",
    };
    try setOp(d, name);
    try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
    try addComma(d);
    try addOperand(d, operandRm(m, .xmm, d.has_rex));
    restorePrefix(d, p);
}

fn decodeSseMmx(d: *Decoder, op: u8, p: PrefixState) Truncated!void {
    const m = try d.modrm();
    const name: []const u8 = switch (op) {
        0x60 => "punpcklbw",
        0x61 => "punpcklwd",
        0x62 => "punpckldq",
        0x63 => "packsswb",
        0x64 => "pcmpgtb",
        0x65 => "pcmpgtw",
        0x66 => "pcmpgtd",
        0x67 => "packuswb",
        0x68 => "punpckhbw",
        0x69 => "punpckhwd",
        0x6A => "punpckhdq",
        0x6B => "packssdw",
        0x6C => if (p.opsize) "punpcklqdq" else "punpckldq",
        0x6D => if (p.opsize) "punpckhqdq" else "punpckhdq",
        0x6E => if (d.rexW()) "movq" else "movd",
        0x6F => if (p.opsize) "movdqa" else if (p.rep == 0xF3) "movdqu" else "movq",
        0x74 => "pcmpeqb",
        0x75 => "pcmpeqw",
        0x76 => "pcmpeqd",
        0x77 => "emms",
        0x7C => if (p.opsize) "haddpd" else "haddps",
        0x7D => if (p.opsize) "hsubpd" else "hsubps",
        0x7E => if (p.rep == 0xF3) "movq" else if (d.rexW()) "movq" else "movd",
        0x7F => if (p.opsize) "movdqa" else if (p.rep == 0xF3) "movdqu" else "movq",
        0xD0 => "addsubps",
        0xD1 => "psrlw",
        0xD2 => "psrld",
        0xD3 => "psrlq",
        0xD4 => "paddq",
        0xD5 => "pmullw",
        0xD6 => if (p.opsize) "movq" else "movq2dq",
        0xD7 => "pmovmskb",
        0xD8 => "psubusb",
        0xD9 => "psubusw",
        0xDA => "pminub",
        0xDB => "pand",
        0xDC => "paddusb",
        0xDD => "paddusw",
        0xDE => "pmaxub",
        0xDF => "pandn",
        0xE0 => "pavgb",
        0xE1 => "psraw",
        0xE2 => "psrad",
        0xE3 => "pavgw",
        0xE4 => "pmulhuw",
        0xE5 => "pmulhw",
        0xE6 => if (p.rep == 0xF3) "cvtdq2pd" else if (p.opsize) "cvttpd2dq" else "cvtpd2dq",
        0xE7 => "movntq",
        0xE8 => "psubsb",
        0xE9 => "psubsw",
        0xEA => "pminsw",
        0xEB => "por",
        0xEC => "paddsb",
        0xED => "paddsw",
        0xEE => "pmaxsw",
        0xEF => "pxor",
        0xF0 => if (p.rep == 0xF2) "lddqu" else "pshuf",
        0xF1 => "psrlw",
        0xF2 => "psrld",
        0xF3 => "psrlq",
        0xF4 => "pmuludq",
        0xF5 => "pmaddwd",
        0xF6 => "psadbw",
        0xF7 => "maskmovq",
        0xF8 => "psubb",
        0xF9 => "psubw",
        0xFA => "psubd",
        0xFB => "psubq",
        0xFC => "paddb",
        0xFD => "paddw",
        0xFE => "paddd",
        else => "sse",
    };
    try setOp(d, name);
    if (op == 0x77) {
        restorePrefix(d, p);
        return;
    }
    if ((op >= 0x6E and op <= 0x6F) or (op >= 0x7E and op <= 0x7F)) {
        if (op == 0x6E or op == 0x7E) {
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, if (d.rexW()) .b64 else .b32, d.has_rex));
        } else {
            try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
            try addComma(d);
            try addOperand(d, operandRm(m, .xmm, d.has_rex));
        }
    } else {
        try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
        try addComma(d);
        try addOperand(d, operandRm(m, .xmm, d.has_rex));
    }
    restorePrefix(d, p);
}

fn decodeSseShuffle(d: *Decoder, op: u8, p: PrefixState) Truncated!void {
    const m = try d.modrm();

    if (op == 0x77) {
        try setOp(d, "emms");
        restorePrefix(d, p);
        return;
    }

    if (op >= 0x71 and op <= 0x73) {
        try setOp(d, shiftGroupName(op, m.reg));
        try addOperand(d, operandRm(m, .xmm, d.has_rex));
        try addComma(d);
        const v = try d.byte();
        try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        restorePrefix(d, p);
        return;
    }

    const name: []const u8 = switch (op) {
        0x70 => if (p.opsize) "pshufd" else if (p.rep == 0xF3) "pshufhw" else if (p.rep == 0xF2) "pshuflw" else "pshufw",
        0x74 => "pcmpeqb",
        0x75 => "pcmpeqw",
        0x76 => "pcmpeqd",
        else => "sse",
    };
    try setOp(d, name);
    try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
    try addComma(d);
    try addOperand(d, operandRm(m, .xmm, d.has_rex));
    if (op == 0x70) {
        try addComma(d);
        const v = try d.byte();
        try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
    }
    restorePrefix(d, p);
}

fn shiftGroupName(op: u8, reg: u8) []const u8 {
    return switch (op) {
        0x71 => switch (reg & 7) {
            2 => "psrlw",
            4 => "psraw",
            6 => "psllw",
            else => "psrlw",
        },
        0x72 => switch (reg & 7) {
            2 => "psrld",
            4 => "psrad",
            6 => "pslld",
            else => "psrld",
        },
        0x73 => switch (reg & 7) {
            2 => "psrlq",
            3 => "psrldq",
            6 => "psllq",
            7 => "pslldq",
            else => "psrlq",
        },
        else => "psrl",
    };
}

fn decodeSseCmp(d: *Decoder, p: PrefixState) Truncated!void {
    const m = try d.modrm();
    const v = try d.byte();
    try setOp(d, if (p.rep == 0xF3) "cmpss" else if (p.rep == 0xF2) "cmpsd" else if (p.opsize) "cmppd" else "cmpps");
    try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
    try addComma(d);
    try addOperand(d, operandRm(m, .xmm, d.has_rex));
    try addComma(d);
    try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
    restorePrefix(d, p);
}


fn decodeSseShuffleImm(d: *Decoder, op: u8, p: PrefixState) Truncated!void {
    const m = try d.modrm();
    const v = try d.byte();
    const name: []const u8 = switch (op) {
        0xC4 => "pinsrw",
        0xC5 => "pextrw",
        0xC6 => if (p.opsize) "shufpd" else "shufps",
        else => "sse",
    };
    try setOp(d, name);
    if (op == 0xC5) {
        try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .b32, .high8 = false } });
        try addComma(d);
        try addOperand(d, .{ .reg = .{ .code = m.rm_ext, .size = .xmm, .high8 = false } });
        try addComma(d);
        try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
        restorePrefix(d, p);
        return;
    }
    try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = .xmm, .high8 = false } });
    try addComma(d);
    try addOperand(d, operandRm(m, if (op == 0xC4) .b16 else .xmm, d.has_rex));
    try addComma(d);
    try addOperand(d, .{ .imm = .{ .value = v, .signed = false, .width = 8 } });
    restorePrefix(d, p);
}

fn decodeX87(d: *Decoder, op: u8) Truncated!void {
    const m = try d.modrm();
    const name: []const u8 = switch (op) {
        0xD8 => "fadd",
        0xD9 => switch (m.reg & 7) {
            0 => "fld",
            1 => "fxch",
            2 => "fst",
            3 => "fstp",
            4 => "fldenv",
            5 => "fldcw",
            6 => "fnstenv",
            7 => "fnstcw",
            else => "fpu",
        },
        0xDA => "fcmov",
        0xDB => switch (m.reg & 7) {
            0 => "fild",
            2 => "fist",
            3 => "fistp",
            5 => "fld",
            7 => "fstp",
            else => "fpu",
        },
        0xDC => "fadd",
        0xDD => switch (m.reg & 7) {
            0 => "ffree",
            2 => "fst",
            3 => "fstp",
            4 => "frstor",
            6 => "fnsave",
            7 => "fnstsw",
            else => "fpu",
        },
        0xDE => "faddp",
        0xDF => switch (m.reg & 7) {
            0 => "ffreep",
            5 => "fild",
            7 => "fistp",
            else => "fpu",
        },
        else => "fpu",
    };
    try setOp(d, name);
    if (m.mod == 3) {
        var tx_buf: [16]u8 = @splat(0);
        const s = std.fmt.bufPrint(&tx_buf, "st({d})", .{m.rm & 7}) catch "st";
        try addOperand(d, .{ .str = s });
    } else {
        try addOperand(d, operandRm(m, .b32, d.has_rex));
    }
}

fn decodeVex(d: *Decoder, kind: u2) Truncated!void {
    var map: u8 = 1;
    var pp: u8 = 0;
    var w = false;
    var l = false;
    var vvvv: u8 = 0;

    if (kind == 2) {
        const b1 = try d.byte();
        pp = b1 & 3;
        l = (b1 & 4) != 0;
        vvvv = (~(b1 >> 3)) & 0xF;
    } else {
        const b1 = try d.byte();
        const b2 = try d.byte();
        map = b1 & 0x1F;
        w = (b2 & 0x80) != 0;
        pp = b2 & 3;
        l = (b2 & 4) != 0;
        vvvv = (~(b2 >> 3)) & 0xF;
    }

    const op = try d.byte();
    const has_modrm = if (map == 1) sseNeedsModrm(op) else true;

    var m: ?ModRM = null;
    if (has_modrm) m = try d.modrm();

    const imm8 = vexHasImm8(map, op);
    var imm: u8 = 0;
    if (imm8) imm = try d.byte();

    var tx: Text = .{ .buf = &d.instr.text };
    tx.add("v");
    tx.add(vexName(map, op, pp, w));

    if (m) |mi| {
        const vec: Size = if (l) .ymm else .xmm;
        tx.add(" ");
        if (map == 1 and (op == 0x6E or op == 0x7E)) {
            try appendReg(&tx, mi.reg_ext, if (op == 0x6E) vec else .b32, false);
            tx.add(", ");
            if (mi.mod == 3) {
                try appendReg(&tx, mi.rm_ext, if (w) .b64 else .b32, false);
            } else {
                try appendMem(&tx, mi.mem.?, false);
            }
        } else if (isVexTwoOperand(map, op)) {
            try appendReg(&tx, mi.reg_ext, vec, false);
            tx.add(", ");
            try appendVexRm(&tx, mi, vexSourceSize(map, op, vec));
        } else {
            try appendReg(&tx, mi.reg_ext, vec, false);
            tx.add(", ");
            try appendReg(&tx, vvvv, vec, false);
            tx.add(", ");
            try appendVexRm(&tx, mi, vexSourceSize(map, op, vec));
        }
        if (imm8) tx.print(", 0x{x}", .{imm});
    } else if (imm8) {
        tx.print(" 0x{x}", .{imm});
    }

    d.instr.text_len = @intCast(tx.len);

    if (map == 1 and (op >= 0x80 and op <= 0x8F)) {
        d.instr.is_branch = true;
        d.instr.is_jump = true;
    }
}

fn isVexTwoOperand(map: u8, op: u8) bool {
    if (map == 1) {
        return switch (op) {
            0x10...0x17, 0x28...0x2F, 0x50...0x53, 0x5A, 0x5B, 0x6E, 0x6F, 0x70...0x73, 0x7E, 0x7F, 0xE6, 0xE7 => true,
            else => false,
        };
    }
    if (map == 2) {
        return switch (op) {
            0x18, 0x19, 0x1A, 0x2A, 0x58, 0x59, 0x5A, 0x78, 0x79 => true,
            else => false,
        };
    }
    return false;
}

fn vexSourceSize(map: u8, op: u8, vec: Size) Size {
    if (map == 1 and (op == 0x6E or op == 0x7E)) return vec;
    if (map == 2) {
        return switch (op) {
            0x18, 0x19, 0x1A, 0x58, 0x59, 0x5A, 0x78, 0x79 => .xmm,
            else => vec,
        };
    }
    return vec;
}

fn appendVexRm(tx: *Text, m: ModRM, size: Size) Truncated!void {
    if (m.mod == 3) {
        try appendReg(tx, m.rm_ext, size, false);
    } else {
        try appendMem(tx, m.mem.?, false);
    }
}

fn vexName(map: u8, op: u8, pp: u8, w: bool) []const u8 {
    if (map == 1) return map1Name(op, pp, w);
    if (map == 2) return switch (op) {
        0x00 => "pshufb",
        0x01 => "phaddw",
        0x02 => "phaddd",
        0x03 => "phaddsw",
        0x04 => "pmaddubsw",
        0x05 => "phsubw",
        0x06 => "phsubd",
        0x07 => "phsubsw",
        0x08 => "psignb",
        0x09 => "psignw",
        0x0A => "psignd",
        0x0B => "pmulhrsw",
        0x0C => "permilps",
        0x0D => "permilpd",
        0x0E => "testps",
        0x0F => "testpd",
        0x13 => "cvtph2ps",
        0x16 => "permps",
        0x17 => "ptest",
        0x18 => "broadcastss",
        0x19 => "broadcastsd",
        0x1A => "broadcastf128",
        0x1C => "pabsb",
        0x1D => "pabsw",
        0x1E => "pabsd",
        0x20 => "pmovsxbw",
        0x21 => "pmovsxbd",
        0x22 => "pmovsxbq",
        0x23 => "pmovsxwd",
        0x24 => "pmovsxwq",
        0x25 => "pmovsxdq",
        0x28 => "pmuldq",
        0x29 => "pcmpeqq",
        0x2A => "movntdqa",
        0x2B => "packusdw",
        0x30 => "pmovzxbw",
        0x31 => "pmovzxbd",
        0x32 => "pmovzxbq",
        0x33 => "pmovzxwd",
        0x34 => "pmovzxwq",
        0x35 => "pmovzxdq",
        0x36 => "permd",
        0x37 => "pcmpgtq",
        0x38 => "pminsb",
        0x39 => "pminsd",
        0x3A => "pminuw",
        0x3B => "pminud",
        0x3C => "pmaxsb",
        0x3D => "pmaxsd",
        0x3E => "pmaxuw",
        0x3F => "pmaxud",
        0x40 => "pmulld",
        0x41 => "phminposuw",
        0x45 => "psrlvd",
        0x46 => "psrlvq",
        0x47 => "psllvd",
        0x48 => "psllvq",
        0x58 => "pbroadcastd",
        0x59 => "pbroadcastq",
        0x5A => "broadcasti128",
        0x78 => "pbroadcastb",
        0x79 => "pbroadcastw",
        0x8C => "pmaskmovd",
        0x8E => "pmaskmovq",
        0xDB => "aesimc",
        0xDC => "aesenc",
        0xDD => "aesenclast",
        0xDE => "aesdec",
        0xDF => "aesdeclast",
        else => "op",
    };
    if (map == 3) return switch (op) {
        0x00 => "permq",
        0x01 => "permpd",
        0x02 => "pblendd",
        0x04 => "permilps",
        0x05 => "permilpd",
        0x06 => "perm2f128",
        0x08 => "roundps",
        0x09 => "roundpd",
        0x0A => "roundss",
        0x0B => "roundsd",
        0x0C => "blendps",
        0x0D => "blendpd",
        0x0E => "pblendw",
        0x0F => "palignr",
        0x14 => "pextrb",
        0x15 => "pextrw",
        0x16 => "pextrd",
        0x17 => "pextrq",
        0x18 => "insertf128",
        0x19 => "extractf128",
        0x1D => "cvtps2ph",
        0x20 => "pinsrb",
        0x21 => "insertps",
        0x22 => "pinsrd",
        0x23 => "pinsrq",
        0x38 => "inserti128",
        0x39 => "extracti128",
        0x40 => "dpps",
        0x41 => "dppd",
        0x42 => "mpsadbw",
        0x44 => "pclmulqdq",
        0x46 => "perm2i128",
        0x4A => "blendvps",
        0x4B => "blendvpd",
        0x4C => "pblendvb",
        0x60 => "pcmpestrm",
        0x61 => "pcmpestri",
        0x62 => "pcmpistrm",
        0x63 => "pcmpistri",
        else => "op",
    };
    return "op";
}

fn map1Name(op: u8, pp: u8, w: bool) []const u8 {
    return switch (op) {
        0x10 => if (pp == 2) "movss" else if (pp == 3) "movsd" else if (pp == 1) "movupd" else "movups",
        0x11 => if (pp == 2) "movss" else if (pp == 3) "movsd" else if (pp == 1) "movupd" else "movups",
        0x12 => if (pp == 2) "movsldup" else if (pp == 3) "movddup" else if (pp == 1) "movlpd" else "movlps",
        0x13 => if (pp == 1) "movlpd" else "movlps",
        0x14 => if (pp == 1) "unpcklpd" else "unpcklps",
        0x15 => if (pp == 1) "unpckhpd" else "unpckhps",
        0x16 => if (pp == 2) "movshdup" else if (pp == 1) "movhpd" else "movhps",
        0x17 => if (pp == 1) "movhpd" else "movhps",
        0x28 => if (pp == 1) "movapd" else "movaps",
        0x29 => if (pp == 1) "movapd" else "movaps",
        0x2A => if (pp == 2) "cvtsi2ss" else if (pp == 3) "cvtsi2sd" else if (pp == 1) "cvtpi2pd" else "cvtpi2ps",
        0x2B => if (pp == 1) "movntpd" else "movntps",
        0x2C => if (pp == 2) "cvttss2si" else if (pp == 3) "cvttsd2si" else if (pp == 1) "cvttpd2pi" else "cvttps2pi",
        0x2D => if (pp == 2) "cvtss2si" else if (pp == 3) "cvtsd2si" else if (pp == 1) "cvtpd2pi" else "cvtps2pi",
        0x2E => if (pp == 1) "ucomisd" else "ucomiss",
        0x2F => if (pp == 1) "comisd" else "comiss",
        0x50 => if (pp == 1) "movmskpd" else "movmskps",
        0x51 => if (pp == 2) "sqrtss" else if (pp == 3) "sqrtsd" else if (pp == 1) "sqrtpd" else "sqrtps",
        0x52 => if (pp == 2) "rsqrtss" else "rsqrtps",
        0x53 => if (pp == 2) "rcpss" else "rcpps",
        0x54 => if (pp == 1) "andpd" else "andps",
        0x55 => if (pp == 1) "andnpd" else "andnps",
        0x56 => if (pp == 1) "orpd" else "orps",
        0x57 => if (pp == 1) "xorpd" else "xorps",
        0x58 => if (pp == 2) "addss" else if (pp == 3) "addsd" else if (pp == 1) "addpd" else "addps",
        0x59 => if (pp == 2) "mulss" else if (pp == 3) "mulsd" else if (pp == 1) "mulpd" else "mulps",
        0x5A => if (pp == 2) "cvtss2sd" else if (pp == 3) "cvtsd2ss" else if (pp == 1) "cvtpd2ps" else "cvtps2pd",
        0x5B => if (pp == 2) "cvttps2dq" else if (pp == 1) "cvtps2dq" else "cvtdq2ps",
        0x5C => if (pp == 2) "subss" else if (pp == 3) "subsd" else if (pp == 1) "subpd" else "subps",
        0x5D => if (pp == 2) "minss" else if (pp == 3) "minsd" else if (pp == 1) "minpd" else "minps",
        0x5E => if (pp == 2) "divss" else if (pp == 3) "divsd" else if (pp == 1) "divpd" else "divps",
        0x5F => if (pp == 2) "maxss" else if (pp == 3) "maxsd" else if (pp == 1) "maxpd" else "maxps",
        0x60 => "punpcklbw",
        0x61 => "punpcklwd",
        0x62 => "punpckldq",
        0x63 => "packsswb",
        0x64 => "pcmpgtb",
        0x65 => "pcmpgtw",
        0x66 => "pcmpgtd",
        0x67 => "packuswb",
        0x68 => "punpckhbw",
        0x69 => "punpckhwd",
        0x6A => "punpckhdq",
        0x6B => "packssdw",
        0x6C => if (pp == 1) "punpcklqdq" else "punpckldq",
        0x6D => if (pp == 1) "punpckhqdq" else "punpckhdq",
        0x6E => if (w) "movq" else "movd",
        0x6F => if (pp == 1) "movdqa" else if (pp == 2) "movdqu" else "movq",
        0x70 => if (pp == 1) "pshufd" else if (pp == 2) "pshufhw" else if (pp == 3) "pshuflw" else "pshufw",
        0x71 => if (pp == 1) "psrlw" else if (pp == 2) "psraw" else if (pp == 3) "psllw" else "psrlw",
        0x72 => if (pp == 1) "psrld" else if (pp == 2) "psrad" else if (pp == 3) "pslld" else "psrld",
        0x73 => if (pp == 1) "psrlq" else if (pp == 2) "psrldq" else if (pp == 3) "psllq" else "psrlq",
        0x74 => "pcmpeqb",
        0x75 => "pcmpeqw",
        0x76 => "pcmpeqd",
        0x77 => "emms",
        0x7C => if (pp == 1) "haddpd" else "haddps",
        0x7D => if (pp == 1) "hsubpd" else "hsubps",
        0x7E => if (pp == 2) "movq" else if (w) "movq" else "movd",
        0x7F => if (pp == 1) "movdqa" else if (pp == 2) "movdqu" else "movq",
        0xC2 => if (pp == 2) "cmpss" else if (pp == 3) "cmpsd" else if (pp == 1) "cmppd" else "cmpps",
        0xC4 => "pinsrw",
        0xC5 => "pextrw",
        0xC6 => if (pp == 1) "shufpd" else "shufps",
        0xD0 => if (pp == 1) "addsubpd" else "addsubps",
        0xD1 => "psrlw",
        0xD2 => "psrld",
        0xD3 => "psrlq",
        0xD4 => "paddq",
        0xD5 => "pmullw",
        0xD6 => if (pp == 1) "movq" else "movq2dq",
        0xD7 => "pmovmskb",
        0xD8 => "psubusb",
        0xD9 => "psubusw",
        0xDA => "pminub",
        0xDB => "pand",
        0xDC => "paddusb",
        0xDD => "paddusw",
        0xDE => "pmaxub",
        0xDF => "pandn",
        0xE0 => "pavgb",
        0xE1 => "psraw",
        0xE2 => "psrad",
        0xE3 => "pavgw",
        0xE4 => "pmulhuw",
        0xE5 => "pmulhw",
        0xE6 => if (pp == 2) "cvtdq2pd" else if (pp == 1) "cvttpd2dq" else "cvtpd2dq",
        0xE7 => "movntq",
        0xE8 => "psubsb",
        0xE9 => "psubsw",
        0xEA => "pminsw",
        0xEB => "por",
        0xEC => "paddsb",
        0xED => "paddsw",
        0xEE => "pmaxsw",
        0xEF => "pxor",
        0xF0 => if (pp == 3) "lddqu" else if (pp == 2) "pshufhw" else "pshufb",
        0xF1 => "psrlw",
        0xF2 => "psrld",
        0xF3 => "psrlq",
        0xF4 => "pmuludq",
        0xF5 => "pmaddwd",
        0xF6 => "psadbw",
        0xF7 => "maskmovq",
        0xF8 => "psubb",
        0xF9 => "psubw",
        0xFA => "psubd",
        0xFB => "psubq",
        0xFC => "paddb",
        0xFD => "paddw",
        0xFE => "paddd",
        else => "op",
    };
}

fn sseNeedsModrm(op: u8) bool {
    return switch (op) {
        0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x77, 0xA2 => false,
        else => true,
    };
}

fn vexHasImm8(map: u8, op: u8) bool {
    if (map == 3) return true;
    if (map == 1) {
        return switch (op) {
            0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5, 0xC6 => true,
            else => false,
        };
    }
    return false;
}

fn appendVmOperand(tx: *Text, m: ModRM, w: bool, pp: u8) !void {
    _ = w;
    _ = pp;
    if (m.mod == 3) {
        var buf: [8]u8 = @splat(0);
        const s = std.fmt.bufPrint(&buf, "xmm{d}", .{m.reg_ext}) catch "xmm";
        tx.add(s);
    } else {
        const mem = m.mem.?;
        try appendMem(tx, mem, false);
    }
}

fn decodeEvex(d: *Decoder) Truncated!void {
    _ = try d.byte();
    const b1 = try d.byte();
    _ = try d.byte();
    const map = b1 & 7;
    const op = try d.byte();

    const has_modrm = if (map == 1) sseNeedsModrm(op) else true;
    if (has_modrm) {
        const m = try d.modrm();
        _ = m;
    }
    if (vexHasImm8(map, op)) _ = try d.byte();

    var tx: Text = .{ .buf = &d.instr.text };
    tx.print("evex.{x}.{x}", .{ map, op });
}

fn setOp(d: *Decoder, name: []const u8) Truncated!void {
    d.instr.text_len = 0;
    var tx: Text = .{ .buf = &d.instr.text };
    if (d.lock) tx.add("lock ");
    if (d.rep == 0xF3 and isStringOp(name)) tx.add("rep ");
    if (d.rep == 0xF2 and isStringOp(name)) tx.add("repne ");
    tx.add(name);
    d.instr.text_len = @intCast(tx.len);
}

fn isStringOp(name: []const u8) bool {
    if (name.len == 0) return false;
    return std.mem.eql(u8, name, "movsb") or std.mem.eql(u8, name, "movsw") or
        std.mem.eql(u8, name, "movsd") or std.mem.eql(u8, name, "movsq") or
        std.mem.eql(u8, name, "stosb") or std.mem.eql(u8, name, "stosw") or
        std.mem.eql(u8, name, "stosd") or std.mem.eql(u8, name, "stosq") or
        std.mem.eql(u8, name, "lodsb") or std.mem.eql(u8, name, "lodsw") or
        std.mem.eql(u8, name, "lodsd") or std.mem.eql(u8, name, "lodsq") or
        std.mem.eql(u8, name, "cmpsb") or std.mem.eql(u8, name, "cmpsw") or
        std.mem.eql(u8, name, "cmpsd") or std.mem.eql(u8, name, "cmpsq") or
        std.mem.eql(u8, name, "scasb") or std.mem.eql(u8, name, "scasw") or
        std.mem.eql(u8, name, "scasd") or std.mem.eql(u8, name, "scasq");
}

fn stackSize(d: *const Decoder) Size {
    return if (d.opsize) .b16 else .b64;
}

fn regSize(d: *const Decoder, size: Size) Size {
    if (size == .b64 and !d.rexW() and !d.opsize) return .b32;
    return size;
}

fn addComma(d: *Decoder) Truncated!void {
    var tx: Text = .{ .buf = &d.instr.text };
    tx.len = d.instr.text_len;
    tx.add(", ");
    d.instr.text_len = @intCast(tx.len);
}

fn addOperand(d: *Decoder, op: Operand) Truncated!void {
    var tx: Text = .{ .buf = &d.instr.text };
    tx.len = d.instr.text_len;
    if (tx.len > 0 and tx.buf[tx.len - 1] != ' ') tx.ch(' ');
    try appendOperand(&tx, op, d.has_rex);
    d.instr.text_len = @intCast(tx.len);
}

fn operandsRmReg(d: *Decoder, m: ModRM, rm_size: Size, reg_size: Size) Truncated!void {
    try addOperand(d, operandRm(m, rm_size, d.has_rex));
    try addComma(d);
    try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, reg_size), .high8 = hasHigh8(d, m.reg_ext, reg_size) } });
}

fn operandsRegRm(d: *Decoder, m: ModRM, reg_size: Size, rm_size: Size) Truncated!void {
    try addOperand(d, .{ .reg = .{ .code = m.reg_ext, .size = regSize(d, reg_size), .high8 = hasHigh8(d, m.reg_ext, reg_size) } });
    try addComma(d);
    try addOperand(d, operandRm(m, rm_size, d.has_rex));
}

fn hasHigh8(d: *const Decoder, code: u8, size: Size) bool {
    return size == .b8 and !d.has_rex and (code & 7) >= 4;
}

fn operandRm(m: ModRM, size: Size, has_rex: bool) Operand {
    if (m.mod == 3) {
        return .{ .reg = .{ .code = m.rm_ext, .size = size, .high8 = size == .b8 and !has_rex and (m.rm_ext & 7) >= 4 } };
    }
    return .{ .mem = m.mem.? };
}

fn appendOperand(tx: *Text, op: Operand, has_rex: bool) Truncated!void {
    switch (op) {
        .reg => |r| try appendReg(tx, r.code, r.size, r.high8),
        .mem => |mem| try appendMem(tx, mem, false),
        .imm => |imm| {
            if (imm.signed and imm.width == 8) {
                const v: i8 = @bitCast(@as(u8, @truncate(imm.value)));
                if (v < 0) {
                    tx.print("-0x{x}", .{@as(u64, @intCast(-@as(i64, v)))});
                    return;
                }
            }
            if (imm.signed and (imm.width == 32 or imm.width == 16)) {
                const v: i32 = @bitCast(@as(u32, @truncate(imm.value)));
                if (v < 0) {
                    tx.print("-0x{x}", .{@as(u64, @intCast(-@as(i64, v)))});
                    return;
                }
            }
            tx.print("0x{x}", .{imm.value});
            _ = has_rex;
        },
        .rel => |r| tx.print("0x{x}", .{r.target}),
        .str => |s| tx.add(s),
    }
}

fn appendReg(tx: *Text, code: u8, size: Size, high8: bool) Truncated!void {
    const names8 = [_][]const u8{ "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b" };
    const high8_names = [_][]const u8{ "ah", "ch", "dh", "bh" };
    const names16 = [_][]const u8{ "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w" };
    const names32 = [_][]const u8{ "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d" };
    const names64 = [_][]const u8{ "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    const sreg_names = [_][]const u8{ "es", "cs", "ss", "ds", "fs", "gs", "?", "?" };
    const cr_names = [_][]const u8{ "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11", "cr12", "cr13", "cr14", "cr15" };
    const dr_names = [_][]const u8{ "dr0", "dr1", "dr2", "dr3", "dr4", "dr5", "dr6", "dr7", "dr8", "dr9", "dr10", "dr11", "dr12", "dr13", "dr14", "dr15" };

    switch (size) {
        .b8 => {
            if (high8) {
                const idx = code & 7;
                tx.add(if (idx < 4) high8_names[idx] else "?");
            } else {
                tx.add(if (code < 16) names8[code] else "?");
            }
        },
        .b16 => tx.add(if (code < 16) names16[code] else "?"),
        .b32 => tx.add(if (code < 16) names32[code] else "?"),
        .b64 => tx.add(if (code < 16) names64[code] else "?"),
        .xmm => tx.print("xmm{d}", .{code}),
        .ymm => tx.print("ymm{d}", .{code}),
        .zmm => tx.print("zmm{d}", .{code}),
        .mm => tx.print("mm{d}", .{code & 7}),
        .st => tx.print("st({d})", .{code & 7}),
        .sreg => tx.add(if ((code & 7) < sreg_names.len) sreg_names[code & 7] else "?"),
        .cr => tx.add(if (code < cr_names.len) cr_names[code] else "?"),
        .dr => tx.add(if (code < dr_names.len) dr_names[code] else "?"),
    }
}

fn appendMem(tx: *Text, mem: Mem, _: bool) Truncated!void {
    if (mem.seg) |seg| {
        tx.add(switch (seg) {
            0x2E => "cs:",
            0x36 => "ss:",
            0x3E => "ds:",
            0x26 => "es:",
            0x64 => "fs:",
            0x65 => "gs:",
            else => "",
        });
    }
    tx.ch('[');

    var wrote = false;
    if (mem.rip_rel) {
        tx.add("rip");
        wrote = true;
    } else if (mem.base) |base| {
        try appendReg(tx, base, .b64, false);
        wrote = true;
    }

    if (mem.index) |index| {
        if (wrote) tx.add("+");
        try appendReg(tx, index, .b64, false);
        if (mem.scale != 1) tx.print("*{d}", .{mem.scale});
        wrote = true;
    }

    if (mem.has_disp) {
        const disp = mem.disp;
        if (wrote) {
            if (disp < 0) {
                tx.print("-0x{x}", .{@as(u64, @intCast(-disp))});
            } else if (disp > 0) {
                tx.print("+0x{x}", .{@as(u64, @intCast(disp))});
            }
        } else {
            const v: u64 = @bitCast(disp);
            tx.print("0x{x}", .{v});
        }
    }

    tx.ch(']');
}

fn formatInstruction(d: *Decoder, tx: *Text) Truncated!void {
    tx.len = d.instr.text_len;
    if (tx.len == 0) {
        tx.print("db 0x{x}", .{d.bytes[0]});
    }
}

test "decode common instructions" {
    const cases = [_]struct { bytes: []const u8, text: []const u8 }{
        .{ .bytes = &.{ 0x90 }, .text = "nop" },
        .{ .bytes = &.{ 0xC3 }, .text = "ret" },
        .{ .bytes = &.{ 0xCC }, .text = "int3" },
        .{ .bytes = &.{ 0x55 }, .text = "push rbp" },
        .{ .bytes = &.{ 0x48, 0x89, 0xE5 }, .text = "mov rbp, rsp" },
        .{ .bytes = &.{ 0x48, 0x83, 0xEC, 0x20 }, .text = "sub rsp, 0x20" },
        .{ .bytes = &.{ 0xE8, 0x10, 0x00, 0x00, 0x00 }, .text = "call 0x15" },
        .{ .bytes = &.{ 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00 }, .text = "mov rax, [rip+0x10]" },
        .{ .bytes = &.{ 0xB8, 0x2A, 0x00, 0x00, 0x00 }, .text = "mov eax, 0x2a" },
        .{ .bytes = &.{ 0x0F, 0x05 }, .text = "syscall" },
        .{ .bytes = &.{ 0x75, 0xFE }, .text = "jne 0x0" },
        .{ .bytes = &.{ 0xF3, 0x0F, 0x1E, 0xFA }, .text = "endbr64" },
        .{ .bytes = &.{ 0x66, 0x0F, 0x72, 0xF1, 0x01 }, .text = "pslld xmm1, 0x1" },
        .{ .bytes = &.{ 0x66, 0x0F, 0xC6, 0xC0, 0x01 }, .text = "shufpd xmm0, xmm0, 0x1" },
        .{ .bytes = &.{ 0xC5, 0xF9, 0x6E, 0xD2 }, .text = "vmovd xmm2, edx" },
        .{ .bytes = &.{ 0xC5, 0xF5, 0xFE, 0xCA }, .text = "vpaddd ymm1, ymm1, ymm2" },
    };
    for (cases) |case| {
        const insn = try decode(case.bytes, 0);
        try std.testing.expectEqualStrings(case.text, insn.mnemonic());
        try std.testing.expectEqual(@as(u8, @intCast(case.bytes.len)), insn.length);
    }
}
