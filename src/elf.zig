const std = @import("std");

pub const ET_EXEC = 2;
pub const ET_DYN = 3;

pub const PT_LOAD = 1;

pub const SHT_SYMTAB = 2;
pub const SHT_STRTAB = 3;
pub const SHT_DYNSYM = 11;

pub const STT_NOTYPE = 0;
pub const STT_OBJECT = 1;
pub const STT_FUNC = 2;

pub const PF_X = 1;
pub const PF_W = 2;
pub const PF_R = 4;

pub const Symbol = struct {
    name: []const u8,
    value: u64,
    size: u64,
    kind: u8,
    bind: u8,
    shndx: u16,
};

pub const Section = struct {
    name: []const u8,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    entsize: u64,
    link: u32,
    info: u32,
};

pub const Segment = struct {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
};

pub const Error = error{
    NotElf,
    NotElf64,
    NotLittleEndian,
    NotX86_64,
    Truncated,
    BadOffset,
};

pub const Elf = struct {
    data: []const u8,
    entry: u64,
    elf_type: u16,
    phoff: u64,
    phnum: u16,
    shoff: u64,
    shnum: u16,
    shstrndx: u16,
    segments: []Segment,
    sections: []Section,
    symbols: []Symbol,

    pub fn init(allocator: std.mem.Allocator, data: []const u8) !Elf {
        if (data.len < 64) return Error.Truncated;
        if (!std.mem.eql(u8, data[0..4], "\x7fELF")) return Error.NotElf;
        if (data[4] != 2) return Error.NotElf64;
        if (data[5] != 1) return Error.NotLittleEndian;

        const machine = try readU16(data, 18);
        if (machine != 62) return Error.NotX86_64;

        const elf_type = try readU16(data, 16);
        const entry = try readU64(data, 24);
        const phoff = try readU64(data, 32);
        const shoff = try readU64(data, 40);
        const phentsize = try readU16(data, 54);
        const phnum = try readU16(data, 56);
        const shentsize = try readU16(data, 58);
        const shnum = try readU16(data, 60);
        const shstrndx = try readU16(data, 62);

        var segments = try allocator.alloc(Segment, phnum);
        errdefer allocator.free(segments);

        var i: usize = 0;
        while (i < phnum) : (i += 1) {
            if (phentsize < 56) return Error.Truncated;
            const off = phoff + i * phentsize;
            segments[i] = .{
                .kind = try readU32(data, off),
                .flags = try readU32(data, off + 4),
                .offset = try readU64(data, off + 8),
                .vaddr = try readU64(data, off + 16),
                .filesz = try readU64(data, off + 32),
                .memsz = try readU64(data, off + 40),
            };
        }

        var symbols = std.ArrayList(Symbol).empty;
        errdefer symbols.deinit(allocator);

        var sections = std.ArrayList(Section).empty;
        errdefer sections.deinit(allocator);

        if (shnum > 0 and shoff != 0 and shentsize >= 64) {
            try parseSections(allocator, data, shoff, shentsize, shnum, shstrndx, &sections);
            try parseSymbols(allocator, data, shoff, shentsize, shnum, &symbols);
        }

        const owned = try symbols.toOwnedSlice(allocator);
        errdefer allocator.free(owned);
        std.mem.sort(Symbol, owned, {}, symbolLessThan);

        const owned_sections = try sections.toOwnedSlice(allocator);
        errdefer allocator.free(owned_sections);

        return .{
            .data = data,
            .entry = entry,
            .elf_type = elf_type,
            .phoff = phoff,
            .phnum = phnum,
            .shoff = shoff,
            .shnum = shnum,
            .shstrndx = shstrndx,
            .segments = segments,
            .sections = owned_sections,
            .symbols = owned,
        };
    }

    pub fn deinit(self: *Elf, allocator: std.mem.Allocator) void {
        allocator.free(self.segments);
        allocator.free(self.sections);
        allocator.free(self.symbols);
        self.* = undefined;
    }

    pub fn findSection(self: Elf, name: []const u8) ?Section {
        for (self.sections) |sec| {
            if (std.mem.eql(u8, sec.name, name)) return sec;
        }
        return null;
    }

    pub fn sectionData(self: Elf, sec: Section) ?[]const u8 {
        return slice(self.data, sec.offset, sec.size);
    }

    pub fn isPie(self: Elf) bool {
        return self.elf_type == ET_DYN;
    }

    pub fn lowestLoadVaddr(self: Elf) ?u64 {
        var best: ?u64 = null;
        for (self.segments) |seg| {
            if (seg.kind != PT_LOAD) continue;
            if (best == null or seg.vaddr < best.?) best = seg.vaddr;
        }
        return best;
    }

    pub fn vaddrToOffset(self: Elf, vaddr: u64) ?u64 {
        for (self.segments) |seg| {
            if (seg.kind != PT_LOAD) continue;
            if (vaddr >= seg.vaddr and vaddr < seg.vaddr + seg.filesz) {
                return seg.offset + (vaddr - seg.vaddr);
            }
        }
        return null;
    }

    pub fn lookupName(self: Elf, addr: u64) ?Symbol {
        if (self.symbols.len == 0) return null;
        var lo: usize = 0;
        var hi: usize = self.symbols.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.symbols[mid].value <= addr) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo == 0) return null;
        const sym = self.symbols[lo - 1];
        if (sym.size != 0 and addr >= sym.value + sym.size) return null;
        return sym;
    }

    pub fn lookupAddress(self: Elf, name: []const u8) ?u64 {
        for (self.symbols) |sym| {
            if (std.mem.eql(u8, sym.name, name)) return sym.value;
        }
        return null;
    }
};

fn symbolLessThan(_: void, a: Symbol, b: Symbol) bool {
    if (a.value == b.value) return std.mem.lessThan(u8, a.name, b.name);
    return a.value < b.value;
}

fn parseSections(
    allocator: std.mem.Allocator,
    data: []const u8,
    shoff: u64,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
    out: *std.ArrayList(Section),
) !void {
    if (shstrndx >= shnum) return;

    const str_hdr = shoff + @as(u64, shstrndx) * shentsize;
    const str_off = try readU64(data, str_hdr + 24);
    const str_size = try readU64(data, str_hdr + 32);
    const strtab = slice(data, str_off, str_size) orelse return;

    var i: usize = 0;
    while (i < shnum) : (i += 1) {
        const off = shoff + i * shentsize;
        const name_off = try readU32(data, off);
        try out.append(allocator, .{
            .name = cstr(strtab, name_off),
            .kind = try readU32(data, off + 4),
            .flags = try readU64(data, off + 8),
            .addr = try readU64(data, off + 16),
            .offset = try readU64(data, off + 24),
            .size = try readU64(data, off + 32),
            .link = try readU32(data, off + 40),
            .info = try readU32(data, off + 44),
            .entsize = try readU64(data, off + 56),
        });
    }
}

fn parseSymbols(
    allocator: std.mem.Allocator,
    data: []const u8,
    shoff: u64,
    shentsize: u16,
    shnum: u16,
    out: *std.ArrayList(Symbol),
) !void {
    var i: usize = 0;
    while (i < shnum) : (i += 1) {
        const off = shoff + i * shentsize;
        const sh_type = try readU32(data, off + 4);
        if (sh_type != SHT_SYMTAB and sh_type != SHT_DYNSYM) continue;

        const sh_offset = try readU64(data, off + 24);
        const sh_size = try readU64(data, off + 32);
        const sh_link = try readU32(data, off + 40);
        const sh_entsize = try readU64(data, off + 56);
        if (sh_entsize < 24 or sh_link >= shnum) continue;

        const str_off = shoff + @as(u64, sh_link) * shentsize;
        const str_sh_offset = try readU64(data, str_off + 24);
        const str_sh_size = try readU64(data, str_off + 32);
        const strtab = slice(data, str_sh_offset, str_sh_size) orelse continue;

        const count = sh_size / sh_entsize;
        var j: usize = 0;
        while (j < count) : (j += 1) {
            const sym_off = sh_offset + j * sh_entsize;
            const st_name = try readU32(data, sym_off);
            const st_info = dataAt(data, sym_off + 4) orelse continue;
            const st_shndx = try readU16(data, sym_off + 6);
            const st_value = try readU64(data, sym_off + 8);
            const st_size = try readU64(data, sym_off + 16);

            if (st_name == 0 or st_value == 0) continue;
            if (st_shndx == 0) continue;

            const name = cstr(strtab, st_name);
            if (name.len == 0) continue;

            const kind = st_info & 0xf;
            if (kind != STT_FUNC and kind != STT_OBJECT and kind != STT_NOTYPE) continue;

            try out.append(allocator, .{
                .name = name,
                .value = st_value,
                .size = st_size,
                .kind = kind,
                .bind = st_info >> 4,
                .shndx = st_shndx,
            });
        }
    }
}

fn readU16(data: []const u8, off: u64) Error!u16 {
    const s = slice(data, off, 2) orelse return Error.Truncated;
    return std.mem.readInt(u16, s[0..2], .little);
}

fn readU32(data: []const u8, off: u64) Error!u32 {
    const s = slice(data, off, 4) orelse return Error.Truncated;
    return std.mem.readInt(u32, s[0..4], .little);
}

fn readU64(data: []const u8, off: u64) Error!u64 {
    const s = slice(data, off, 8) orelse return Error.Truncated;
    return std.mem.readInt(u64, s[0..8], .little);
}

fn dataAt(data: []const u8, off: u64) ?u8 {
    const s = slice(data, off, 1) orelse return null;
    return s[0];
}

fn slice(data: []const u8, off: u64, len: u64) ?[]const u8 {
    const end = std.math.add(u64, off, len) catch return null;
    if (end > data.len) return null;
    return data[@intCast(off)..@intCast(end)];
}

fn cstr(strtab: []const u8, off: u64) []const u8 {
    if (off >= strtab.len) return "";
    const start: usize = @intCast(off);
    const rest = strtab[start..];
    const end = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
    return rest[0..end];
}

test "fake elf segments" {
    var buf: [64]u8 = @splat(0);
    @memcpy(buf[0..4], "\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    std.mem.writeInt(u16, buf[16..18], ET_EXEC, .little);
    std.mem.writeInt(u16, buf[18..20], 62, .little);
    std.mem.writeInt(u64, buf[24..32], 0x401000, .little);

    var elf = try Elf.init(std.testing.allocator, &buf);
    defer elf.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u64, 0x401000), elf.entry);
    try std.testing.expect(!elf.isPie());
}
