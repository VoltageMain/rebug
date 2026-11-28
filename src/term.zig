const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

pub const Color = enum(u8) {
    black = 0,
    red = 1,
    green = 2,
    yellow = 3,
    blue = 4,
    magenta = 5,
    cyan = 6,
    white = 7,
    gray = 8,
    bright_red = 9,
    bright_green = 10,
    bright_yellow = 11,
    bright_blue = 12,
    bright_magenta = 13,
    bright_cyan = 14,
    bright_white = 15,
    bg_panel = 236,
    bg_selected = 238,
    bg_cursor = 24,
    dim = 244,
};

pub const Key = union(enum) {
    char: u8,
    ctrl: u8,
    up,
    down,
    left,
    right,
    home,
    end,
    page_up,
    page_down,
    insert,
    delete,
    enter,
    escape,
    backspace,
    tab,
    backtab,
    unknown,
};

pub const Size = struct {
    cols: u16 = 80,
    rows: u16 = 24,
};

pub const Screen = struct {
    const capacity = 1 << 18;

    buf: [capacity]u8 = undefined,
    len: usize = 0,

    pub fn clear(self: *Screen) void {
        self.len = 0;
    }

    pub fn flush(self: *Screen) void {
        var off: usize = 0;
        while (off < self.len) {
            const rc = linux.write(posix.STDOUT_FILENO, self.buf[off..].ptr, self.len - off);
            if (linux.errno(rc) != .SUCCESS) return;
            if (rc == 0) return;
            off += rc;
        }
        self.len = 0;
    }

    pub fn raw(self: *Screen, s: []const u8) void {
        const n = @min(s.len, self.buf.len - self.len);
        @memcpy(self.buf[self.len..][0..n], s[0..n]);
        self.len += n;
    }

    pub fn print(self: *Screen, comptime fmt: []const u8, args: anytype) void {
        const out = std.fmt.bufPrint(self.buf[self.len..], fmt, args) catch return;
        self.len += out.len;
    }

    pub fn moveTo(self: *Screen, row: u16, col: u16) void {
        self.print("\x1b[{d};{d}H", .{ row + 1, col + 1 });
    }

    pub fn fg(self: *Screen, c: Color) void {
        self.print("\x1b[38;5;{d}m", .{@intFromEnum(c)});
    }

    pub fn bg(self: *Screen, c: Color) void {
        self.print("\x1b[48;5;{d}m", .{@intFromEnum(c)});
    }

    pub fn reset(self: *Screen) void {
        self.raw("\x1b[0m");
    }

    pub fn bold(self: *Screen, on: bool) void {
        self.raw(if (on) "\x1b[1m" else "\x1b[22m");
    }

    pub fn invert(self: *Screen, on: bool) void {
        self.raw(if (on) "\x1b[7m" else "\x1b[27m");
    }

    pub fn at(self: *Screen, row: u16, col: u16, text: []const u8) void {
        self.moveTo(row, col);
        self.raw(text);
    }

    pub fn repeat(self: *Screen, ch: u8, n: usize) void {
        var i: usize = 0;
        while (i < n) : (i += 1) self.raw(&[_]u8{ch});
    }

    pub fn box(self: *Screen, row: u16, col: u16, w: u16, h: u16) void {
        if (w < 2 or h < 2) return;
        self.moveTo(row, col);
        self.raw("┌");
        var i: u16 = 0;
        while (i < w - 2) : (i += 1) self.raw("─");
        self.raw("┐");
        i = 1;
        while (i < h - 1) : (i += 1) {
            self.moveTo(row + i, col);
            self.raw("│");
            self.moveTo(row + i, col + w - 1);
            self.raw("│");
        }
        self.moveTo(row + h - 1, col);
        self.raw("└");
        i = 0;
        while (i < w - 2) : (i += 1) self.raw("─");
        self.raw("┘");
    }
};

pub const Terminal = struct {
    original: posix.termios,
    size: Size,
    active: bool = false,

    pub fn init() !Terminal {
        const tty = posix.STDIN_FILENO;
        const orig = try posix.tcgetattr(tty);
        var t = Terminal{
            .original = orig,
            .size = getSize(),
        };
        var raw = orig;
        raw.iflag.IGNBRK = false;
        raw.iflag.BRKINT = false;
        raw.iflag.PARMRK = false;
        raw.iflag.ISTRIP = false;
        raw.iflag.INLCR = false;
        raw.iflag.IGNCR = false;
        raw.iflag.ICRNL = false;
        raw.iflag.IXON = false;
        raw.oflag.OPOST = false;
        raw.lflag.ECHO = false;
        raw.lflag.ECHONL = false;
        raw.lflag.ICANON = false;
        raw.lflag.ISIG = false;
        raw.lflag.IEXTEN = false;
        raw.cflag.CSIZE = .CS8;
        raw.cflag.PARENB = false;
        raw.cc[@intFromEnum(posix.V.MIN)] = 1;
        raw.cc[@intFromEnum(posix.V.TIME)] = 0;
        try posix.tcsetattr(tty, .FLUSH, raw);
        t.active = true;
        return t;
    }

    pub fn deinit(self: *Terminal) void {
        if (self.active) {
            posix.tcsetattr(posix.STDIN_FILENO, .FLUSH, self.original) catch {};
            self.active = false;
        }
    }

    pub fn enterAlternate(self: *Terminal) void {
        _ = self;
        writeAll("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
    }

    pub fn leaveAlternate(self: *Terminal) void {
        _ = self;
        writeAll("\x1b[0m\x1b[?25h\x1b[?1049l");
    }

    pub fn updateSize(self: *Terminal) Size {
        self.size = getSize();
        return self.size;
    }

    pub fn readKey(self: *Terminal) Key {
        _ = self;
        var buf: [16]u8 = undefined;
        const n = linux.read(posix.STDIN_FILENO, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) return .unknown;
        const len: usize = n;
        return parseKey(buf[0..len]);
    }
};

pub fn parseKey(buf: []const u8) Key {
    if (buf.len == 0) return .unknown;
    const b = buf[0];
    switch (b) {
        '\r', '\n' => return .enter,
        '\t' => return .tab,
        0x7F => return .backspace,
        0x1B => {
            if (buf.len == 1) return .escape;
            if (buf[1] != '[' and buf[1] != 'O') return .escape;
            if (buf.len < 3) return .escape;
            const c = buf[2];
            return switch (c) {
                'A' => .up,
                'B' => .down,
                'C' => .right,
                'D' => .left,
                'H' => .home,
                'F' => .end,
                'Z' => .backtab,
                '2' => .insert,
                '3' => .delete,
                '5' => .page_up,
                '6' => .page_down,
                '1', '7' => .home,
                '4', '8' => .end,
                else => .unknown,
            };
        },
        0...8, 11...12, 14...26, 28...31 => return .{ .ctrl = b },
        else => return .{ .char = b },
    }
}

fn writeAll(s: []const u8) void {
    var off: usize = 0;
    while (off < s.len) {
        const rc = linux.write(posix.STDOUT_FILENO, s[off..].ptr, s.len - off);
        if (linux.errno(rc) != .SUCCESS) return;
        if (rc == 0) return;
        off += rc;
    }
}

pub fn getSize() Size {
    var ws: posix.winsize = .{ .row = 0, .col = 0, .xpixel = 0, .ypixel = 0 };
    const req = linux.IOCTL.IOR('t', 104, posix.winsize);
    const rc = linux.ioctl(posix.STDOUT_FILENO, req, @intFromPtr(&ws));
    if (linux.errno(rc) != .SUCCESS or ws.col == 0 or ws.row == 0) {
        return .{};
    }
    return .{ .cols = ws.col, .rows = ws.row };
}

test "parse arrows" {
    try std.testing.expect(std.meta.eql(parseKey("\x1b[A"), Key.up));
    try std.testing.expect(std.meta.eql(parseKey("\x1b[3~"), Key.delete));
    try std.testing.expect(std.meta.eql(parseKey("q"), Key{ .char = 'q' }));
    try std.testing.expect(std.meta.eql(parseKey("\x03"), Key{ .ctrl = 3 }));
}
