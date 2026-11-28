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
    in_buf: [64]u8 = @splat(0),
    in_len: usize = 0,
    in_pos: usize = 0,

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
        if (self.in_pos >= self.in_len) {
            const n = linux.read(posix.STDIN_FILENO, &self.in_buf, self.in_buf.len);
            if (linux.errno(n) != .SUCCESS or n == 0) return .unknown;
            self.in_len = n;
            self.in_pos = 0;
        }
        const decoded = decodeKey(self.in_buf[self.in_pos..self.in_len]);
        self.in_pos += decoded.used;
        return decoded.key;
    }

    pub fn readKeyTimeout(self: *Terminal, timeout_ms: i32) ?Key {
        if (self.in_pos < self.in_len) return self.readKey();
        var fds = [_]linux.pollfd{.{ .fd = posix.STDIN_FILENO, .events = linux.POLL.IN }};
        const rc = linux.poll(&fds, 1, timeout_ms);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return null;
        if ((fds[0].revents & linux.POLL.IN) == 0) return null;
        return self.readKey();
    }
};

pub fn parseKey(buf: []const u8) Key {
    return decodeKey(buf).key;
}

pub const Decoded = struct { key: Key, used: usize };

pub fn decodeKey(buf: []const u8) Decoded {
    if (buf.len == 0) return .{ .key = .unknown, .used = 1 };
    const b = buf[0];
    switch (b) {
        '\r', '\n' => return .{ .key = .enter, .used = 1 },
        '\t' => return .{ .key = .tab, .used = 1 },
        0x7F => return .{ .key = .backspace, .used = 1 },
        0x1B => return decodeEscape(buf),
        0...8, 11...12, 14...26, 28...31 => return .{ .key = .{ .ctrl = b }, .used = 1 },
        else => return .{ .key = .{ .char = b }, .used = 1 },
    }
}

fn decodeEscape(buf: []const u8) Decoded {
    if (buf.len == 1) return .{ .key = .escape, .used = 1 };
    if (buf[1] != '[' and buf[1] != 'O') return .{ .key = .escape, .used = 1 };

    var j: usize = 2;
    var param: usize = 0;
    var saw_digit = false;
    while (j < buf.len) : (j += 1) {
        const c = buf[j];
        if (c >= '0' and c <= '9') {
            param = param * 10 + (c - '0');
            saw_digit = true;
            continue;
        }
        if (c == ';') continue;
        const used = j + 1;
        const key: Key = switch (c) {
            'A' => .up,
            'B' => .down,
            'C' => .right,
            'D' => .left,
            'H' => .home,
            'F' => .end,
            'Z' => .backtab,
            '~' => if (!saw_digit) .unknown else switch (param) {
                1, 7 => .home,
                2 => .insert,
                3 => .delete,
                4, 8 => .end,
                5 => .page_up,
                6 => .page_down,
                else => .unknown,
            },
            else => .unknown,
        };
        return .{ .key = key, .used = used };
    }
    return .{ .key = .escape, .used = 1 };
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
    const req: u32 = 0x5413;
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
    try std.testing.expectEqual(@as(usize, 4), decodeKey("\x1b[3~").used);
    try std.testing.expectEqual(@as(usize, 1), decodeKey("g main").used);
}
