const std = @import("std");

const Candidate = struct {
    method: []const u8,
    source: []u8,
    decoded: []u8,
    score: usize,
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    if (args.len < 2) {
        printUsage();
        return;
    }

    var file_path: ?[]const u8 = null;
    var max_tokens: usize = 150;
    var top_n: usize = 20;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printUsage();
            return;
        } else if (std.mem.eql(u8, arg, "--max-tokens") and i + 1 < args.len) {
            i += 1;
            max_tokens = std.fmt.parseInt(usize, args[i], 10) catch 150;
            if (max_tokens == 0) max_tokens = 150;
        } else if (std.mem.eql(u8, arg, "--top") and i + 1 < args.len) {
            i += 1;
            top_n = std.fmt.parseInt(usize, args[i], 10) catch 20;
            if (top_n == 0) top_n = 20;
        } else if (file_path == null) {
            file_path = arg;
        }
    }

    if (file_path == null) {
        printUsage();
        return;
    }

    try run(file_path.?, max_tokens, top_n, allocator);
}

fn printUsage() void {
    const usage =
        \\cfgdecode - Config Decoder Playground
        \\
        \\Usage: cfgdecode <file> [options]
        \\
        \\Options:
        \\  --max-tokens N   Max extracted candidate tokens to decode (default: 150)
        \\  --top N          Number of best decoded results to show (default: 20)
        \\  -h, --help       Show help
        \\
        \\Decode attempts per token:
        \\  - Base64
        \\  - ROT13
        \\  - Single-byte XOR brute force
        \\
        \\Example:
        \\  cfgdecode suspicious.bin --top 30
        \\
    ;
    std.debug.print("{s}", .{usage});
}

fn run(file_path: []const u8, max_tokens: usize, top_n: usize, allocator: std.mem.Allocator) !void {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        std.debug.print("Error opening file: {}\n", .{err});
        return;
    };
    defer file.close();

    const size = (try file.stat()).size;
    const data = try file.readToEndAlloc(allocator, size);
    defer allocator.free(data);

    var tokens: std.ArrayList([]u8) = .empty;
    defer freeTokenList(&tokens, allocator);

    try extractTokens(data, max_tokens, &tokens, allocator);

    var results: std.ArrayList(Candidate) = .empty;
    defer freeCandidates(&results, allocator);

    for (tokens.items) |tok| {
        try tryBase64(tok, &results, allocator);
        try tryRot13(tok, &results, allocator);
        try tryXor(tok, &results, allocator);
    }

    sortCandidates(results.items);

    std.debug.print("\n=== Config Decoder Playground ===\n", .{});
    std.debug.print("File:       {s}\n", .{file_path});
    std.debug.print("Size:       {d} bytes\n", .{size});
    std.debug.print("Tokens:     {d}\n", .{tokens.items.len});
    std.debug.print("Candidates: {d}\n\n", .{results.items.len});

    const limit = @min(top_n, results.items.len);
    if (limit == 0) {
        std.debug.print("No plausible decoded outputs found.\n", .{});
        return;
    }

    var i: usize = 0;
    while (i < limit) : (i += 1) {
        const c = results.items[i];
        std.debug.print("[{d}] score={d} method={s}\n", .{ i + 1, c.score, c.method });
        std.debug.print("    src: {s}\n", .{truncateForPrint(c.source, 80)});
        std.debug.print("    out: {s}\n", .{truncateForPrint(c.decoded, 120)});
    }
}

fn extractTokens(data: []const u8, max_tokens: usize, out: *std.ArrayList([]u8), allocator: std.mem.Allocator) !void {
    var i: usize = 0;
    while (i < data.len and out.items.len < max_tokens) {
        if (!isAsciiTokenByte(data[i])) {
            i += 1;
            continue;
        }

        const start = i;
        while (i < data.len and isAsciiTokenByte(data[i])) : (i += 1) {}
        const tok = data[start..i];

        if (tok.len < 6 or tok.len > 256) continue;
        if (isMostlyHex(tok)) continue;

        const dup = try allocator.dupe(u8, tok);
        try out.append(allocator, dup);
    }
}

fn tryBase64(tok: []const u8, results: *std.ArrayList(Candidate), allocator: std.mem.Allocator) !void {
    if (!looksBase64(tok)) return;

    const decoded = decodeBase64(tok, allocator) catch return;
    defer allocator.free(decoded);

    const score = scorePlaintext(decoded);
    if (score < 45) return;

    const src = try allocator.dupe(u8, tok);
    const out = try allocator.dupe(u8, decoded);
    try results.append(allocator, .{ .method = "base64", .source = src, .decoded = out, .score = score });
}

fn tryRot13(tok: []const u8, results: *std.ArrayList(Candidate), allocator: std.mem.Allocator) !void {
    if (tok.len < 8) return;

    var out = try allocator.alloc(u8, tok.len);
    for (tok, 0..) |c, i| {
        out[i] = rot13(c);
    }

    const score = scorePlaintext(out);
    if (score < 55) {
        allocator.free(out);
        return;
    }

    const src = try allocator.dupe(u8, tok);
    try results.append(allocator, .{ .method = "rot13", .source = src, .decoded = out, .score = score });
}

fn tryXor(tok: []const u8, results: *std.ArrayList(Candidate), allocator: std.mem.Allocator) !void {
    if (tok.len < 8) return;

    var best_score: usize = 0;
    var best_key: u8 = 0;
    var best_buf: ?[]u8 = null;

    var key: u16 = 1;
    while (key <= 255) : (key += 1) {
        var out = try allocator.alloc(u8, tok.len);
        for (tok, 0..) |c, i| out[i] = c ^ @as(u8, @intCast(key));

        const score = scorePlaintext(out);
        if (score > best_score) {
            if (best_buf) |old| allocator.free(old);
            best_buf = out;
            best_score = score;
            best_key = @as(u8, @intCast(key));
        } else {
            allocator.free(out);
        }
    }

    if (best_buf) |b| {
        if (best_score >= 60) {
            const src = try allocator.dupe(u8, tok);
            const method = try std.fmt.allocPrint(allocator, "xor-0x{x:0>2}", .{best_key});
            try results.append(allocator, .{ .method = method, .source = src, .decoded = b, .score = best_score });
        } else {
            allocator.free(b);
        }
    }
}

fn scorePlaintext(s: []const u8) usize {
    if (s.len == 0) return 0;

    var printable: usize = 0;
    var letters: usize = 0;
    var spaces: usize = 0;
    var digits: usize = 0;
    var weird: usize = 0;

    for (s) |c| {
        if (c >= 0x20 and c <= 0x7E) printable += 1;
        if (std.ascii.isAlphabetic(c)) letters += 1;
        if (c == ' ' or c == '\t') spaces += 1;
        if (std.ascii.isDigit(c)) digits += 1;
        if (!(std.ascii.isAlphanumeric(c) or c == ' ' or c == '\t' or c == '/' or c == '\\' or c == '.' or c == '-' or c == '_' or c == ':' or c == '=' or c == '?')) {
            weird += 1;
        }
    }

    var score: usize = 0;
    score += @min(50, (printable * 50) / s.len);
    score += @min(30, (letters * 30) / s.len);
    score += @min(10, (spaces * 10) / s.len);
    score += @min(8, (digits * 8) / s.len);

    if (containsIgnoreCase(s, "http") or containsIgnoreCase(s, "https")) score += 20;
    if (containsIgnoreCase(s, "powershell") or containsIgnoreCase(s, "cmd.exe")) score += 20;
    if (containsIgnoreCase(s, "api") or containsIgnoreCase(s, "config") or containsIgnoreCase(s, "token")) score += 10;
    if (containsIgnoreCase(s, "\\\\") or containsIgnoreCase(s, "/api/")) score += 10;

    score = score -| @min(40, (weird * 80) / s.len);

    if (score > 100) score = 100;
    return score;
}

fn decodeBase64(input: []const u8, allocator: std.mem.Allocator) ![]u8 {
    const map = struct {
        fn val(c: u8) ?u8 {
            return switch (c) {
                'A'...'Z' => c - 'A',
                'a'...'z' => c - 'a' + 26,
                '0'...'9' => c - '0' + 52,
                '+' => 62,
                '/' => 63,
                '=' => 64,
                else => null,
            };
        }
    };

    if (input.len % 4 != 0) return error.InvalidBase64;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) : (i += 4) {
        const a = map.val(input[i]) orelse return error.InvalidBase64;
        const b = map.val(input[i + 1]) orelse return error.InvalidBase64;
        const c = map.val(input[i + 2]) orelse return error.InvalidBase64;
        const d = map.val(input[i + 3]) orelse return error.InvalidBase64;

        if (a == 64 or b == 64) return error.InvalidBase64;

        const b0: u8 = (a << 2) | (b >> 4);
        try out.append(allocator, b0);

        if (c != 64) {
            const b1: u8 = ((b & 0x0F) << 4) | (c >> 2);
            try out.append(allocator, b1);
        }

        if (d != 64 and c != 64) {
            const b2: u8 = ((c & 0x03) << 6) | d;
            try out.append(allocator, b2);
        }
    }

    return out.toOwnedSlice(allocator);
}

fn looksBase64(s: []const u8) bool {
    if (s.len < 8 or s.len % 4 != 0) return false;
    for (s) |c| {
        if (!((c >= 'A' and c <= 'Z') or (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '+' or c == '/' or c == '=')) {
            return false;
        }
    }
    return true;
}

fn rot13(c: u8) u8 {
    return switch (c) {
        'a'...'z' => 'a' + ((c - 'a' + 13) % 26),
        'A'...'Z' => 'A' + ((c - 'A' + 13) % 26),
        else => c,
    };
}

fn isAsciiTokenByte(c: u8) bool {
    return (c >= 0x21 and c <= 0x7E) and c != '"' and c != '\'';
}

fn isMostlyHex(s: []const u8) bool {
    var hexish: usize = 0;
    for (s) |c| {
        if ((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F')) hexish += 1;
    }
    return s.len > 0 and (hexish * 100 / s.len) > 90;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;

    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn truncateForPrint(s: []const u8, max_len: usize) []const u8 {
    if (s.len <= max_len) return s;
    return s[0..max_len];
}

fn sortCandidates(items: []Candidate) void {
    var i: usize = 0;
    while (i < items.len) : (i += 1) {
        var j: usize = i + 1;
        while (j < items.len) : (j += 1) {
            if (items[j].score > items[i].score) {
                const tmp = items[i];
                items[i] = items[j];
                items[j] = tmp;
            }
        }
    }
}

fn freeTokenList(tokens: *std.ArrayList([]u8), allocator: std.mem.Allocator) void {
    for (tokens.items) |t| allocator.free(t);
    tokens.deinit(allocator);
}

fn freeCandidates(cands: *std.ArrayList(Candidate), allocator: std.mem.Allocator) void {
    for (cands.items) |c| {
        allocator.free(c.source);
        allocator.free(c.decoded);
        if (std.mem.startsWith(u8, c.method, "xor-0x")) {
            allocator.free(@constCast(c.method));
        }
    }
    cands.deinit(allocator);
}
