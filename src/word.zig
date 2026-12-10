//! Allocation-free 256-bit EVM arithmetic. Division uses normalized 64-bit
//! long division with at most eight dividend limbs and four divisor limbs.
const std = @import("std");
const sign_bit: u256 = @as(u256, 1) << 255;
const max_word: u256 = std.math.maxInt(u256);
fn isNegative(value: u256) bool {
    return value & sign_bit != 0;
}
fn magnitude(value: u256) u256 {
    return if (isNegative(value)) 0 -% value else value;
}

/// Truncated schoolbook product. The last product in each row only needs its
/// low limb; the other six products retain their full carry.
pub inline fn mul(a: u256, b: u256) u256 {
    const x = limbs(a);
    const y = limbs(b);
    var result: [4]u64 = @splat(0);
    inline for (0..4) |j| {
        var carry: u64 = 0;
        inline for (0..3 - j) |i| {
            const product = @as(u128, x[i]) * y[j] + result[i + j] + carry;
            result[i + j] = @truncate(product);
            carry = @intCast(product >> 64);
        }
        result[3] +%= x[3 - j] *% y[j] +% carry;
    }
    return join(result);
}

/// A square has only six distinct products below bit256. Three-limb column
/// accumulators retain the carries from doubled cross products without overflow.
inline fn square(a: u256) u256 {
    const x = limbs(a);
    var result: [4]u64 = undefined;
    var column: u192 = @as(u128, x[0]) * x[0];
    result[0] = @truncate(column);
    column = (column >> 64) + (@as(u192, @as(u128, x[0]) * x[1]) << 1);
    result[1] = @truncate(column);
    column = (column >> 64) + (@as(u192, @as(u128, x[0]) * x[2]) << 1) + @as(u128, x[1]) * x[1];
    result[2] = @truncate(column);
    result[3] = @as(u64, @truncate(column >> 64)) +% ((x[0] *% x[3] +% x[1] *% x[2]) *% 2);
    return join(result);
}
pub fn sdiv(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    const quotient = div(magnitude(a), magnitude(b));
    return if (isNegative(a) != isNegative(b)) 0 -% quotient else quotient;
}
pub fn smod(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    const remainder = mod(magnitude(a), magnitude(b));
    return if (isNegative(a)) 0 -% remainder else remainder;
}
pub fn addmod(a: u256, b: u256, modulus: u256) u256 {
    if (modulus == 0) return 0;
    // For a modulus at least2^255 every256-bit operand is below twice the
    // modulus. One subtraction reduces each operand; a final subtraction
    // reduces their sum, without entering multi-limb division.
    if (modulus & sign_bit != 0) {
        const x = if (a >= modulus) a - modulus else a;
        const y = if (b >= modulus) b - modulus else b;
        const reduced_sum = @addWithOverflow(x, y);
        return if (reduced_sum[1] != 0 or reduced_sum[0] >= modulus) reduced_sum[0] -% modulus else reduced_sum[0];
    }
    const sum = @addWithOverflow(a, b);
    // Two reduced operands need at most one subtraction, including a carry
    // beyond bit 255. Wrapped subtraction retains the exact reduced result.
    if (a < modulus and b < modulus) return if (sum[1] != 0 or sum[0] >= modulus) sum[0] -% modulus else sum[0];
    if (sum[1] == 0) return mod(sum[0], modulus);
    const low = limbs(sum[0]);
    return divideWords(5, .{ low[0], low[1], low[2], low[3], 1 }, modulus, false).remainder;
}
pub fn mulmod(a: u256, b: u256, modulus: u256) u256 {
    if (modulus == 0) return 0;
    const product = @as(u512, a) * @as(u512, b);
    var numerator: [8]u64 = undefined;
    inline for (0..8) |i| numerator[i] = @truncate(product >> (64 * i));
    return divideWords(8, numerator, modulus, false).remainder;
}

/// Execute MULMOD directly on its three stack words. The destination shares
/// the modulus slot: [modulus/result, b, a]. Read every input before writing
/// the result, so this entry requires no disjoint-pointer assumptions.
pub noinline fn mulmodStack(operands: *[3]u256) void {
    const a = operands[2];
    const b = operands[1];
    const modulus = operands[0];
    operands[0] = @call(.always_inline, mulmod, .{ a, b, modulus });
}

pub fn div(a: u256, b: u256) u256 {
    if (b == 0 or a < b) return 0;
    if (b == 1) return a;
    if (b & sign_bit != 0) return 1;
    return divideWords(4, limbs(a), b, true).quotient;
}

pub fn mod(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    if (a < b) return a;
    if (b & sign_bit != 0) return a - b;
    return divideWords(4, limbs(a), b, false).remainder;
}

inline fn limbs(value: u256) [4]u64 {
    return .{ @truncate(value), @truncate(value >> 64), @truncate(value >> 128), @truncate(value >> 192) };
}

inline fn join(value: [4]u64) u256 {
    return @as(u256, value[0]) | (@as(u256, value[1]) << 64) | (@as(u256, value[2]) << 128) | (@as(u256, value[3]) << 192);
}

const DivRem = struct { quotient: u256 = 0, remainder: u256 = 0 };

inline fn subtractIfAtLeast(comptime n: usize, value: *[n]u64, divisor: [4]u64) bool {
    var difference: [n]u64 = undefined;
    var borrow: u1 = 0;
    inline for (0..n) |i| {
        const limb = @subWithOverflow(value[i], divisor[i]);
        const carry = @subWithOverflow(limb[0], @as(u64, borrow));
        difference[i] = carry[0];
        borrow = limb[1] | carry[1];
    }
    if (borrow != 0) return false;
    value.* = difference;
    return true;
}

/// Knuth-style normalized long division in radix 2^64. All storage is bounded
/// and on the stack. `want_quotient` is only used for a four-limb dividend;
/// larger dividends are used by modular arithmetic and only retain remainder.
fn divideWords(comptime count: usize, numerator: [count]u64, denominator: u256, comptime want_quotient: bool) DivRem {
    std.debug.assert(count <= 8 and (!want_quotient or count <= 4));
    const divisor = limbs(denominator);
    var n: usize = 4;
    while (n != 0 and divisor[n - 1] == 0) n -= 1;
    if (n == 0) return .{};
    var length: usize = count;
    while (length != 0 and numerator[length - 1] == 0) length -= 1;
    var quotient: [4]u64 = @splat(0);
    var remainder: [4]u64 = @splat(0);
    if (length < n) {
        @memcpy(remainder[0..length], numerator[0..length]);
        return .{ .remainder = join(remainder) };
    }
    if (n == 1) {
        var carry: u64 = 0;
        var i = length;
        while (i != 0) {
            i -= 1;
            const wide = (@as(u128, carry) << 64) | numerator[i];
            const q: u64 = @intCast(wide / divisor[0]);
            carry = @intCast(wide - @as(u128, q) * divisor[0]);
            if (want_quotient) quotient[i] = q;
        }
        return .{ .quotient = join(quotient), .remainder = carry };
    }

    return switch (n) {
        2 => divideReciprocal(count, 2, numerator, divisor, length, want_quotient),
        3 => if (count == 8) divideReciprocal(count, 3, numerator, divisor, length, want_quotient) else divideNormalized(count, 3, numerator, divisor, length, want_quotient),
        4 => if (count == 8) divideReciprocal(count, 4, numerator, divisor, length, want_quotient) else divideNormalized(count, 4, numerator, divisor, length, want_quotient),
        else => unreachable,
    };
}

fn divideNormalized(comptime count: usize, comptime n: usize, numerator: [count]u64, divisor: [4]u64, length: usize, comptime want_quotient: bool) DivRem {
    if (divisor[n - 1] == (@as(u64, 1) << 63)) return divideNormalizedInner(count, n, numerator, divisor, length, want_quotient, true);
    return divideNormalizedInner(count, n, numerator, divisor, length, want_quotient, false);
}

inline fn divideNormalizedInner(comptime count: usize, comptime n: usize, numerator: [count]u64, divisor: [4]u64, length: usize, comptime want_quotient: bool, comptime sparse_top: bool) DivRem {
    var quotient: [4]u64 = @splat(0);
    var remainder: [4]u64 = @splat(0);

    const shift: u6 = if (sparse_top) 0 else @intCast(@clz(divisor[n - 1]));
    var v: [4]u64 = @splat(0);
    var u: [count + 1]u64 = @splat(0);
    if (shift == 0) {
        @memcpy(v[0..n], divisor[0..n]);
        @memcpy(u[0..count], &numerator);
    } else {
        const back: u6 = @intCast(@as(u7, 64) - shift);
        var carry: u64 = 0;
        inline for (0..n) |i| {
            v[i] = (divisor[i] << shift) | carry;
            carry = divisor[i] >> back;
        }
        carry = 0;
        inline for (0..count) |i| {
            u[i] = (numerator[i] << shift) | carry;
            carry = numerator[i] >> back;
        }
        u[count] = carry;
    }

    const top = if (sparse_top) (@as(u64, 1) << 63) else v[n - 1];
    if (sparse_top) v[n - 1] = top;
    var position = length - n + 1;
    // With no extra high limb, normalization bounds the first digit to 0 or 1.
    // A bounded subtraction avoids estimating and multiplying that digit.
    if (u[length] == 0) {
        position -= 1;
        if (u[length - 1] >= top and subtractIfAtLeast(n, u[position..][0..n], v)) {
            if (want_quotient) quotient[position] = 1;
        }
    }
    while (position != 0) {
        position -= 1;
        const j = position;
        const high = u[j + n];
        const low = u[j + n - 1];
        std.debug.assert(high <= top);
        var q: u64 = undefined;
        var r: u128 = undefined;
        if (high == top) {
            q = std.math.maxInt(u64);
            r = @as(u128, low) + top;
        } else if (sparse_top or top == (@as(u64, 1) << 63)) {
            // Normalization leaves a power-of-two leading limb for sparse
            // divisors. high < top proves that the shifted quotient fits u64.
            q = (high << 1) | (low >> 63);
            r = low & ((@as(u64, 1) << 63) - 1);
        } else {
            const wide = (@as(u128, high) << 64) | low;
            q = @intCast(wide / top);
            r = wide - @as(u128, q) * top;
        }
        // The top two divisor limbs bound the trial digit within one of the
        // exact digit. The loop performs at most two trial corrections.
        while (r <= std.math.maxInt(u64) and @as(u128, q) * v[n - 2] > ((r << 64) | u[j + n - 2])) {
            q -= 1;
            r += top;
        }
        var borrow: u128 = 0;
        inline for (0..n) |i| {
            const product = @as(u128, q) * v[i] + borrow;
            const difference = @subWithOverflow(u[j + i], @as(u64, @truncate(product)));
            u[j + i] = difference[0];
            borrow = (product >> 64) + difference[1];
        }
        const final = @subWithOverflow(u[j + n], @as(u64, @intCast(borrow)));
        u[j + n] = final[0];
        if (final[1] != 0) {
            // A trial digit one too large is corrected by adding the divisor
            // back. No further correction is needed after the two-limb check.
            q -= 1;
            var carry: u128 = 0;
            inline for (0..n) |i| {
                const sum = @as(u128, u[j + i]) + v[i] + carry;
                u[j + i] = @truncate(sum);
                carry = sum >> 64;
            }
            u[j + n] +%= @intCast(carry);
        }
        if (want_quotient) quotient[j] = q;
    }
    if (shift == 0) {
        @memcpy(remainder[0..n], u[0..n]);
    } else {
        const back: u6 = @intCast(@as(u7, 64) - shift);
        inline for (0..n) |i| remainder[i] = (u[i] >> shift) | (u[i + 1] << back);
    }
    return .{ .quotient = join(quotient), .remainder = join(remainder) };
}

/// Reciprocal-assisted quotient digits use algorithms5/6 of Möller and
/// Granlund, Improved division by invariant integers (2010).
/// https://gmplib.org/~tege/division-paper.pdf
fn reciprocal128(d: u128) u64 {
    const high: u64 = @intCast(d >> 64);
    const low: u64 = @truncate(d);
    std.debug.assert(high & (@as(u64, 1) << 63) != 0);
    const scaled = (@as(u128, ~high) << 64) | std.math.maxInt(u64);
    // For the smallest normalized leading limb, floor((2^128-1)/high)-2^64
    // is exactly 2^64-1. Corrections for the lower limb still follow below.
    var inverse: u64 = if (high == (@as(u64, 1) << 63)) std.math.maxInt(u64) else @intCast(scaled / high);
    const first = @addWithOverflow(high *% inverse, low);
    var partial = first[0];
    if (first[1] != 0) {
        inverse -%= 1;
        if (partial >= high) {
            inverse -%= 1;
            partial -%= high;
        }
        partial -%= high;
    }
    const product = @as(u128, inverse) * low;
    const second = @addWithOverflow(partial, @as(u64, @intCast(product >> 64)));
    if (second[1] != 0) {
        inverse -%= 1;
        if (((@as(u128, second[0]) << 64) | @as(u64, @truncate(product))) >= d) inverse -%= 1;
    }
    return inverse;
}

const Digit = struct { quotient: u64, remainder: u128 };

inline fn divide192(high: u128, low: u64, d: u128, inverse: u64) Digit {
    std.debug.assert(d >> 127 != 0 and high < d);
    const estimate = @as(u128, @as(u64, @intCast(high >> 64))) * inverse + high;
    const trial: u64 = @intCast(estimate >> 64);
    const remainder_high = @as(u64, @truncate(high)) -% trial *% @as(u64, @intCast(d >> 64));
    var remainder = ((@as(u128, remainder_high) << 64) | low) -% (@as(u128, trial) * @as(u64, @truncate(d))) -% d;
    var q = trial +% 1;
    if (remainder >> 64 >= @as(u64, @truncate(estimate))) {
        q -%= 1;
        remainder +%= d;
    }
    if (remainder >= d) {
        q +%= 1;
        remainder -= d;
    }
    return .{ .quotient = q, .remainder = remainder };
}

fn divideReciprocal(comptime count: usize, comptime n: usize, numerator: [count]u64, divisor: [4]u64, length: usize, comptime want_quotient: bool) DivRem {
    // A two-limb divisor reuses the exact remainder from each reciprocal
    // digit, avoiding a separate schoolbook subtraction even for four limbs.
    if (length <= n + (if (n == 2) @as(usize, 1) else 2) or
        (length <= n + 2 and divisor[n - 1] == (@as(u64, 1) << 63)))
        return divideNormalized(count, n, numerator, divisor, length, want_quotient);
    var quotient: [4]u64 = @splat(0);
    var remainder: [4]u64 = @splat(0);
    const shift: u6 = @intCast(@clz(divisor[n - 1]));
    var v: [4]u64 = @splat(0);
    var u: [count + 1]u64 = @splat(0);
    if (shift == 0) {
        @memcpy(v[0..n], divisor[0..n]);
        @memcpy(u[0..count], &numerator);
    } else {
        const back: u6 = @intCast(@as(u7, 64) - shift);
        var carry: u64 = 0;
        inline for (0..n) |i| {
            v[i] = (divisor[i] << shift) | carry;
            carry = divisor[i] >> back;
        }
        carry = 0;
        inline for (0..count) |i| {
            u[i] = (numerator[i] << shift) | carry;
            carry = numerator[i] >> back;
        }
        u[count] = carry;
    }
    const d = (@as(u128, v[n - 1]) << 64) | v[n - 2];
    const inverse = reciprocal128(d);
    var position = length - n + 1;
    if (u[length] == 0) {
        position -= 1;
        if (u[length - 1] >= v[n - 1] and subtractIfAtLeast(n, u[position..][0..n], v)) {
            if (want_quotient) quotient[position] = 1;
        }
    }
    while (position != 0) {
        position -= 1;
        const j = position;
        const prefix = (@as(u128, u[j + n]) << 64) | u[j + n - 1];
        std.debug.assert(prefix <= d);
        var q: u64 = undefined;
        var negative = false;
        if (prefix == d) {
            q = std.math.maxInt(u64);
            var borrow: u128 = 0;
            inline for (0..n) |i| {
                const product = @as(u128, q) * v[i] + borrow;
                const difference = @subWithOverflow(u[j + i], @as(u64, @truncate(product)));
                u[j + i] = difference[0];
                borrow = (product >> 64) + difference[1];
            }
            const top = @subWithOverflow(u[j + n], @as(u64, @intCast(borrow)));
            u[j + n] = top[0];
            negative = top[1] != 0;
        } else {
            const digit = divide192(prefix, u[j + n - 2], d, inverse);
            q = digit.quotient;
            var borrow: u128 = 0;
            inline for (0..n - 2) |i| {
                const product = @as(u128, q) * v[i] + borrow;
                const difference = @subWithOverflow(u[j + i], @as(u64, @truncate(product)));
                u[j + i] = difference[0];
                borrow = (product >> 64) + difference[1];
            }
            const top = @subWithOverflow(digit.remainder, borrow);
            u[j + n - 2] = @truncate(top[0]);
            u[j + n - 1] = @intCast(top[0] >> 64);
            negative = top[1] != 0;
            u[j + n] = if (negative) std.math.maxInt(u64) else 0;
        }
        if (negative) {
            q -= 1;
            var carry: u128 = 0;
            inline for (0..n) |i| {
                const sum = @as(u128, u[j + i]) + v[i] + carry;
                u[j + i] = @truncate(sum);
                carry = sum >> 64;
            }
            u[j + n] +%= @intCast(carry);
        }
        if (want_quotient) quotient[j] = q;
    }
    if (shift == 0) {
        @memcpy(remainder[0..n], u[0..n]);
    } else {
        const back: u6 = @intCast(@as(u7, 64) - shift);
        inline for (0..n) |i| remainder[i] = (u[i] >> shift) | (u[i + 1] << back);
    }
    return .{ .quotient = join(quotient), .remainder = join(remainder) };
}
pub fn exp(base: u256, exponent: u256) u256 {
    if (exponent == 0) return 1;
    if (exponent == 1 or base <= 1) return base;
    if (base == max_word) return if (exponent & 1 != 0) max_word else 1;
    // An even base becomes zero modulo2^256 once its accumulated two-adic
    // valuation reaches256. This also avoids work for huge even-base powers.
    if (base & 1 == 0) {
        if (exponent >= 256 or @as(u16, @ctz(base)) * @as(u16, @intCast(exponent)) >= 256) return 0;
    }
    const nibble_mask: u256 = 0x1111111111111111111111111111111111111111111111111111111111111111;
    const occupied = (exponent | (exponent >> 1) | (exponent >> 2) | (exponent >> 3)) & nibble_mask;
    // Table setup costs14 multiplications/squares. Select it only when grouping
    // nonzero bits into nibbles saves enough products to repay that setup.
    if (@popCount(exponent) - @popCount(occupied) > 16) return expWindow(base, exponent);
    const words = limbs(exponent);
    var bit: usize = 255 - @as(usize, @clz(exponent));
    var result = base;
    while (bit != 0) {
        bit -= 1;
        result = square(result);
        if ((words[bit / 64] >> @as(u6, @truncate(bit))) & 1 != 0) result = mul(result, base);
    }
    return result;
}

fn expWindow(base: u256, exponent: u256) u256 {
    var powers: [16]u256 = undefined;
    powers[0] = 1;
    powers[1] = base;
    inline for (2..16) |i| powers[i] = if (i % 2 == 0) square(powers[i / 2]) else mul(powers[i - 1], base);
    const words = limbs(exponent);
    var nibble: usize = (255 - @as(usize, @clz(exponent))) / 4;
    var result = powers[(words[nibble / 16] >> @as(u6, @intCast((nibble % 16) * 4))) & 15];
    while (nibble != 0) {
        result = square(square(square(square(result))));
        nibble -= 1;
        const digit = (words[nibble / 16] >> @as(u6, @intCast((nibble % 16) * 4))) & 15;
        if (digit != 0) result = mul(result, powers[digit]);
    }
    return result;
}
pub fn signextend(index: u256, value: u256) u256 {
    if (index >= 31) return value;
    const position: u8 = @intCast(index * 8 + 7);
    const sign: u256 = @as(u256, 1) << position;
    const mask = sign | (sign - 1);
    return if (value & sign != 0) value | ~mask else value & mask;
}
pub fn byte(index: u256, value: u256) u256 {
    if (index >= 32) return 0;
    const shift: u8 = @intCast((31 - index) * 8);
    return (value >> shift) & 0xff;
}
pub fn shl(shift: u256, value: u256) u256 {
    if (shift >= 256) return 0;
    return value << @as(u8, @intCast(shift));
}
pub fn shr(shift: u256, value: u256) u256 {
    if (shift >= 256) return 0;
    return value >> @as(u8, @intCast(shift));
}
pub fn sar(shift: u256, value: u256) u256 {
    if (shift >= 256) return if (isNegative(value)) max_word else 0;
    const signed: i256 = @bitCast(value);
    return @bitCast(signed >> @as(u8, @intCast(shift)));
}
pub fn signedLt(a: u256, b: u256) bool {
    const signed_a: i256 = @bitCast(a);
    const signed_b: i256 = @bitCast(b);
    return signed_a < signed_b;
}
pub fn signedGt(a: u256, b: u256) bool {
    const signed_a: i256 = @bitCast(a);
    const signed_b: i256 = @bitCast(b);
    return signed_a > signed_b;
}
pub inline fn fromBigEndian(bytes: []const u8) u256 {
    if (bytes.len >= 32) return loadBigEndian(bytes[bytes.len - 32 ..][0..32]);
    var padded: [32]u8 = @splat(0);
    @memcpy(padded[32 - bytes.len ..], bytes);
    return loadBigEndian(&padded);
}
inline fn loadBigEndian(bytes: *const [32]u8) u256 {
    // This is a memory representation load. Zig 0.17's logical array bitcasts
    // can otherwise lower a wide integer read to individual byte operations.
    const native = @as(*align(1) const u256, @ptrCast(bytes)).*;
    return std.mem.bigToNative(u256, native);
}
pub inline fn toBigEndian(value: u256) [32]u8 {
    var output: [32]u8 = undefined;
    @as(*align(1) u256, @ptrCast(&output)).* = std.mem.nativeToBig(u256, value);
    return output;
}

fn checkDivision(a: u256, b: u256) !void {
    try std.testing.expectEqual(if (b == 0) @as(u256, 0) else a / b, div(a, b));
    try std.testing.expectEqual(if (b == 0) @as(u256, 0) else a % b, mod(a, b));
}

fn checkModular(a: u256, b: u256, m: u256) !void {
    const sum = @as(u512, a) + b;
    const product = @as(u512, a) * b;
    try std.testing.expectEqual(if (m == 0) @as(u256, 0) else @as(u256, @intCast(sum % m)), addmod(a, b, m));
    try std.testing.expectEqual(if (m == 0) @as(u256, 0) else @as(u256, @intCast(product % m)), mulmod(a, b, m));
}

test "normalized division limb and shift boundaries" {
    const edge = [_]u256{ 0, 1, 2, 3, (@as(u256, 1) << 32) - 1, @as(u256, 1) << 32, (@as(u256, 1) << 63) - 1, @as(u256, 1) << 63, (@as(u256, 1) << 64) - 1, @as(u256, 1) << 64, (@as(u256, 1) << 64) + 1, (@as(u256, 1) << 127) - 1, @as(u256, 1) << 127, (@as(u256, 1) << 128) - 1, @as(u256, 1) << 128, (@as(u256, 1) << 128) + 1, (@as(u256, 1) << 191) - 1, @as(u256, 1) << 191, (@as(u256, 1) << 192) - 1, @as(u256, 1) << 192, (@as(u256, 1) << 192) + 1, sign_bit - 1, sign_bit, sign_bit + 1, max_word - 1, max_word };
    for (edge) |a| for (edge) |b| try checkDivision(a, b);
    for (edge) |a| for (edge) |b| for (edge) |m| try checkModular(a, b, m);
}

test "division trial correction and add back" {
    const half: u256 = @as(u256, 1) << 63;
    const full: u256 = std.math.maxInt(u64);
    // The estimate requires two corrections for this normalized two-limb divisor.
    try checkDivision((half - 1) << 128, (half << 64) | full);
    // This produces a trial top digit equal to radix, handled as radix - 1.
    try checkDivision(half << 128, (half << 64) | full);
    // Matching top two limbs hide the low-limb difference, requiring add-back.
    const denominator = (half << 128) | 1;
    const r = divideWords(4, limbs(denominator - 1), denominator, true);
    try std.testing.expectEqual(@as(u256, 0), r.quotient);
    try std.testing.expectEqual(denominator - 1, r.remainder);
    // Exercise each possible normalization shift around a near-multiple.
    for (0..64) |s| {
        const m = (@as(u256, 1) << @as(u8, @intCast(128 + s))) | full;
        const a = @as(u512, m) * full - 1;
        var numerator: [8]u64 = undefined;
        inline for (0..8) |i| numerator[i] = @truncate(a >> (64 * i));
        try std.testing.expectEqual(m - 1, divideWords(8, numerator, m, false).remainder);
    }
}

test "seeded mixed width division and modular arithmetic" {
    var random = std.Random.DefaultPrng.init(0x513849ae728311);
    const rng = random.random();
    const widths = [_]u9{ 1, 8, 32, 63, 64, 65, 96, 127, 128, 129, 160, 191, 192, 193, 224, 255, 256 };
    for (0..5000) |i| {
        const a = rng.int(u256) >> @as(u8, @intCast(256 - widths[i % widths.len]));
        const b = rng.int(u256) >> @as(u8, @intCast(256 - widths[(i / widths.len) % widths.len]));
        const m = rng.int(u256) >> @as(u8, @intCast(256 - widths[(i / (widths.len * widths.len)) % widths.len]));
        try checkDivision(a, b);
        try checkModular(a, b, m);
        const full_a = rng.int(u256);
        const full_b = rng.int(u256);
        const full_m = rng.int(u256);
        try checkDivision(full_a, full_b);
        try checkModular(full_a, full_b, full_m);
    }
}

test "arbitrary full 512-bit remainder" {
    var random = std.Random.DefaultPrng.init(0x31578723);
    const rng = random.random();
    for (0..3000) |i| {
        const wide = rng.int(u512);
        const m = rng.int(u256) >> @as(u8, @intCast(i % 256));
        var numerator: [8]u64 = undefined;
        inline for (0..8) |j| numerator[j] = @truncate(wide >> (64 * j));
        const expected: u256 = if (m == 0) 0 else @intCast(wide % m);
        try std.testing.expectEqual(expected, divideWords(8, numerator, m, false).remainder);
    }
}

test "signed operation extrema and endian native path" {
    try std.testing.expectEqual(sign_bit, sdiv(sign_bit, max_word));
    try std.testing.expectEqual(@as(u256, 0) -% 2, sdiv(@as(u256, 0) -% 7, 3));
    try std.testing.expectEqual(@as(u256, 0) -% 1, smod(@as(u256, 0) -% 7, 3));
    const value: u256 = 0x123456789abcdeffedcba9876543210123456789abcdeffedcba987654321001;
    const bytes = toBigEndian(value);
    try std.testing.expectEqual(value, fromBigEndian(&bytes));
    try std.testing.expectEqual(@as(u256, 0x1234), fromBigEndian(&.{ 0x12, 0x34 }));
    const longer = [_]u8{0xff} ++ bytes;
    try std.testing.expectEqual(value, fromBigEndian(&longer));
}

test "endian memory access handles every width and byte alignment" {
    var buffer: [96]u8 = undefined;
    for (&buffer, 0..) |*byte_value, i| byte_value.* = @truncate(i * 197 + 19);
    for (0..16) |offset| {
        for (0..65) |length| {
            const input = buffer[offset..][0..length];
            var expected: u256 = 0;
            for (input) |byte_value| expected = (expected << 8) | byte_value;
            try std.testing.expectEqual(expected, fromBigEndian(input));
            var encoded: [32]u8 = undefined;
            std.mem.writeInt(u256, &encoded, expected, .big);
            try std.testing.expectEqualSlices(u8, &encoded, &toBigEndian(expected));
        }
    }
}

test "four-limb division by two-limb divisors matches native arithmetic" {
    var prng = std.Random.DefaultPrng.init(0x7940c8d5);
    const random = prng.random();
    for (0..2000) |i| {
        const high = (random.int(u64) >> @as(u6, @intCast(i % 64))) | 1;
        const divisor = (@as(u256, high) << 64) | random.int(u64);
        for ([_]u256{ divisor - 1, divisor, divisor + 1, max_word, random.int(u256) }) |numerator| {
            try checkDivision(numerator, divisor);
        }
    }
}

fn referenceExp(base: u256, exponent: u256) u256 {
    var result: u256 = 1;
    var factor = base;
    var power = exponent;
    while (power != 0) {
        if (power & 1 != 0) result *%= factor;
        power >>= 1;
        if (power != 0) factor *%= factor;
    }
    return result;
}

test "unrolled multiplication and square preserve every carry" {
    var random = std.Random.DefaultPrng.init(0x77883312);
    const rng = random.random();
    const edges = [_]u256{ 0, 1, 2, 3, max_word, max_word - 1, sign_bit, sign_bit - 1, (@as(u256, 1) << 64) - 1, (@as(u256, 1) << 128) - 1, (@as(u256, 1) << 192) - 1 };
    for (edges) |a| {
        try std.testing.expectEqual(a *% a, square(a));
        for (edges) |b| try std.testing.expectEqual(a *% b, mul(a, b));
    }
    for (0..10000) |i| {
        const a = rng.int(u256) >> @as(u8, @truncate(i));
        const b = rng.int(u256);
        try std.testing.expectEqual(a *% b, mul(a, b));
        try std.testing.expectEqual(b *% b, square(b));
    }
}

test "adaptive exponentiation covers dense sparse and even base powers" {
    const exponents = [_]u256{ 0, 1, 2, 3, 15, 16, 17, 127, 128, 255, 256, 257, 0xffff, 0xffffff, 0x10001, sign_bit, sign_bit | 1, max_word, 0x1111111111111111111111111111111111111111111111111111111111111111 };
    const bases = [_]u256{ 0, 1, 2, 3, 10, 255, 256, 257, sign_bit, max_word, max_word - 1, 0xf123456789abcdef123456789abcdef123456789abcdef123456789abcdef };
    for (bases) |base| for (exponents) |exponent| try std.testing.expectEqual(referenceExp(base, exponent), exp(base, exponent));
    var random = std.Random.DefaultPrng.init(0x384829339);
    const rng = random.random();
    for (0..2000) |i| {
        const base = rng.int(u256);
        const exponent = rng.int(u256) >> @as(u8, @truncate(i));
        try std.testing.expectEqual(referenceExp(base, exponent), exp(base, exponent));
        if (exponent != 0) try std.testing.expectEqual(referenceExp(base, exponent), expWindow(base, exponent));
    }
}

test "reciprocal and192by128 division match integer arithmetic" {
    var random = std.Random.DefaultPrng.init(0x973829162);
    const rng = random.random();
    const edges = [_]u128{ @as(u128, 1) << 127, (@as(u128, 1) << 127) + 1, (@as(u128, 1) << 127) | std.math.maxInt(u64), std.math.maxInt(u128) - 1, std.math.maxInt(u128) };
    for (edges) |d| {
        try std.testing.expectEqual(@as(u64, @intCast(@as(u192, std.math.maxInt(u192)) / @as(u192, d) - (@as(u192, 1) << 64))), reciprocal128(d));
        for ([_]u128{ 0, d / 2, d - 1 }) |high| for ([_]u64{ 0, 1, std.math.maxInt(u64) }) |low| {
            const numerator = (@as(u192, high) << 64) | low;
            const digit = divide192(high, low, d, reciprocal128(d));
            try std.testing.expectEqual(@as(u64, @intCast(numerator / d)), digit.quotient);
            try std.testing.expectEqual(@as(u128, @intCast(numerator % d)), digit.remainder);
        };
    }
    for (0..10000) |_| {
        const d = rng.int(u128) | (@as(u128, 1) << 127);
        const inverse = reciprocal128(d);
        try std.testing.expectEqual(@as(u64, @intCast(@as(u192, std.math.maxInt(u192)) / @as(u192, d) - (@as(u192, 1) << 64))), inverse);
        const high = rng.int(u128) % d;
        const low = rng.int(u64);
        const numerator = (@as(u192, high) << 64) | low;
        const digit = divide192(high, low, d, inverse);
        try std.testing.expectEqual(@as(u64, @intCast(numerator / d)), digit.quotient);
        try std.testing.expectEqual(@as(u128, @intCast(numerator % d)), digit.remainder);
    }
}

test "reciprocal quotient equality and low-limb add-back" {
    const denominators = [_]u256{ (@as(u256, 1) << 127) + 1, (@as(u256, 1) << 191) + 1, sign_bit | (@as(u256, 1) << 64) | 1, max_word };
    for (denominators) |d| {
        for ([_]u64{ 1, 2, 0x8000000000000000, std.math.maxInt(u64) }) |q| {
            const numerator = (@as(u512, d) << 192) * q - 1;
            var digits: [8]u64 = undefined;
            inline for (0..8) |i| digits[i] = @truncate(numerator >> (i * 64));
            try std.testing.expectEqual(d - 1, divideWords(8, digits, d, false).remainder);
        }
    }
}

test "sparse divisors with a normalized power of two leading limb" {
    var prng = std.Random.DefaultPrng.init(0xd963827e156b4ac0);
    const random = prng.random();
    for (64..256) |bit| {
        const shift: u8 = @intCast(bit);
        const mask = (@as(u256, 1) << @as(u8, @intCast(bit - 63))) - 1;
        for (0..8) |_| {
            const divisor = (@as(u256, 1) << shift) | (random.int(u256) & mask);
            try checkDivision(random.int(u256), divisor);
            try checkDivision(std.math.maxInt(u256), divisor);
            try checkDivision(divisor, divisor);
            try checkDivision(divisor - 1, divisor);
            try checkModular(random.int(u256), random.int(u256), divisor);
        }
    }
}

fn checkStackMulmod(a: u256, b: u256, modulus: u256) !void {
    const guard_before: u256 = 0xabcd0123456789ef;
    const guard_after: u256 = max_word - 0x1234;
    var words = [_]u256{ guard_before, modulus, b, a, guard_after };
    const expected = mulmod(a, b, modulus);
    const integer_expected: u256 = if (modulus == 0) 0 else @intCast((@as(u512, a) * b) % modulus);
    mulmodStack(words[1..4]);
    try std.testing.expectEqual(integer_expected, expected);
    try std.testing.expectEqualSlices(u256, &.{ guard_before, expected, b, a, guard_after }, &words);
}

test "stack MULMOD entry preserves its inputs and matches integer arithmetic" {
    const edges = [_]u256{ 0, 1, 2, std.math.maxInt(u64), @as(u256, 1) << 64, std.math.maxInt(u128), @as(u256, 1) << 128, @as(u256, 1) << 192, sign_bit, max_word - 1, max_word };
    for (edges) |a| for (edges) |b| for (edges) |modulus| try checkStackMulmod(a, b, modulus);
    var prng = std.Random.DefaultPrng.init(0xd9a15378642cbef0);
    const random = prng.random();
    for (0..4000) |_| {
        const a = random.int(u256);
        const b = random.int(u256);
        const modulus = random.int(u256) >> random.int(u8);
        try checkStackMulmod(a, b, modulus);
    }
}
