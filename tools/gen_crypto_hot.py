#!/usr/bin/env python3
"""Generates src/parts/31-crypto-hot.ps1 - the two unrolled hot loops of the agent's crypto.

A PowerShell function call and an array index each cost a fraction of a microsecond,
which is the whole cost of a 32-bit primitive in the interpreter, so the inner loops are
unrolled over named locals and emitted as straight-line code. Everything here is
mechanical; edit this script, never the generated file:

    python tools/gen_crypto_hot.py [rounds] [output-path]

PS 2.0 has no shift operators, so every rotate/shift is arithmetic:
    x >> n  ==  (x - (x % 2^n)) / 2^n        exact integer quotient
    x << n  ==  x * 2^n
Values are held as uint64, exact while nothing overflows (PowerShell silently turns an
overflowing integer into a double), or as int64 where the accumulation is signed.

The generated file is a fragment of Invoke-Agent's body (4-space indent) and is unit-tested
against RFC 8439 and secp256r1 vectors by tests/test-crypto.ps1.
"""
import io
import os
import random
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'parts', '31-crypto-hot.ps1')
M32 = 4294967295
P32 = 4294967296
P_CURVE = 115792089210356248762697446949407573530086143415290314195533631308867097853951
X = 1 << 32


def limbs(v):
    return ", ".join(str((v >> (32 * i)) & M32) for i in range(8))


# ── ChaCha20 ───────────────────────────────────────────────────────────────────

def chacha_lines(rounds):
    L = []
    for i in range(16):
        L.append("        $x%d = $s[%d]\n" % (i, i))
    QRS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]
    # rotate-left constants: (n, multiplier 2^n, divisor 2^(32-n))
    ROTS = [(16, 65536, 65536), (12, 4096, 1048576), (8, 256, 16777216), (7, 128, 33554432)]

    def rot(dst, src, n, mul, div):
        return ("        $t = ${d} -bxor ${s}; $q = $t % {div}; ${d} = ((($t * {mul}) -bor (($t - $q) / {div}))) -band $m\n"
                .format(d=dst, s=src, div=div, mul=mul))

    for r in range(rounds):
        if r == 0:
            L.append("        # column rounds, then diagonal rounds\n")
        for (a, b, c, d) in QRS:
            L.append("        $x{a} = ($x{a} + $x{b}) -band $m\n".format(a=a, b=b))
            L.append(rot("x%d" % d, "x%d" % a, *ROTS[0]))
            L.append("        $x{c} = ($x{c} + $x{d}) -band $m\n".format(c=c, d=d))
            L.append(rot("x%d" % b, "x%d" % c, *ROTS[1]))
            L.append("        $x{a} = ($x{a} + $x{b}) -band $m\n".format(a=a, b=b))
            L.append(rot("x%d" % d, "x%d" % a, *ROTS[2]))
            L.append("        $x{c} = ($x{c} + $x{d}) -band $m\n".format(c=c, d=d))
            L.append(rot("x%d" % b, "x%d" % c, *ROTS[3]))
    for i in range(16):
        L.append("        $x%d = ($x%d + $s[%d]) -band $m\n" % (i, i, i))
    L.append("        # keystream = the 16 words little-endian\n")
    for i in range(16):
        L.append("        [Array]::Copy([BitConverter]::GetBytes([uint32]$x%d), 0, $ks, %d, 4)\n" % (i, 4 * i))
    L.append("        $e = $off + $len\n")
    L.append("        while ($off -lt $e) { $data[$off] = $data[$off] -bxor $ks[$i]; $i++; $off++ }\n")
    L.append("    }\n")
    return L


# ── secp256r1 field reduction ──────────────────────────────────────────────────

def fold_lines():
    """Fold the 16 product words down to 8 with x^8 = x^7 - x^6 - x^3 + 1 (mod p).

    A coefficient is a dict {source index: signed multiplier}. Each pass replaces the words
    above limb 7 through x^(8+k) = x^(k+7) - x^(k+6) - x^(k+3) + x^k, which drops the word
    count by one, so eight passes are needed. Returns (source lines, bound in units of
    2^32). The whole fold is asserted against the real modulus on random inputs before a
    line is emitted - the hand-expanded form of this was wrong twice."""
    coeff = [{j: 1} for j in range(16)]
    bound = 1
    lines = []
    prev = 'u'
    for name in 'ABCDEFGH':
        low, high = coeff[:8], coeff[8:]
        out = [{} for _ in range(max(8, len(high) + 7))]
        for j in range(8):
            for src, mult in low[j].items():
                out[j][src] = out[j].get(src, 0) + mult
        for k, terms in enumerate(high):
            for src, mult in terms.items():
                for off, sign in ((7, 1), (6, -1), (3, -1), (0, 1)):
                    out[k + off][src] = out[k + off].get(src, 0) + sign * mult
        exprs = []
        for j, terms in enumerate(out):
            parts = []
            for src in sorted(terms, key=lambda i: (abs(terms[i]) != 1, i)):
                mult = terms[src]
                if mult == 0:
                    continue
                if mult == 1:
                    parts.append('$%s%d' % (prev, src))
                elif mult == -1:
                    parts.append('- $%s%d' % (prev, src))
                elif mult > 0:
                    parts.append('%d * $%s%d' % (mult, prev, src))
                else:
                    parts.append('- %d * $%s%d' % (-mult, prev, src))
                if mult > 0 and not parts[-1].startswith('-') and len(parts) > 1:
                    parts[-1] = '+ ' + parts[-1]
            exprs.append('$%s%d = %s' % (name, j, ' '.join(parts)))
        lines.append("        " + "; ".join(exprs) + "\n")
        lines.append("        # pass %s: %d words\n" % (name, len(out)))
        prev = name
        coeff = out
        bound = max(sum(abs(m) for m in t.values()) for t in out) * bound
    assert len(coeff) == 8, len(coeff)
    rng = random.Random(1)
    for _ in range(300):
        u = [rng.randrange(1 << 32) for _ in range(16)]
        prod = sum(v << (32 * i) for i, v in enumerate(u))
        val = sum(sum(mult * u[src] for src, mult in t.items()) * X ** j for j, t in enumerate(coeff))
        assert (val - prod) % P_CURVE == 0
    global FOLD_COEFF
    FOLD_COEFF = coeff
    return lines, bound


FOLD_COEFF = None


FOLD_LINES, FOLD_BOUND = fold_lines()
# The per-limb bias keeps every biased word non-negative: the power of two above 2 * bound
# (the bound is in units of 2^32, so the bias sits about 33 bits above it). The carry out of
# a biased word is then below 2^(BIAS_BITS - 32), and c * K stays inside 256 bits.
BIAS = 1 << ((2 * FOLD_BOUND - 1).bit_length() + 32)
BIAS_BITS = BIAS.bit_length() - 1


def fmul_lines():
    L = []
    L.append("\n    # r = a * b mod p. a and b are 8-limb arrays already below p; $r is the caller's\n"
             "    # result array (it may alias a or b: both operands are read before $r is written).\n"
             "    # Schoolbook with a running carry (a partial sum r + a*b + carry is below 2^64\n"
             "    # because a, b, r, carry < 2^32), then eight folds of the top words with\n"
             "    # x^8 = x^7 - x^6 - x^3 + 1 (mod p), x = 2^32, in signed 64-bit accumulators, then\n"
             "    # the bias/carry that makes the fold unsigned again.\n"
             "    function F-Mul([uint32[]]$a, [uint32[]]$b, [uint32[]]$r) {\n"
             "        $m = [uint64]4294967295; $p = [uint64]4294967296; $c = [uint64]0\n")
    for i in range(8):
        L.append("        $a%d = [uint64]$a[%d]; $b%d = [uint64]$b[%d]\n" % (i, i, i, i))
    for i in range(8):
        if i > 0:
            L.append("        $c = [uint64]0\n")
        for j in range(8):
            k = i + j
            base = "" if i == 0 else "$r%d + " % k
            L.append("        $t = %s$a%d * $b%d + $c; $r%d = $t -band $m; $c = ($t - $r%d) / $p\n" % (base, i, j, k, k))
        L.append("        $r%d = $c\n" % (i + 8))
    L.append("        # the product's 16 words as signed accumulators; the folds are derived and\n"
             "        # verified by tools/gen_crypto_hot.py, never hand-expanded.\n")
    L.append("        " + "; ".join("$u%d = [int64]$r%d" % (i, i) for i in range(16)) + "\n")
    L += FOLD_LINES
    L.append("        # after the folds every |H_j| < %d * 2^32.\n" % FOLD_BOUND)
    L.append("        # v = H_j + BIAS + carry_in: the bias keeps v non-negative (so the quotient is an\n"
             "        # exact integer); limb 7's carry is the top word c.\n")
    L.append("        $m64 = [int64]4294967295; $p64 = [int64]4294967296; $bi = [int64]%d; $c = [int64]0\n" % BIAS)
    for j in range(8):
        if j == 0:
            L.append("        $v = $H0 + $bi; $r[0] = [uint32]($v -band $m64); $q = $v % $p64; $c = ($v - $q) / $p64\n")
        else:
            L.append("        $v = $H%d + $bi + $c; $r[%d] = [uint32]($v -band $m64); $q = $v %% $p64; $c = ($v - $q) / $p64\n" % (j, j))
    # Tail (not unrolled). The biased value is U = R + c * 2^256 (R = $r[0..7], c = $c);
    # what was added is BIAS * (1 + x + ... + x^7), i.e. D mod p; and 2^256 = K mod p.
    L.append('''        # r = R + c * K (c < 2^%d, K < 2^225)
        $cy = [uint64]0
        for ($i = 0; $i -lt 8; $i++) {
            $t = [uint64]$r[$i] + ([uint64]$fK[$i] * [uint64]$c) + $cy
            $lo = $t -band $m
            $r[$i] = [uint32]$lo
            $cy = ($t - $lo) / $p
        }
        # a carry out of limb 7 means the sum passed 2^256 = K once more: add K again
        # (K < 2^225, so that add cannot carry)
        while ($cy -ne 0) {
            $cy = [uint64]0
            for ($i = 0; $i -lt 8; $i++) {
                $t = [uint64]$r[$i] + [uint64]$fK[$i] + $cy
                $lo = $t -band $m
                $r[$i] = [uint32]$lo
                $cy = ($t - $lo) / $p
            }
        }
        # r = r + (p - D); a carry out of that add is again 2^256 = K. Every helper's
        # return value is $null-captured: F-Mul itself returns nothing (a stray value would
        # ride up through F-Sqr into the point functions' output).
        if (F-AddArr $r $fPD) { $null = F-AddArr $r $fK }
        # one conditional subtraction lands the result in [0, p)
        if (F-CmpP $r) { $null = F-SubArr $r $fP }
    }
''' % (BIAS_BITS - 32 + 1))
    return L


HEADER = '''    # ── 31-crypto-hot.ps1 ─ GENERATED by tools/gen_crypto_hot.py - do not edit ─────
    # The two inner loops of the agent's record and key-exchange crypto, unrolled over
    # named locals: a PowerShell function call or an array index costs about as much as the
    # 32-bit primitive it carries, and these loops run thousands of times per handshake and
    # per megabyte on the wire. The bound each loop rests on is stated where it is used.
    #
    # PS 2.0 has no shift operators: a shift is arithmetic - an exact quotient
    # ((v - v %% 2^n) / 2^n) and a multiply - and every intermediate is sized not to
    # overflow (PowerShell turns an overflowing integer into a double without a word).
    #
    # secp256r1 field constants, 8 little-endian 32-bit limbs, x = 2^32:
    $fP = [uint32[]]@(@P@)
    # K = 2^256 mod p = x^7 - x^6 - x^3 + 1
    $fK = [uint32[]]@(@K@)
    # D = (BIAS * (x^8 - 1) / (x - 1)) mod p with BIAS = 2^@B@ (F-Mul's per-limb bias),
    # PD = p - D.
    $fD = [uint32[]]@(@D@)
    $fPD = [uint32[]]@(@PD@)

    # One ChaCha20 block XORed into $data[$off .. $off+$len), len <= 64. $s holds the 16
    # state words as uint64 (each < 2^32); the caller owns the counter word. A rotate is a
    # multiply by 2^n plus an exact quotient by 2^(32-n): t * 2^n < 2^64 because t < 2^32.
    function ChaCha20-Xor([uint64[]]$s, [byte[]]$data, [int]$off, [int]$len) {
        $m = [uint64]4294967295
        $ks = New-Object 'byte[]' 64
        $i = 0
'''


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    path = sys.argv[2] if len(sys.argv) > 2 else OUT
    d = (BIAS * ((X ** 8 - 1) // (X - 1))) % P_CURVE
    text = (HEADER.replace('@P@', limbs(P_CURVE)).replace('@K@', limbs((1 << 256) % P_CURVE))
            .replace('@D@', limbs(d)).replace('@PD@', limbs(P_CURVE - d)).replace('@B@', str(BIAS_BITS)))
    text = text.replace('%%', '%')
    text += "".join(chacha_lines(rounds))
    text += "".join(fmul_lines())
    with io.open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(text)
    print('wrote', os.path.normpath(path), len(text.splitlines()), 'lines; fold bound', FOLD_BOUND, 'bias 2^%d' % BIAS_BITS)


if __name__ == '__main__':
    main()
