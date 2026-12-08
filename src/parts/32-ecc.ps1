    # ── 32-ecc.ps1 ─ secp256r1 ECDH (TLS 1.3 key_share / shared secret) ──────────
    # Field elements are 8 little-endian 32-bit limbs (uint32[]). Points are Jacobian
    # (X, Y, Z) as an object[] of three elements. The scalar multiplication is a Montgomery
    # ladder over 256 bits with a masked conditional swap - no branch on a key bit.
    # Group order n, curve coefficient b, generator G, p - 2 (the inversion exponent), and
    # c0 = 2^256 - n (the ladder's implicit leading bit, taken off the scalar).
    $eN = [uint32[]]@(4234356049, 4089039554, 2803342980, 3169254061, 4294967295, 4294967295, 0, 4294967295)
    $eB = [uint32[]]@(668098635, 1003371582, 3428036854, 1696401072, 1989707452, 3018571093, 2855965671, 1522939352)
    $eGx = [uint32[]]@(3633889942, 4104206661, 770388896, 1996717441, 1671708914, 4173129445, 3777774151, 1796723186)
    $eGy = [uint32[]]@(935285237, 3417718888, 1798397646, 734933847, 2081398294, 2397563722, 4263149467, 1340293858)
    $ePm2 = [uint32[]]@(4294967293, 4294967295, 4294967295, 0, 0, 0, 1, 4294967295)
    $eC0 = [uint32[]]@(60611247, 205927741, 1491624315, 1125713234, 0, 0, 4294967295, 0)

    # A zero field element. New-Object costs tens of microseconds per call and the point
    # functions allocate a few dozen per step, so the array comes from Clone of a template.
    $fZero = New-Object 'uint32[]' 8
    function New-F { return ,([uint32[]]$fZero.Clone()) }
    function F-Copy($a, $r) { [Array]::Copy($a, $r, 8) }
    function F-Clone($a) { $r = New-F; [Array]::Copy($a, $r, 8); return ,$r }
    function F-Zero([uint32[]]$r) { for ($i = 0; $i -lt 8; $i++) { $r[$i] = [uint32]0 } }
    $fTmp = New-F
    # r += a (mod 2^256), returns the carry. Sums are < 2^33 in uint64.
    function F-AddArr([uint32[]]$r, [uint32[]]$a) {
        $c = [uint64]0
        for ($i = 0; $i -lt 8; $i++) {
            $t = [uint64]$r[$i] + [uint64]$a[$i] + $c
            $lo = $t -band [uint64]4294967295
            $r[$i] = [uint32]$lo
            $c = ($t - $lo) / [uint64]4294967296
        }
        return [int]$c
    }
    # r -= a (mod 2^256), returns the borrow.
    function F-SubArr([uint32[]]$r, [uint32[]]$a) {
        $br = [int64]0
        for ($i = 0; $i -lt 8; $i++) {
            $t = [int64]$r[$i] - [int64]$a[$i] - $br
            if ($t -lt 0) { $t = $t + 4294967296; $br = [int64]1 } else { $br = [int64]0 }
            $r[$i] = [uint32]$t
        }
        return [int]$br
    }
    # a >= b ?
    function F-Cmp($a, $b) {
        for ($i = 7; $i -ge 0; $i--) {
            if ($a[$i] -gt $b[$i]) { return $true }
            if ($a[$i] -lt $b[$i]) { return $false }
        }
        return $true
    }
    function F-CmpP([uint32[]]$r) { return (F-Cmp $r $fP) }
    function F-IsZero($a) {
        for ($i = 0; $i -lt 8; $i++) { if ($a[$i] -ne 0) { return $false } }
        return $true
    }
    # r = a + b mod p (a, b < p): one conditional subtraction. ALIAS-SAFE: the sum is built
    # in a scratch element, so r may be the same array as a or b (or both).
    function F-Add($a, $b, $r) {
        F-Copy $a $fTmp
        $c = F-AddArr $fTmp $b
        if ($c -ne 0 -or (F-CmpP $fTmp)) { $null = F-SubArr $fTmp $fP }
        F-Copy $fTmp $r
    }
    # r = a - b mod p (a, b < p): add p when the subtraction borrowed. Alias-safe as F-Add.
    function F-Sub($a, $b, $r) {
        F-Copy $a $fTmp
        $br = F-SubArr $fTmp $b
        if ($br -ne 0) { $null = F-AddArr $fTmp $fP }
        F-Copy $fTmp $r
    }
    function F-Sqr($a, $r) { F-Mul $a $a $r }
    # r = a^(p-2) mod a: Fermat inversion, fixed 256 square-and-multiply steps.
    function F-Inv($a, $r) {
        F-Zero $r
        $r[0] = [uint32]1
        $t = New-F
        for ($li = 7; $li -ge 0; $li--) {
            $w = [uint64]$ePm2[$li]
            for ($bi = 31; $bi -ge 0; $bi--) {
                F-Sqr $r $r
                $pw = $pow2[$bi]
                $q = $w % $pw
                if (((($w - $q) / $pw) % 2) -ne 0) { F-Mul $r $a $t; F-Copy $t $r }
            }
        }
    }
    # ── Jacobian point arithmetic ──
    # Doubling for a = -3 (GECC algorithm 3.21):
    #   delta = Z^2, gamma = Y^2, beta = X*gamma, alpha = 3*(X - delta)*(X + delta)
    #   X3 = alpha^2 - 8*beta, Z3 = (Y + Z)^2 - gamma - delta, Y3 = alpha*(4*beta - X3) - 8*gamma^2
    function Ec-Double($P) {
        $X = $P[0]; $Y = $P[1]; $Z = $P[2]
        $delta = New-F; F-Sqr $Z $delta
        $gamma = New-F; F-Sqr $Y $gamma
        $beta = New-F; F-Mul $X $gamma $beta
        $t1 = New-F; F-Sub $X $delta $t1
        $t2 = New-F; F-Add $X $delta $t2
        $alpha = New-F; F-Mul $t1 $t2 $alpha
        F-Add $alpha $alpha $t1
        F-Add $t1 $alpha $alpha
        $beta4 = New-F; F-Add $beta $beta $beta4; F-Add $beta4 $beta4 $beta4
        $beta8 = New-F; F-Add $beta4 $beta4 $beta8
        $X3 = New-F; F-Sqr $alpha $X3; F-Sub $X3 $beta8 $X3
        $Z3 = New-F; F-Add $Y $Z $Z3; F-Sqr $Z3 $Z3; F-Sub $Z3 $gamma $Z3; F-Sub $Z3 $delta $Z3
        $t1 = New-F; F-Sub $beta4 $X3 $t1
        $t3 = New-F; F-Mul $alpha $t1 $t3
        $t2 = New-F; F-Sqr $gamma $t2; F-Add $t2 $t2 $t2; F-Add $t2 $t2 $t2; F-Add $t2 $t2 $t2
        $Y3 = New-F; F-Sub $t3 $t2 $Y3
        return ,@($X3, $Y3, $Z3)
    }
    # General Jacobian addition (GECC algorithm 3.22 / add-2007-bl). P and Q must both be
    # finite and distinct - always true between a ladder's two registers.
    function Ec-Add($P, $Q) {
        $X1 = $P[0]; $Y1 = $P[1]; $Z1 = $P[2]
        $X2 = $Q[0]; $Y2 = $Q[1]; $Z2 = $Q[2]
        $Z1Z1 = New-F; F-Sqr $Z1 $Z1Z1
        $Z2Z2 = New-F; F-Sqr $Z2 $Z2Z2
        $U1 = New-F; F-Mul $X1 $Z2Z2 $U1
        $U2 = New-F; F-Mul $X2 $Z1Z1 $U2
        $S1 = New-F; F-Mul $Y1 $Z2 $S1; F-Mul $S1 $Z2Z2 $S1
        $S2 = New-F; F-Mul $Y2 $Z1 $S2; F-Mul $S2 $Z1Z1 $S2
        $H = New-F; F-Sub $U2 $U1 $H
        $t = New-F; F-Add $H $H $t
        $I = New-F; F-Sqr $t $I
        $J = New-F; F-Mul $H $I $J
        $t = New-F; F-Sub $S2 $S1 $t
        $r = New-F; F-Add $t $t $r
        $V = New-F; F-Mul $U1 $I $V
        $X3 = New-F; F-Sqr $r $X3
        $t = New-F; F-Add $V $V $t; F-Add $t $J $t
        F-Sub $X3 $t $X3
        $Z3 = New-F; F-Add $Z1 $Z2 $Z3; F-Sqr $Z3 $Z3; F-Sub $Z3 $Z1Z1 $Z3; F-Sub $Z3 $Z2Z2 $Z3; F-Mul $Z3 $H $Z3
        $Y3 = New-F; F-Sub $V $X3 $Y3; F-Mul $r $Y3 $Y3
        $t = New-F; F-Mul $S1 $J $t; F-Add $t $t $t
        F-Sub $Y3 $t $Y3
        return ,@($X3, $Y3, $Z3)
    }
    # Conditional swap of two points, mask = 0 or 0xFFFFFFFF (XOR swap on every limb).
    function Ec-Cswap($A, $B, [uint32]$msk) {
        for ($c = 0; $c -lt 3; $c++) {
            $x = $A[$c]; $y = $B[$c]
            for ($i = 0; $i -lt 8; $i++) {
                $t = $msk -band ($x[$i] -bxor $y[$i])
                $x[$i] = $x[$i] -bxor $t
                $y[$i] = $y[$i] -bxor $t
            }
        }
    }
    # k*P, k any 8-limb value: the ladder starts at (P, 2P) - the implicit leading 1 of a
    # 256-bit scalar - so what it computes is ((2^256 + k) mod n) * P. Callers that need an
    # exact d pass k = (d - c0) mod n.
    function Ec-Mul256([uint32[]]$k, $P) {
        $R0 = @((F-Clone $P[0]), (F-Clone $P[1]), (F-Clone $P[2]))
        $R1 = Ec-Double $R0
        for ($li = 7; $li -ge 0; $li--) {
            $w = [uint64]$k[$li]
            for ($bi = 31; $bi -ge 0; $bi--) {
                $pw = $pow2[$bi]
                $q = $w % $pw
                $msk = [uint32]0
                if (((($w - $q) / $pw) % 2) -ne 0) { $msk = [uint32]4294967295 }
                Ec-Cswap $R0 $R1 $msk
                $t = Ec-Add $R0 $R1
                $R0 = Ec-Double $R0
                $R1 = $t
                Ec-Cswap $R0 $R1 $msk
            }
        }
        return ,@($R0, $R1)
    }
    # d*P for 1 <= d < n. Returns both ladder registers (R0 = d*P, R1 = R0 + P) as one
    # array object.
    function Ec-Mul([uint32[]]$d, $P) {
        $k = New-F
        # The ladder adds only DISTINCT finite points. For d in {n-2, n-1} its running
        # registers pass through the point at infinity ((n-1)P + P), which the addition
        # cannot handle - so those two are computed three lower and P is added back after.
        $n3 = New-F
        F-Copy $eN $n3
        $null = F-SubArr $n3 ([uint32[]]@(3, 0, 0, 0, 0, 0, 0, 0))
        # d = 1 maps to the 257-bit ladder scalar 2n + 1, whose running registers pass
        # through infinity too (floor((2n+1)/2) = n) - it is its own trivial answer.
        $one = [uint32[]]@(1, 0, 0, 0, 0, 0, 0, 0)
        if ((F-Cmp $d $one) -and (F-Cmp $one $d)) { return ,@($P, (Ec-Double $P)) }
        $shift = $false
        if (-not (F-Cmp $n3 $d)) {
            $d3 = New-F
            F-Sub $d ([uint32[]]@(3, 0, 0, 0, 0, 0, 0, 0)) $d3
            $d = $d3
            $shift = $true
        }
        if (F-Cmp $d $eC0) { F-Sub $d $eC0 $k }
        else {
            # d < c0 < 2^224, so d + n < 2^256: no wrap
            F-Copy $d $k
            $null = F-AddArr $k $eN
            $null = F-SubArr $k $eC0
        }
        $r = Ec-Mul256 $k $P
        if ($shift) {
            $p3 = Ec-Add (Ec-Double $P) $P
            $r[0] = Ec-Add $r[0] $p3
            $r[1] = Ec-Add $r[1] $p3
        }
        return ,$r
    }
    # Jacobian -> affine: writes 04 || X || Y (65 bytes) at $off.
    function Ec-Affine($P, [byte[]]$out, [int]$off) {
        $zi = New-F; F-Inv $P[2] $zi
        $zi2 = New-F; F-Sqr $zi $zi2
        $x = New-F; F-Mul $P[0] $zi2 $x
        $zi3 = New-F; F-Mul $zi2 $zi $zi3
        $y = New-F; F-Mul $P[1] $zi3 $y
        $out[$off] = [byte]4
        for ($i = 0; $i -lt 8; $i++) {
            $v = [uint64]$x[7 - $i]
            $q = $v % 16777216; $out[($off + 1 + 4 * $i)] = [byte](($v - $q) / 16777216); $v = $q
            $q = $v % 65536; $out[($off + 2 + 4 * $i)] = [byte](($v - $q) / 65536); $v = $q
            $q = $v % 256; $out[($off + 3 + 4 * $i)] = [byte](($v - $q) / 256)
            $out[($off + 4 + 4 * $i)] = [byte]$q
        }
        for ($i = 0; $i -lt 8; $i++) {
            $v = [uint64]$y[7 - $i]
            $q = $v % 16777216; $out[($off + 33 + 4 * $i)] = [byte](($v - $q) / 16777216); $v = $q
            $q = $v % 65536; $out[($off + 34 + 4 * $i)] = [byte](($v - $q) / 65536); $v = $q
            $q = $v % 256; $out[($off + 35 + 4 * $i)] = [byte](($v - $q) / 256)
            $out[($off + 36 + 4 * $i)] = [byte]$q
        }
    }
    # The x-coordinate of a Jacobian point, 32 big-endian bytes.
    function Ec-AffineX($P, [byte[]]$out, [int]$off) {
        $zi = New-F; F-Inv $P[2] $zi
        $zi2 = New-F; F-Sqr $zi $zi2
        $x = New-F; F-Mul $P[0] $zi2 $x
        for ($i = 0; $i -lt 8; $i++) {
            $v = [uint64]$x[7 - $i]
            $q = $v % 16777216; $out[($off + 4 * $i)] = [byte](($v - $q) / 16777216); $v = $q
            $q = $v % 65536; $out[($off + 1 + 4 * $i)] = [byte](($v - $q) / 65536); $v = $q
            $q = $v % 256; $out[($off + 2 + 4 * $i)] = [byte](($v - $q) / 256)
            $out[($off + 3 + 4 * $i)] = [byte]$q
        }
    }
    # 32 big-endian bytes -> limbs.
    function F-FromBE([byte[]]$b, [int]$o) {
        $r = New-F
        for ($i = 0; $i -lt 8; $i++) {
            $v = ([uint64]$b[($o + 4 * $i)] * [uint64]16777216) + ([uint64]$b[($o + 1 + 4 * $i)] * [uint64]65536) + ([uint64]$b[($o + 2 + 4 * $i)] * [uint64]256) + [uint64]$b[($o + 3 + 4 * $i)]
            $r[7 - $i] = [uint32]$v
        }
        return ,$r
    }
    # An uncompressed public key (65 bytes) -> a Jacobian point with Z = 1. The point is NOT
    # validated against the curve (PIA's posture); only the uncompressed form is accepted.
    function Ec-FromPublic([byte[]]$pub, [int]$off) {
        if ($pub[$off] -ne 4) { return $null }
        $x = F-FromBE $pub ($off + 1)
        $y = F-FromBE $pub ($off + 33)
        $z = New-F
        $z[0] = [uint32]1
        return ,@($x, $y, $z)
    }
    # Key pair: @(d = uint32[8], pub = byte[65]). d is uniform in [1, n-1].
    function Ec-GenKey {
        while ($true) {
            $d = F-FromBE (Rand-Bytes 32) 0
            if (-not (F-IsZero $d) -and -not (F-Cmp $d $eN)) { break }
        }
        $pub = New-Object 'byte[]' 65
        $G = @($eGx, $eGy, (New-F))
        $G[2][0] = [uint32]1
        $Q = Ec-Mul $d $G
        Ec-Affine $Q[0] $pub 0
        return ,@($d, $pub)
    }
    # x-coordinate of d*P as 32 bytes: the TLS 1.3 shared secret.
    function Ec-Shared([uint32[]]$d, [byte[]]$pub, [int]$off, [byte[]]$out, [int]$ooff) {
        $P = Ec-FromPublic $pub $off
        if (-not $P) { return $false }
        $R = Ec-Mul $d $P
        if (F-IsZero $R[0][2]) { return $false }
        $null = Ec-AffineX $R[0] $out $ooff
        return $true
    }
