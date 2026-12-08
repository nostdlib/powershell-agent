    # ── 30-crypto.ps1 ─ record and key-schedule primitives ───────────────────────
    # Hand-written: ChaCha20-Poly1305 (RFC 8439) and HKDF/HMAC (RFC 5869 / RFC 8446 §7.1).
    # From mscorlib's pure-IL classes: SHA-256 (SHA256Managed - managed code inside
    # mscorlib, no extra DLL) and the OS CSPRNG (RNGCryptoServiceProvider).
    $shaT = ResolveM 'System.Security.Cryptography.SHA256Managed'
    $rngT = ResolveM 'System.Security.Cryptography.RNGCryptoServiceProvider'
    $script:rng = $null

    # Cryptographically random bytes.
    function Rand-Bytes([int]$n) {
        $b = New-Object 'byte[]' $n
        if (-not $script:rng) { $script:rng = @(CallStatic (ResolveM 'System.Activator') 'CreateInstance' @([Type]$rngT))[0] }
        # a solo array in @(...) unrolls: the unary comma is what keeps it ONE argument
        $null = CallInst $script:rng 'GetBytes' (,[byte[]]$b)
        return ,$b
    }
    function Sha256([byte[]]$b) { return ,([byte[]](@(CallInst (@(CallStatic (ResolveM 'System.Activator') 'CreateInstance' @([Type]$shaT))[0]) 'ComputeHash' (,[byte[]]$b))[0])) }
    function Hmac([byte[]]$key, [byte[]]$msg) {
        $k = $key
        if ($k.Length -gt 64) { $k = Sha256 $k }
        $ip = New-Object 'byte[]' 64
        $op = New-Object 'byte[]' 64
        for ($i = 0; $i -lt 64; $i++) {
            $b = 0
            if ($i -lt $k.Length) { $b = [int]$k[$i] }
            $ip[$i] = [byte]($b -bxor 54)
            $op[$i] = [byte]($b -bxor 92)
        }
        return ,(Sha256 (BytesOf $op (Sha256 (BytesOf $ip $msg))))
    }
    # HKDF-Expand (RFC 5869): T(i) = HMAC(secret, T(i-1) | info | i), 1 <= n <= 255 blocks.
    function HkdfExpand([byte[]]$secret, [byte[]]$info, [int]$len) {
        $out = New-Object 'byte[]' $len
        $t = (New-Object 'byte[]' 0)
        $pos = 0
        $n = 1
        while ($pos -lt $len) {
            $t = Hmac $secret (BytesOf $t (BytesOf $info ([byte[]]@([byte]$n))))
            $c = $t.Length
            if ($pos + $c -gt $len) { $c = $len - $pos }
            CopyBytes $t 0 $out $pos $c
            $pos = $pos + $c
            $n++
        }
        return ,$out
    }
    # The TLS 1.3 labeled HKDF (RFC 8446 §7.1): info = len(u16) | "tls13 " label | ctx.
    function HkdfLabel([byte[]]$secret, [string]$label, [byte[]]$ctx, [int]$len) {
        $lb = U8 $label
        $cl = 0
        if ($ctx) { $cl = $ctx.Length }
        $info = New-Object 'byte[]' (2 + 1 + 6 + $lb.Length + 1 + $cl)
        $info[0] = [byte]([int][Math]::Floor($len / 256))
        $info[1] = [byte]($len -band 255)
        $info[2] = [byte](6 + $lb.Length)
        CopyBytes (U8 'tls13 ') 0 $info 3 6
        CopyBytes $lb 0 $info 9 $lb.Length
        $info[9 + $lb.Length] = [byte]$cl
        if ($cl -gt 0) { CopyBytes $ctx 0 $info (10 + $lb.Length) $cl }
        return ,(HkdfExpand $secret $info $len)
    }

    # ── Poly1305 (RFC 8439 §2.5), 26-bit limbs, the donna-64 shape ──
    # Every limb product is < 2^55 and every five-term sum < 2^64.
    function Poly1305([byte[]]$key, [int]$koff, [byte[]]$msg, [int]$moff, [int]$mlen, [byte[]]$tag, [int]$toff) {
        $m26 = [uint64]67108863
        $p26 = [uint64]67108864
        $r0 = ([uint64][BitConverter]::ToUInt32($key, $koff)) -band $m26
        $v = [uint64][BitConverter]::ToUInt32($key, ($koff + 3)); $r1 = (($v - ($v % 4)) / 4) -band [uint64]0x3ffff03
        $v = [uint64][BitConverter]::ToUInt32($key, ($koff + 6)); $r2 = (($v - ($v % 16)) / 16) -band [uint64]0x3ffc0ff
        $v = [uint64][BitConverter]::ToUInt32($key, ($koff + 9)); $r3 = (($v - ($v % 64)) / 64) -band [uint64]0x3f03fff
        $v = [uint64][BitConverter]::ToUInt32($key, ($koff + 12)); $r4 = (($v - ($v % 256)) / 256) -band [uint64]1048575
        $s1 = $r1 * [uint64]5; $s2 = $r2 * [uint64]5; $s3 = $r3 * [uint64]5; $s4 = $r4 * [uint64]5
        $h0 = [uint64]0; $h1 = [uint64]0; $h2 = [uint64]0; $h3 = [uint64]0; $h4 = [uint64]0
        $i = $moff
        $end = $moff + $mlen
        while ($i -lt $end) {
            $blk = $msg
            $bo = $i
            $hibit = [uint64]16777216
            if ($end - $i -lt 16) {
                # the final partial block is right-padded with zeros and a single 1 byte
                $blk = New-Object 'byte[]' 16
                CopyBytes $msg $i $blk 0 ($end - $i)
                $blk[$end - $i] = 1
                $bo = 0
                $hibit = [uint64]0
            }
            $h0 += ([uint64][BitConverter]::ToUInt32($blk, $bo)) -band $m26
            $v = [uint64][BitConverter]::ToUInt32($blk, ($bo + 3)); $h1 += (($v - ($v % 4)) / 4) -band $m26
            $v = [uint64][BitConverter]::ToUInt32($blk, ($bo + 6)); $h2 += (($v - ($v % 16)) / 16) -band $m26
            $v = [uint64][BitConverter]::ToUInt32($blk, ($bo + 9)); $h3 += (($v - ($v % 64)) / 64) -band $m26
            $v = [uint64][BitConverter]::ToUInt32($blk, ($bo + 12)); $h4 += (($v - ($v % 256)) / 256) -bor $hibit
            $d0 = ($h0 * $r0) + ($h1 * $s4) + ($h2 * $s3) + ($h3 * $s2) + ($h4 * $s1)
            $d1 = ($h0 * $r1) + ($h1 * $r0) + ($h2 * $s4) + ($h3 * $s3) + ($h4 * $s2)
            $d2 = ($h0 * $r2) + ($h1 * $r1) + ($h2 * $r0) + ($h3 * $s4) + ($h4 * $s3)
            $d3 = ($h0 * $r3) + ($h1 * $r2) + ($h2 * $r1) + ($h3 * $r0) + ($h4 * $s4)
            $d4 = ($h0 * $r4) + ($h1 * $r3) + ($h2 * $r2) + ($h3 * $r1) + ($h4 * $r0)
            $c = ($d0 - ($d0 % $p26)) / $p26; $h0 = $d0 -band $m26
            $d1 += $c; $c = ($d1 - ($d1 % $p26)) / $p26; $h1 = $d1 -band $m26
            $d2 += $c; $c = ($d2 - ($d2 % $p26)) / $p26; $h2 = $d2 -band $m26
            $d3 += $c; $c = ($d3 - ($d3 % $p26)) / $p26; $h3 = $d3 -band $m26
            $d4 += $c; $c = ($d4 - ($d4 % $p26)) / $p26; $h4 = $d4 -band $m26
            $h0 += $c * [uint64]5
            $c = ($h0 - ($h0 % $p26)) / $p26; $h0 = $h0 -band $m26; $h1 += $c
            $i = $i + 16
        }
        # fully carry h
        $c = ($h1 - ($h1 % $p26)) / $p26; $h1 = $h1 -band $m26; $h2 += $c
        $c = ($h2 - ($h2 % $p26)) / $p26; $h2 = $h2 -band $m26; $h3 += $c
        $c = ($h3 - ($h3 % $p26)) / $p26; $h3 = $h3 -band $m26; $h4 += $c
        $c = ($h4 - ($h4 % $p26)) / $p26; $h4 = $h4 -band $m26; $h0 += $c * [uint64]5
        $c = ($h0 - ($h0 % $p26)) / $p26; $h0 = $h0 -band $m26; $h1 += $c
        # compute h + -p (as g)
        $g0 = $h0 + [uint64]5; $c = ($g0 - ($g0 % $p26)) / $p26; $g0 = $g0 -band $m26
        $g1 = $h1 + $c; $c = ($g1 - ($g1 % $p26)) / $p26; $g1 = $g1 -band $m26
        $g2 = $h2 + $c; $c = ($g2 - ($g2 % $p26)) / $p26; $g2 = $g2 -band $m26
        $g3 = $h3 + $c; $c = ($g3 - ($g3 % $p26)) / $p26; $g3 = $g3 -band $m26
        # g4 = h4 + c - 2^26 goes negative exactly when h < p (then h is kept, else h + -p)
        $gneg = ([int64]$h4 + [int64]$c) -lt [int64]67108864
        if ($gneg) { $g0 = [uint64]0; $g1 = [uint64]0; $g2 = [uint64]0; $g3 = [uint64]0; $g4 = [uint64]0 }
        else { $h0 = [uint64]0; $h1 = [uint64]0; $h2 = [uint64]0; $h3 = [uint64]0; $h4 = [uint64]0 }
        $h0 = $h0 -bor $g0; $h1 = $h1 -bor $g1; $h2 = $h2 -bor $g2; $h3 = $h3 -bor $g3; $h4 = $h4 -bor $g4
        # pack to 128 bits
        $m32 = [uint64]4294967295
        $h0 = (($h0 -bor ($h1 * $p26))) -band $m32
        $q = $h1 % 64; $h1 = ((($h1 - $q) / 64) -bor ($h2 * [uint64]1048576)) -band $m32
        $q = $h2 % 4096; $h2 = ((($h2 - $q) / 4096) -bor ($h3 * [uint64]16384)) -band $m32
        $q = $h3 % 262144; $h3 = ((($h3 - $q) / 262144) -bor ($h4 * [uint64]256)) -band $m32
        $p32 = [uint64]4294967296
        $f = ([uint64][BitConverter]::ToUInt32($key, ($koff + 16))) + $h0
        $q = $f % $p32; $h0 = $f -band $m32; $c = ($f - $q) / $p32
        $f = ([uint64][BitConverter]::ToUInt32($key, ($koff + 20))) + $h1 + $c
        $q = $f % $p32; $h1 = $f -band $m32; $c = ($f - $q) / $p32
        $f = ([uint64][BitConverter]::ToUInt32($key, ($koff + 24))) + $h2 + $c
        $q = $f % $p32; $h2 = $f -band $m32; $c = ($f - $q) / $p32
        $f = ([uint64][BitConverter]::ToUInt32($key, ($koff + 28))) + $h3 + $c
        $h3 = $f -band $m32
        [Array]::Copy([BitConverter]::GetBytes([uint32]$h0), 0, $tag, $toff, 4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$h1), 0, $tag, ($toff + 4), 4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$h2), 0, $tag, ($toff + 8), 4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$h3), 0, $tag, ($toff + 12), 4)
    }

    # ── ChaCha20-Poly1305 AEAD (RFC 8439 §2.8; the TLS 1.3 record AEAD) ──
    function ChaCha-State([byte[]]$key, [byte[]]$iv, [uint64]$seq) {
        $s = New-Object 'uint64[]' 16
        $s[0] = [uint64]1634760805; $s[1] = [uint64]857760878; $s[2] = [uint64]2036477234; $s[3] = [uint64]1797285236
        for ($i = 0; $i -lt 8; $i++) { $s[4 + $i] = [uint64][BitConverter]::ToUInt32($key, $i * 4) }
        # nonce = iv XOR (four zero bytes, then the sequence number as a big-endian u64).
        # The XOR happens in BYTE order: ChaCha reads the nonce as three little-endian
        # words, so the number goes in backwards from the word's point of view.
        $n = New-Object 'byte[]' 12
        CopyBytes $iv 0 $n 0 12
        $i = 0
        while ($i -lt 8) {
            $n[(11 - $i)] = [byte]($n[(11 - $i)] -bxor [int]($seq -band $M8))
            $seq = (FloorD ($seq / [uint64]256))
            $i++
        }
        $s[13] = [uint64][BitConverter]::ToUInt32($n, 0)
        $s[14] = [uint64][BitConverter]::ToUInt32($n, 4)
        $s[15] = [uint64][BitConverter]::ToUInt32($n, 8)
        return ,$s
    }
    # The ChaCha20 stream: whole 64-byte blocks, the counter word advanced per block,
    # starting from $s[12] as given (the caller's array is left at the last block's counter).
    function ChaCha20-Stream([uint64[]]$s, [byte[]]$data, [int]$off, [int]$len) {
        $i = $off
        $e = $off + $len
        while ($i -lt $e) {
            $n = $e - $i
            if ($n -gt 64) { $n = 64 }
            ChaCha20-Xor $s $data $i $n
            $s[12] = $s[12] + [uint64]1
            $i = $i + $n
        }
    }
    # The Poly1305 one-time key: ChaCha20 block 0. $s[12] is restored.
    function Aead-PolyKey([uint64[]]$s) {
        $pk = New-Object 'byte[]' 32
        $c = $s[12]
        $s[12] = [uint64]0
        ChaCha20-Xor $s $pk 0 32
        $s[12] = $c
        return ,$pk
    }
    # The AEAD tag over AAD || pad16 || $data[$off..$off+$len) || pad16 || lengths, into $tag
    # at $toff. The data is taken as it sits - ciphertext for both sealing and opening.
    function Aead-Tag($s, [byte[]]$data, [int]$off, [int]$len, [byte[]]$aad, [int]$alen, [byte[]]$tag, [int]$toff) {
        $pk = Aead-PolyKey $s
        $ml = $alen
        $r = $ml % 16
        if ($r -ne 0) { $ml = $ml + 16 - $r }
        $md = $ml + $len
        $r = $md % 16
        if ($r -ne 0) { $md = $md + 16 - $r }
        $buf = New-Object 'byte[]' ($md + 16)
        if ($alen -gt 0) { CopyBytes $aad 0 $buf 0 $alen }
        CopyBytes $data $off $buf $ml $len
        CopyBytes (U64Bytes ([uint64]$alen)) 0 $buf $md 8
        CopyBytes (U64Bytes ([uint64]$len)) 0 $buf ($md + 8) 8
        Poly1305 $pk 0 $buf 0 $buf.Length $tag $toff
    }
    # Seal: encrypt $len bytes in place at $off, then write the 16-byte tag at $toff.
    function Aead-Seal([uint64[]]$s, [byte[]]$data, [int]$off, [int]$len, [byte[]]$aad, [int]$alen, [byte[]]$tag, [int]$toff) {
        $s[12] = [uint64]1
        ChaCha20-Stream $s $data $off $len
        $null = Aead-Tag $s $data $off $len $aad $alen $tag $toff
    }
    # Open: verify the tag over the ciphertext FIRST (nothing is decrypted on a mismatch -
    # the comparison is byte-wise constant work), then decrypt in place. Returns $true on a
    # tag match.
    function Aead-Open([uint64[]]$s, [byte[]]$data, [int]$off, [int]$len, [byte[]]$aad, [int]$alen, [byte[]]$tag, [int]$toff) {
        $t = New-Object 'byte[]' 16
        $null = Aead-Tag $s $data $off $len $aad $alen $t 0
        $d = [int]0
        for ($i = 0; $i -lt 16; $i++) { $d = $d -bor ($t[$i] -bxor $tag[($toff + $i)]) }
        if ($d -ne 0) { return $false }
        $s[12] = [uint64]1
        ChaCha20-Stream $s $data $off $len
        return $true
    }
