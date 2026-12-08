    # ── 22-structs.ps1 ─ native structs in unmanaged memory ───────────────────────
    # A struct that a kernel call fills in, or that has to stay put while an I/O is
    # pending, lives in unmanaged memory. These builders hand back its address; the
    # caller frees it (MemFree) or keeps it for the life of the object that owns it.
    # Offsets are the two real layouts of the structures - x64 and x86.

    function MemWr8([IntPtr]$p, [int]$off, [int]$v) { $null = CallStatic $marshal 'WriteByte' @([IntPtr]$p, [int]$off, [byte]$v) }
    # ULONG fields that may carry the sign bit: cast to int32 would refuse them.
    function MemWrU32([IntPtr]$p, [int]$off, [uint32]$v) {
        $t = [BitConverter]::GetBytes([uint32]$v)
        $i = 0
        while ($i -lt 4) { MemWr8 (PtrAdd $p ($off + $i)) 0 ([int]$t[$i]); $i++ }
    }

    # ── UNICODE_STRING ─ Length (USHORT) · MaximumLength (USHORT) · pad · Buffer (PWSTR)
    function Off-UstrBuf { if ($is64) { return 8 }; return 4 }
    # One block: the struct, then the NUL-terminated UTF-16LE characters it points at.
    function New-UnicodeString([string]$s) {
        $b = U16 $s
        $p = MemAlloc (16 + $b.Length + 2)
        MemWrBytes $p 16 $b
        MemWr16 $p 0 $b.Length
        MemWr16 $p 2 ($b.Length + 2)
        MemWrPtr $p (Off-UstrBuf) (PtrAdd $p 16)
        return $p
    }

    # ── OBJECT_ATTRIBUTES ─ Length (ULONG) · RootDirectory (HANDLE) · ObjectName
    # (PUNICODE_STRING) · Attributes (ULONG) · ... The last three fields stay zero.
    function Off-OaRoot { if ($is64) { return 8 }; return 4 }
    function Off-OaName { if ($is64) { return 16 }; return 8 }
    function Off-OaAttrs { if ($is64) { return 24 }; return 12 }
    function Oa-Length { if ($is64) { return 48 }; return 24 }
    # $us is a New-UnicodeString block, $root an optional directory handle.
    function New-ObjectAttributes([IntPtr]$us, [uint32]$attrs, [IntPtr]$root) {
        $p = MemAlloc (Oa-Length)
        MemWr32 $p 0 (Oa-Length)
        MemWrPtr $p (Off-OaRoot) $root
        MemWrPtr $p (Off-OaName) $us
        MemWrU32 $p (Off-OaAttrs) $attrs
        return $p
    }

    # A relative timeout for the Nt* wait and delay calls: negative 100 ns units.
    # $seconds may be fractional (0.5); zero is passed as a NULL pointer (no wait limit)
    # by the callers through their own test.
    function Timeout-Ticks($seconds) { return [int64](-[double]$seconds * 10000000.0) }

    # ── byte messages ─────────────────────────────────────────────────────────────
    # Big-endian integers over byte[] - the order of TLS, HTTP length fields and DNS.
    function Rd16BE([byte[]]$b, [int]$o) { return [uint32](([uint32]$b[$o] * [uint32]256) + [uint32]$b[($o + 1)]) }
    function Rd24BE([byte[]]$b, [int]$o) { return [uint32](((Rd16BE $b $o) * [uint32]256) + [uint32]$b[($o + 2)]) }
    function Rd32BE([byte[]]$b, [int]$o) { return [uint32](((Rd24BE $b $o) * [uint32]256) + [uint32]$b[($o + 3)]) }
    function Rd64BE([byte[]]$b, [int]$o) {
        $v = [uint64]0
        $i = 0
        while ($i -lt 8) { $v = (($v * [uint64]256) + [uint64]$b[($o + $i)]); $i++ }
        return $v
    }
    function Wr16BE([byte[]]$b, [int]$o, [uint32]$v) { $t = [BitConverter]::GetBytes([uint16]$v); $b[$o] = $t[1]; $b[($o + 1)] = $t[0] }
    function Wr24BE([byte[]]$b, [int]$o, [uint32]$v) { $b[$o] = [byte]([uint64][Math]::Floor([double]$v / 65536.0)); Wr16BE $b ($o + 1) ($v -band 65535) }
    function Wr32BE([byte[]]$b, [int]$o, [uint32]$v) { $t = [BitConverter]::GetBytes([uint32]$v); $b[$o] = $t[3]; $b[($o + 1)] = $t[2]; $b[($o + 2)] = $t[1]; $b[($o + 3)] = $t[0] }
    function Wr64BE([byte[]]$b, [int]$o, [uint64]$v) { $t = [BitConverter]::GetBytes([uint64]$v); $i = 0; while ($i -lt 8) { $b[($o + $i)] = $t[(7 - $i)]; $i++ } }

    # One array out of a list of arrays, each copied once.
    function Join-Bytes($parts) {
        $n = 0
        foreach ($p in $parts) { $n += $p.Length }
        $r = New-Object 'byte[]' $n
        $o = 0
        foreach ($p in $parts) { if ($p.Length -gt 0) { CopyBytes $p 0 $r $o $p.Length }; $o += $p.Length }
        return ,$r
    }
    # $data[$off .. $off+$len) as a fresh array
    function Slice([byte[]]$data, [int]$off, [int]$len) {
        $r = New-Object 'byte[]' $len
        if ($len -gt 0) { CopyBytes $data $off $r 0 $len }
        return ,$r
    }
    # Strings joined with a separator ($parts: an ArrayList or an array).
    function Join-Strings($parts, [string]$sep) {
        $arr = @($parts | ForEach-Object { '' + $_ })
        return [string]::Join($sep, [string[]]$arr)
    }
    # UTF-16 units at $off in $b (2 * $units bytes) as WTF-8: UTF-8 in which an unpaired
    # surrogate rides as its own 3-byte sequence, so every NTFS name survives the trip.
    function Wtf8([byte[]]$b, [int]$off, [int]$units) {
        $o = New-Object 'byte[]' (3 * $units)
        $n = 0
        $i = 0
        while ($i -lt $units) {
            $c = [int]$b[($off + 2 * $i)] + (256 * [int]$b[($off + 2 * $i + 1)])
            if (($c -band 0xFC00) -eq 0xD800 -and ($i + 1) -lt $units) {
                $c2 = [int]$b[($off + 2 * $i + 2)] + (256 * [int]$b[($off + 2 * $i + 3)])
                if (($c2 -band 0xFC00) -eq 0xDC00) {
                    $cp = 65536 + (($c -band 1023) * 1024) + ($c2 -band 1023)
                    $i++
                    $o[($n + 3)] = [byte](128 + ($cp -band 63)); $cp = [int][Math]::Floor($cp / 64)
                    $o[($n + 2)] = [byte](128 + ($cp -band 63)); $cp = [int][Math]::Floor($cp / 64)
                    $o[($n + 1)] = [byte](128 + ($cp -band 63)); $cp = [int][Math]::Floor($cp / 64)
                    $o[$n] = [byte](240 + $cp)
                    $n += 4
                    $i++
                    continue
                }
            }
            if ($c -lt 128) { $o[$n] = [byte]$c; $n++ }
            elseif ($c -lt 2048) {
                $o[($n + 1)] = [byte](128 + ($c -band 63)); $c = [int][Math]::Floor($c / 64)
                $o[$n] = [byte](192 + $c)
                $n += 2
            } else {
                $o[($n + 2)] = [byte](128 + ($c -band 63)); $c = [int][Math]::Floor($c / 64)
                $o[($n + 1)] = [byte](128 + ($c -band 63)); $c = [int][Math]::Floor($c / 64)
                $o[$n] = [byte](224 + $c)
                $n += 3
            }
            $i++
        }
        return ,(Slice $o 0 $n)
    }
    # FILETIME (100 ns since 1601) → unix seconds; 0 stays 0, before 1970 reads 0.
    function Filetime-Unix([uint64]$ft) {
        if ($ft -eq 0 -or $ft -lt [uint64]116444736000000000) { return [uint32]0 }
        $s = [uint64][Math]::Floor([double]($ft - [uint64]116444736000000000) / 10000000.0)
        if ($s -gt [uint64]4294967295) { return [uint32]4294967295 }
        return [uint32]$s
    }
    # LEB128 of a u64, 1..10 bytes.
    function Leb128([uint64]$v) {
        $o = New-Object 'byte[]' 10
        $n = 0
        while ($true) {
            $b = [int]($v -band 127)
            $v = (FloorD ($v / [uint64]128))
            if ($v -ne 0) { $b = $b + 128 }
            $o[$n] = [byte]$b; $n++
            if ($v -eq 0) { break }
        }
        return ,(Slice $o 0 $n)
    }
