    # ── 60-fs.ps1 ─ the file manager: list, read, hash ────────────────────────────
    # PIA's Windows file layer on the bare NT API, logical drives only (no portable
    # devices): NtQueryDirectoryFile one entry at a time, NtReadFile, a streamed SHA-256.
    # A failure answers [status 1][cause u32] with PIA's platform-independent cause
    # codes - the agent classifies its own OS error, the panel never maps NTSTATUSes.

    # hex without the sign-bit trap of a 0x80000000+ literal
    function Hx([string]$h) { return [Convert]::ToUInt32($h, 16) }
    # A failed command's reply: status 1 and the cause - the OS error's class when it is
    # one of the known ones, else the $site code of the call that failed.
    function Fs-Fail([uint32]$site, [int]$st) {
        $cause = Fs-Cause $st
        if ($cause -eq 0) { $cause = $site }
        return ,(Join-Bytes @((U32Bytes 1), (U32Bytes $cause)))
    }
    function Fs-Cause([int]$st) {
        $u = [uint32]([int64]$st -band [int64]4294967295)
        if ($u -eq (Hx 'C0000022')) { return 67 }                                  # STATUS_ACCESS_DENIED
        if ($u -eq (Hx 'C0000034') -or $u -eq (Hx 'C000003A')) { return 68 }        # NAME / PATH NOT FOUND
        # NO SUCH DEVICE · DEVICE DOES NOT EXIST · DEVICE REMOVED · VOLUME DISMOUNTED ·
        # NO MEDIA · DEVICE NOT CONNECTED: the drive is gone
        if ($u -eq (Hx 'C00000E6') -or $u -eq (Hx 'C00000C0') -or $u -eq (Hx 'C00002B6') -or $u -eq (Hx 'C000026E') -or $u -eq (Hx 'C0000013') -or $u -eq (Hx 'C000009D')) { return 69 }
        # NAME TOO LONG · NAME INVALID · PATH SYNTAX BAD
        if ($u -eq (Hx 'C0000106') -or $u -eq (Hx 'C0000033') -or $u -eq (Hx 'C000003B')) { return 59 }
        return 0
    }
    # A path off the wire: UTF-16 up to its NUL, slashes turned to backslashes. $null
    # when it is empty, does not end, or runs past what the agent will open - never
    # truncated: a cut path would target the wrong object.
    function Wire-Path([byte[]]$f, [int]$off) {
        $n = 0
        $max = [int][Math]::Floor(($f.Length - $off) / 2)
        while ($n -lt $max -and ([int]$f[($off + 2 * $n)] -ne 0 -or [int]$f[($off + 2 * $n + 1)] -ne 0)) { $n++ }
        # an empty path is a real one (the roots): it only has to be terminated
        if ($max -lt 1 -or $n -ge $max -or $n -gt 4000) { return $null }
        return (S16 $f $off (2 * $n)).Replace('/', '\')
    }

    # Opens $path (a Win32 path as sent) with NtCreateFile through
    # RtlDosPathNameToNtPathName_U. The handle, or $null with $script:fsStatus = the
    # NTSTATUS. $access / $share / $disposition / $options are the NtCreateFile values.
    function Fs-Open([string]$path, [uint32]$access, [uint32]$share, [uint32]$disposition, [uint32]$options) {
        $script:fsStatus = 0
        $pb = Join-Bytes @((U16 $path), ([byte[]](0, 0)))
        $nt = New-Object 'byte[]' 16
        if (-not [bool](Nc $K.d2n @([byte[]]$pb, [byte[]]$nt, [IntPtr]::Zero, [IntPtr]::Zero))) { $script:fsStatus = -1073741723; return $null }
        $usp = MemAlloc 16
        MemWrBytes $usp 0 $nt
        $oa = New-ObjectAttributes $usp 0x40 ([IntPtr]::Zero)
        $h = New-Object 'byte[]' $ptrSize
        $iosb = New-Iosb
        $st = [int](Nc $K.crf @([byte[]]$h, [uint32]$access, [IntPtr]$oa, [byte[]]$iosb, [IntPtr]::Zero, [uint32]0, [uint32]$share, [uint32]$disposition, [uint32]$options, [IntPtr]::Zero, [uint32]0))
        MemFree $oa
        MemFree $usp
        $null = Nc $K.fus (,[byte[]]$nt)
        if ($st -lt 0) { $script:fsStatus = $st; return $null }
        return (RdPtr $h 0)
    }

    # ── list ──────────────────────────────────────────────────────────────────────
    # The volume serial of a drive root ("C:\"), 0 when the volume cannot be asked.
    function Fs-VolumeSerial([string]$root) {
        # FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE: the same open as a listing.
        # (The GENERIC_* bits are kernel32's business - NtCreateFile rejects them.)
        $h = Fs-Open $root 1114224 7 1 33
        if (-not $h) { return [uint32]0 }
        $iosb = New-Iosb
        $buf = New-Object 'byte[]' 128
        $st = [int](Nc $K.qvf @([IntPtr]$h, [byte[]]$iosb, [byte[]]$buf, [uint32]128, [int]1))
        Nt-Close $h
        # STATUS_BUFFER_OVERFLOW still filled the fixed head the serial sits in
        if ($st -ne 0 -and $st -ne -2147483643) { return [uint32]0 }
        return (RdU32 $buf 8)
    }
    # The roots: every logical drive as a "X:\" entry with its type and volume serial.
    function Fs-ListDrives {
        $dm = New-Object 'byte[]' 36
        $rlp = MemAlloc 4
        $st = [int](Nc $K.qip @([IntPtr](-1), [int]23, [byte[]]$dm, [uint32]36, [IntPtr]$rlp))
        MemFree $rlp
        if ($st -lt 0) { return (Fs-Fail 52 $st) }
        $map = RdU32 $dm 0
        $entries = New-Object 'System.Collections.ArrayList'
        $i = 0
        $bit = [uint32]1
        while ($i -lt 26) {
            if (($map -band $bit) -ne 0) {
                $root = ([string][char](65 + $i)) + ':\'
                $type = [int]$dm[($i + 4)]
                $serial = [uint32]0
                # a remote root can block for the redirector's timeout - never opened
                if ($type -ne 4) { $serial = Fs-VolumeSerial $root }
                $null = $entries.Add(@{ name = (U16 $root); dir = $true; drive = $true; type = $type; serial = $serial; size = [uint64]0; ctime = [uint64]0; mtime = [uint64]0; hidden = $false; system = $false; readonly = $false })
            }
            $bit = $bit + $bit
            $i++
        }
        return ,(Fs-EncodeListing $entries)
    }
    # ListDirectory. An empty path names the roots (the panel's "drives" row); anything
    # else is a directory.
    function Fs-List([string]$path) {
        if ($path -eq '') { return (Fs-ListDrives) }
        # FILE_LIST_DIRECTORY | SYNCHRONIZE · share read|write|delete · FILE_OPEN ·
        # FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
        $h = Fs-Open $path 1048577 7 1 33
        if (-not $h) { return (Fs-Fail 50 $script:fsStatus) }
        $entries = New-Object 'System.Collections.ArrayList'
        $buf = New-Object 'byte[]' 4096
        $restart = [byte]1
        $fail = 0
        $qdf = $K.qdf
        $zero = [IntPtr]::Zero
        while ($true) {
            $iosb = New-Iosb
            $st = [int](Nc $qdf @([IntPtr]$h, [IntPtr]$zero, [IntPtr]$zero, [IntPtr]$zero, [byte[]]$iosb, [byte[]]$buf, [uint32]$buf.Length, [int]3, [byte]1, [IntPtr]$zero, [byte]$restart))
            $restart = [byte]0
            if ($st -eq 0) {
                # FILE_BOTH_DIR_INFORMATION as NTFS fills it (PIA's layout): CreationTime @8 ·
                # LastWriteTime @24 · EndOfFile @40 · FileAttributes @56 · FileNameLength @60
                # (bytes) · ShortNameLength @68 · ShortName[12] @70 · FileName @94
                $nb = [int](RdU32 $buf 60)
                if ((94 + $nb) -gt $buf.Length) { $fail = -1073741789; break }
                $name = S16 $buf 94 $nb
                if ($name -ne '.' -and $name -ne '..') {
                    $attr = RdU32 $buf 56
                    $null = $entries.Add(@{ name = (Slice $buf 94 $nb); dir = (($attr -band 16) -ne 0); drive = $false; type = 0; serial = [uint32]0; size = (RdU64 $buf 40); ctime = (RdU64 $buf 8); mtime = (RdU64 $buf 24); hidden = (($attr -band 2) -ne 0); system = (($attr -band 4) -ne 0); readonly = (($attr -band 1) -ne 0) })
                }
                continue
            }
            # the clean end of the enumeration
            if ($st -eq -2147483642 -or $st -eq -2147483750 -or $st -eq -1073741553) { break }
            # one entry did not fit: a longer name asks for the same entry again
            if (($st -eq -2147483643 -or $st -eq -1073741564) -and $buf.Length -lt 65536) {
                $buf = New-Object 'byte[]' (2 * $buf.Length)
                continue
            }
            $fail = $st
            break
        }
        Nt-Close $h
        if ($fail -ne 0) { return (Fs-Fail 52 $fail) }
        return ,(Fs-EncodeListing $entries)
    }
    # The compact listing: [status 0][count u32][format 3], then per entry
    # [attrs][size LEB128][creation u32][modified u32]([serial u32] drives)[nameLen u16][WTF-8 name].
    function Fs-EncodeListing($entries) {
        $parts = New-Object 'System.Collections.ArrayList'
        $null = $parts.Add((U32Bytes 0))
        $null = $parts.Add((U32Bytes ([uint32]$entries.Count)))
        $null = $parts.Add((U32Bytes 3))
        foreach ($e in $entries) {
            $a = 0
            if ($e.dir) { $a = $a + 1 }
            if ($e.drive) { $a = $a + 2 }
            if ($e.hidden) { $a = $a + 4 }
            if ($e.system) { $a = $a + 8 }
            if ($e.readonly) { $a = $a + 16 }
            if ($e.drive) { $a = $a + (32 * ($e.type -band 7)) }       # bits 5-7
            $nm = $e.name
            $nameBytes = Wtf8 $nm 0 ([int][Math]::Floor($nm.Length / 2))
            $null = $parts.Add([byte[]]@([byte]$a))
            $null = $parts.Add((Leb128 $e.size))
            $null = $parts.Add((U32Bytes (Filetime-Unix $e.ctime)))
            $null = $parts.Add((U32Bytes (Filetime-Unix $e.mtime)))
            if ($e.drive) { $null = $parts.Add((U32Bytes $e.serial)) }
            $len2 = New-Object 'byte[]' 2
            $len2[0] = [byte]($nameBytes.Length -band 255)
            $len2[1] = [byte]([int][Math]::Floor($nameBytes.Length / 256))
            $null = $parts.Add($len2)
            $null = $parts.Add($nameBytes)
        }
        return ,(Join-Bytes $parts)
    }

    # ── read / hash ───────────────────────────────────────────────────────────────
    # [count u64][offset u64][path]: the file, opened for reading.
    function Fs-OpenFile([byte[]]$f) {
        $path = Wire-Path $f 16
        # no file was ever opened: -2 marks an EMPTY path (nothing to open), 0 an unusable one
        if ($path -eq $null) { $script:fsStatus = 0; return $null }
        if ($path -eq '') { $script:fsStatus = -2; return $null }
        # FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE (the FILE_GENERIC_READ core
        # without the generic bit, which only kernel32's CreateFile maps) · share
        # read|write|delete · FILE_OPEN · FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        $h = Fs-Open $path 1048705 7 1 96
        if (-not $h) { return $null }
        $script:fsStatus = 0
        return $h
    }
    # A fresh SHA-256 (the managed implementation inside mscorlib).
    function New-Sha { return @(CallStatic (ResolveM 'System.Activator') 'CreateInstance' @([Type](ResolveM 'System.Security.Cryptography.SHA256Managed')))[0] }
    # The failure site of an Fs-OpenFile miss: no status at all means the PATH was
    # unusable (too long or unterminated) - nothing was ever opened.
    function Fs-OpenSite([int]$st) {
        if ($st -eq 0) { return 59 }
        if ($st -eq -2) { return 68 }
        return 50
    }
    # Reads $want bytes from $start in 256 KiB pieces into an ArrayList of arrays - fewer
    # at the end of the file. $script:readStatus is the read error (0 = none),
    # $script:readTotal the byte count. Every read carries its own byte offset.
    function Fs-ReadPieces([IntPtr]$h, [uint64]$want, [uint64]$start) {
        $script:readStatus = 0
        $script:readTotal = [uint64]0
        $pieces = New-Object 'System.Collections.ArrayList'
        $chunk = New-Object 'byte[]' 262144
        $posp = MemAlloc 8
        $rdf = $K.rdf
        $zero = [IntPtr]::Zero
        while ($script:readTotal -lt $want) {
            $n = $want - $script:readTotal
            if ($n -gt 262144) { $n = 262144 }
            MemWrBytes $posp 0 (U64Bytes ($start + $script:readTotal))
            $iosb = New-Iosb
            $st = [int](Nc $rdf @([IntPtr]$h, [IntPtr]$zero, [IntPtr]$zero, [IntPtr]$zero, [byte[]]$iosb, [byte[]]$chunk, [uint32]$n, [IntPtr]$posp, [IntPtr]$zero))
            # a read at the end of the file is not an error - there was nothing left
            if ($st -eq -1073741807) { break }
            if ($st -lt 0) { $script:readStatus = $st; break }
            $got = Iosb-Info $iosb
            if ($got -eq 0) { break }
            $null = $pieces.Add((Slice $chunk 0 ([int]$got)))
            $script:readTotal = $script:readTotal + $got
        }
        MemFree $posp
        return ,$pieces
    }
    # ReadFile: at most 16 MiB a command. The reply is [status 0][bytesRead u64][data].
    function Fs-Read([byte[]]$f) {
        if ($f.Length -lt 18) { return ,(Join-Bytes @((U32Bytes 1), (U32Bytes 66))) }
        $size = RdU64 $f 0
        if ($size -gt 16777216) { $size = 16777216 }
        $h = Fs-OpenFile $f
        if (-not $h) { return (Fs-Fail (Fs-OpenSite $script:fsStatus) $script:fsStatus) }
        $pieces = Fs-ReadPieces $h $size (RdU64 $f 8)
        $st = $script:readStatus
        Nt-Close $h
        if ($st -ne 0) { return (Fs-Fail 52 $st) }
        $all = New-Object 'System.Collections.ArrayList'
        $null = $all.Add((U32Bytes 0))
        $null = $all.Add((U64Bytes $script:readTotal))
        foreach ($p in $pieces) { $null = $all.Add($p) }
        return ,(Join-Bytes $all)
    }
    # HashFile: SHA-256 of `count` bytes from `offset` - the whole file when count is 0.
    # The reply is [status 0][32 bytes].
    function Fs-Hash([byte[]]$f) {
        if ($f.Length -lt 18) { return ,(Join-Bytes @((U32Bytes 1), (U32Bytes 66))) }
        $h = Fs-OpenFile $f
        if (-not $h) { return (Fs-Fail (Fs-OpenSite $script:fsStatus) $script:fsStatus) }
        $sha = New-Sha
        $chunk = New-Object 'byte[]' 262144
        $posp = MemAlloc 8
        $want = RdU64 $f 0
        $left = $want
        $pos = RdU64 $f 8
        $st = 0
        $rdf = $K.rdf
        $zero = [IntPtr]::Zero
        while ($true) {
            $n = [uint64]262144
            if ($want -ne 0 -and $left -lt $n) { $n = $left }
            if ($n -eq 0) { break }
            MemWrBytes $posp 0 (U64Bytes $pos)
            $iosb = New-Iosb
            $st = [int](Nc $rdf @([IntPtr]$h, [IntPtr]$zero, [IntPtr]$zero, [IntPtr]$zero, [byte[]]$iosb, [byte[]]$chunk, [uint32]$n, [IntPtr]$posp, [IntPtr]$zero))
            if ($st -eq -1073741807) { $st = 0; break }
            if ($st -lt 0) { break }
            $got = Iosb-Info $iosb
            if ($got -eq 0) { break }
            $null = CallInst $sha 'TransformBlock' @([byte[]]$chunk, [int]0, [int]$got, $null, [int]0)
            $left = $left - $got
            $pos = $pos + $got
        }
        MemFree $posp
        Nt-Close $h
        if ($st -ne 0) { return (Fs-Fail 52 $st) }
        $empty = New-Object 'byte[]' 0
        $null = CallInst $sha 'TransformFinalBlock' @([byte[]]$empty, [int]0, [int]0)
        $digest = [byte[]](@(GetProp $sha 'Hash')[0])
        return ,(Join-Bytes @((U32Bytes 0), $digest))
    }
