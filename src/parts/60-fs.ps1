    # ── 60-fs.ps1 ─ the file manager: list, read, write, create, remove, hash ─────
    # PIA's Windows file layer on the bare NT API, logical drives only (no portable
    # devices): NtQueryDirectoryFile one entry at a time - a directory listed page by page,
    # so one too big for a reply never has to fit one - NtReadFile, NtWriteFile, a streamed
    # SHA-256. A failure answers [status 1][cause u32] with PIA's platform-independent cause
    # codes - the agent classifies its own OS error, the panel never maps NTSTATUSes.

    # A failed command's reply: status 1 and the cause - the OS error's class when it is
    # one of the known ones, else the $site code of the call that failed.
    function Fs-Fail([uint32]$site, [int]$st) {
        $cause = Fs-CauseOr $site $st
        return ,(Join-Bytes @((U32Bytes 1), (U32Bytes $cause)))
    }
    function Fs-CauseOr([uint32]$site, [int]$st) {
        $cause = Fs-Cause $st
        if ($cause -eq 0) { $cause = $site }
        return $cause
    }
    function Fs-Cause([int]$st) {
        $u = [uint32]([int64]$st -band [int64]4294967295)
        if ($u -eq (Hx 'C0000022')) { return 67 }                                  # STATUS_ACCESS_DENIED
        if ($u -eq (Hx 'C0000034') -or $u -eq (Hx 'C000003A')) { return 68 }        # NAME / PATH NOT FOUND
        # NO SUCH DEVICE · DEVICE DOES NOT EXIST · DEVICE REMOVED · VOLUME DISMOUNTED ·
        # NO MEDIA · DEVICE NOT CONNECTED: the drive is gone
        if ($u -eq (Hx 'C000000E') -or $u -eq (Hx 'C00000C0') -or $u -eq (Hx 'C00002B6') -or $u -eq (Hx 'C000026E') -or $u -eq (Hx 'C0000013') -or $u -eq (Hx 'C000009D')) { return 69 }
        # NAME TOO LONG · NAME INVALID · PATH SYNTAX BAD
        if ($u -eq (Hx 'C0000106') -or $u -eq (Hx 'C0000033') -or $u -eq (Hx 'C000003B')) { return 59 }
        if ($u -eq (Hx 'C0000101')) { return 88 }                                   # STATUS_DIRECTORY_NOT_EMPTY
        return 0
    }
    # STATUS_FILE_IS_A_DIRECTORY: no cause of itself - a read or a write onto a directory
    # is an open failure; DeleteFile alone answers it (as 89, after its own link check).
    function Fs-IsDirectoryStatus([int]$st) {
        $u = [uint32]([int64]$st -band [int64]4294967295)
        return ($u -eq (Hx 'C00000BA'))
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
    # The DOS device map of the logon session: 36 bytes, the bitmask of the drive letters
    # and then one Win32 drive type constant per letter A..Z. The map, or $null with
    # $script:fsStatus = the NTSTATUS.
    function Fs-DriveMap {
        $script:fsStatus = 0
        $dm = New-Object 'byte[]' 36
        $rlp = MemAlloc 4
        $st = [int](Nc $K.qip @([IntPtr](-1), [int]23, [byte[]]$dm, [uint32]36, [IntPtr]$rlp))
        MemFree $rlp
        if ($st -lt 0) { $script:fsStatus = $st; return $null }
        return ,$dm
    }
    # The volume serial of a drive root ("C:\"), 0 when the volume cannot be asked. The open
    # reports through the shared status like every open does, but that is this query's own
    # business: the status is left as it was found, so a root that cannot be opened (an empty
    # optical drive, a card slot with no card) never reads as a failure of the caller's.
    function Fs-VolumeSerial([string]$root) {
        $keep = $script:fsStatus
        $serial = [uint32]0
        # FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE: the same open as a listing.
        # (The GENERIC_* bits are kernel32's business - NtCreateFile rejects them.) Nothing
        # beyond reading: a user who may only read the root gets the serial too.
        $h = Fs-Open $root 1048577 7 1 33
        if ($h) {
            $iosb = New-Iosb
            $buf = New-Object 'byte[]' 128
            $st = [int](Nc $K.qvf @([IntPtr]$h, [byte[]]$iosb, [byte[]]$buf, [uint32]128, [int]1))
            Nt-Close $h
            # STATUS_BUFFER_OVERFLOW still filled the fixed head the serial sits in
            if ($st -eq 0 -or $st -eq -2147483643) { $serial = (RdU32 $buf 8) }
        }
        $script:fsStatus = $keep
        return $serial
    }
    # The roots: every logical drive in the map as a "X:\" entry with its type and volume
    # serial - a drive whose root cannot be opened among them, with the serial 0. The
    # entries, comma-wrapped (an ArrayList would unroll on the way out); $null, with
    # $script:fsStatus = the NTSTATUS, when the map itself cannot be read.
    function Fs-DriveEntries {
        $dm = Fs-DriveMap
        if ($null -eq $dm) { return $null }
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
        return ,$entries
    }

    # ── paged listing ────────────────────────────────────────────────────────────
    # A directory too big for one reply is listed page by page. The request's block after
    # the path says OPEN [1][maxEntries u32], NEXT [2][cursor u64] or CLOSE [3][cursor u64].
    # A page is [status 0][count u32][format 4][cursor u64][flags u32][entries], flags bit 0
    # = more follow; a directory that ends inside its own OPEN page answers as the whole
    # listing (format 3), so nothing streams for an ordinary folder. A cursor is the random
    # 64-bit id of one open listing in this table - four at most, because a directory handle
    # left open would keep a removable volume from ejecting - and the panel owns every
    # listing's end: it sends CLOSE for one it stops reading, a listing ends with its last
    # page or a failed one, the one read longest ago gives up its slot when a fifth opens,
    # and the session's end closes them all. There is no idle timer.
    $script:listings = New-Object 'System.Collections.ArrayList'
    $script:listingUse = [uint64]0

    # The request's block after the path at $off, and its values, or $null when the request
    # is malformed: no terminator, no block, too few bytes for the one it names, or an
    # unknown tag.
    function Fs-ParseListRequest([byte[]]$f, [int]$off) {
        $n = $f.Length - $off
        $u = 0
        while (((2 * $u) + 2) -le $n -and ([int]$f[($off + (2 * $u))] -ne 0 -or [int]$f[($off + (2 * $u) + 1)] -ne 0)) { $u++ }
        $at = $off + (2 * $u) + 2
        if ($n -lt ((2 * $u) + 3)) { return $null }
        $tag = [int]$f[$at]
        if ($tag -eq 1 -and $n -ge ((2 * $u) + 7)) { return @{ block = 1; max = (RdU32 $f ($at + 1)); cursor = [uint64]0 } }
        if (($tag -eq 2 -or $tag -eq 3) -and $n -ge ((2 * $u) + 11)) { return @{ block = $tag; max = [uint32]0; cursor = (RdU64 $f ($at + 1)) } }
        return $null
    }

    # The open listing a cursor names ($null: none - closed, evicted, or never issued).
    function Fs-ListingAt([uint64]$cursor) {
        foreach ($ls in $script:listings) { if ($ls.id -eq $cursor) { return $ls } }
        return $null
    }

    # Closes one listing and frees its slot - the panel's CLOSE, a page that ended it or
    # failed it, the session's end.
    function Fs-ListingDrop($ls) {
        if ($ls.h) { Nt-Close $ls.h }
        $null = $script:listings.Remove($ls)
    }

    # Every listing at once - the session ended, and the panel's cursors die with it.
    function Fs-ListingCloseAll {
        foreach ($ls in @($script:listings)) { Fs-ListingDrop $ls }
    }

    # A cursor: random, never 0, and never the id of a listing still open.
    function Fs-ListingId {
        $id = [uint64]0
        do { $id = RdU64 (Rand-Bytes 8) 0 } while ($id -eq [uint64]0 -or (Fs-ListingAt $id))
        return $id
    }

    # Milliseconds since the system started - what a page's time budget measures
    # (Environment.TickCount, through the reflection layer). It wraps every 49.7 days: an
    # elapsed time that reads negative has wrapped, and is past any budget.
    function Fs-TickMs {
        $t = [Type](@(ResolveM 'System.Environment')[0])
        return [int](@($t.InvokeMember('TickCount', 'GetProperty,Public,Static', $null, $null, $null))[0])
    }

    # Starts a listing of $path: its state, or $null with $script:fsStatus = the NTSTATUS (for
    # the roots, the device map's own query: a drive in the map that cannot be opened is no
    # failure). An empty path is the roots, read once here; anything else is a directory kept
    # open across its pages. Opened before anything is evicted, so a failed OPEN costs no
    # other listing; with every slot busy the one read longest ago goes.
    function Fs-ListingOpen([string]$path, [uint32]$max) {
        $script:fsStatus = 0
        $h = [IntPtr]::Zero
        $roots = $null
        if ($path -eq '') {
            $roots = Fs-DriveEntries
            if ($null -eq $roots) { return $null }
        } else {
            # FILE_LIST_DIRECTORY | SYNCHRONIZE · share read|write|delete · FILE_OPEN ·
            # FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
            $h = Fs-Open $path 1048577 7 1 33
            if (-not $h) { return $null }
        }
        if ($script:listings.Count -ge 4) {
            $old = $script:listings[0]
            foreach ($ls in $script:listings) { if ($ls.used -lt $old.used) { $old = $ls } }
            Fs-ListingDrop $old
        }
        $script:listingUse = $script:listingUse + [uint64]1
        $ls = @{ id = (Fs-ListingId); h = $h; roots = $roots; idx = 0; max = $max; used = $script:listingUse; restart = [byte]1; buf = (New-Object 'byte[]' 4096); fail = 0; done = $false }
        $null = $script:listings.Add($ls)
        return $ls
    }

    # The next entry of an open listing - name, flags, times and size, the shape the encoder
    # reads - or $null when none is left: the listing is marked done when the directory
    # ended, and its fail field holds the NTSTATUS when the read failed.
    function Fs-ListingNext($ls) {
        # the roots were read once at the OPEN - an empty list is a roots listing too
        if ($null -ne $ls.roots) {
            if ($ls.idx -ge $ls.roots.Count) { $ls.done = $true; return $null }
            $e = $ls.roots[$ls.idx]
            $ls.idx = $ls.idx + 1
            return $e
        }
        $qdf = $K.qdf
        $zero = [IntPtr]::Zero
        while ($true) {
            $buf = $ls.buf
            $bufLen = [int]$buf.Length
            $iosb = New-Iosb
            $st = [int](Nc $qdf @([IntPtr]$ls.h, [IntPtr]$zero, [IntPtr]$zero, [IntPtr]$zero, [byte[]]$iosb, [byte[]]$buf, [uint32]$bufLen, [int]3, [byte]1, [IntPtr]$zero, [byte]$ls.restart))
            $ls.restart = [byte]0
            if ($st -eq 0) {
                # FILE_BOTH_DIR_INFORMATION as NTFS fills it (PIA's layout): CreationTime @8 ·
                # LastWriteTime @24 · EndOfFile @40 · FileAttributes @56 · FileNameLength @60
                # (bytes) · ShortNameLength @68 · ShortName[12] @70 · FileName @94
                $nb = [int](RdU32 $buf 60)
                if ((94 + $nb) -gt $bufLen) { $ls.fail = -1073741789; return $null }
                $name = S16 $buf 94 $nb
                if ($name -ne '.' -and $name -ne '..') {
                    $attr = RdU32 $buf 56
                    return @{ name = (Slice $buf 94 $nb); dir = (($attr -band 16) -ne 0); drive = $false; type = 0; serial = [uint32]0; size = (RdU64 $buf 40); ctime = (RdU64 $buf 8); mtime = (RdU64 $buf 24); hidden = (($attr -band 2) -ne 0); system = (($attr -band 4) -ne 0); readonly = (($attr -band 1) -ne 0); link = (($attr -band 1024) -ne 0) }
                }
                continue
            }
            # the clean end of the enumeration
            if ($st -eq -2147483642 -or $st -eq -2147483750 -or $st -eq -1073741553) { $ls.done = $true; return $null }
            # one entry did not fit: a longer name asks for the same entry again
            if (($st -eq -2147483643 -or $st -eq -1073741564) -and $bufLen -lt 65536) {
                $ls.buf = New-Object 'byte[]' (2 * $bufLen)
                continue
            }
            $ls.fail = $st
            return $null
        }
    }

    # One entry as the listing carries it: [attrs][size LEB128][creation u32][modified u32]
    # ([serial u32] drives)[nameLen u16][WTF-8 name].
    function Fs-EncodeEntry($e) {
        $a = 0
        if ($e.dir) { $a = $a + 1 }
        if ($e.drive) { $a = $a + 2 }
        if ($e.hidden) { $a = $a + 4 }
        if ($e.system) { $a = $a + 8 }
        if ($e.readonly) { $a = $a + 16 }
        if ($e.drive) { $a = $a + (32 * ($e.type -band 7)) }       # bits 5-7
        $nm = $e.name
        $nameBytes = Wtf8 $nm 0 ([int][Math]::Floor($nm.Length / 2))
        $len2 = New-Object 'byte[]' 2
        $len2[0] = [byte]($nameBytes.Length -band 255)
        $len2[1] = [byte]([int][Math]::Floor($nameBytes.Length / 256))
        $parts = New-Object 'System.Collections.ArrayList'
        $null = $parts.Add([byte[]]@([byte]$a))
        $null = $parts.Add((Leb128 $e.size))
        $null = $parts.Add((U32Bytes (Filetime-Unix $e.ctime)))
        $null = $parts.Add((U32Bytes (Filetime-Unix $e.mtime)))
        if ($e.drive) { $null = $parts.Add((U32Bytes $e.serial)) }
        $null = $parts.Add($len2)
        $null = $parts.Add($nameBytes)
        return ,(Join-Bytes $parts)
    }

    # Reads the next page of an open listing: at most $max entries, $bytes of entry bytes or
    # $budgetMs of reading - whichever comes first after one entry, so a slow drive never
    # outruns the reply and a page always advances. A page cut at its limit cannot see the
    # end of the directory: a listing that fills its last page exactly is ended by one more,
    # empty page. $whole names the OPEN's own page - a directory that ends inside it is the
    # whole listing. The reply; on a failed read the failure's own [status 1][cause] (the
    # caller closes the listing then: its handle may sit on a volume that is gone).
    function Fs-ListingPage($ls, [uint32]$max, [int]$bytes, [int]$budgetMs, [bool]$whole) {
        $parts = New-Object 'System.Collections.ArrayList'
        $count = 0
        $size = 0
        $t0 = Fs-TickMs
        while ($true) {
            $e = Fs-ListingNext $ls
            if ($null -eq $e) { break }
            $eb = Fs-EncodeEntry $e
            $null = $parts.Add($eb)
            $size = $size + $eb.Length
            $count = $count + 1
            $elapsed = (Fs-TickMs) - $t0
            if ($count -ge $max -or $size -ge $bytes -or $elapsed -lt 0 -or $elapsed -ge $budgetMs) { break }
        }
        if ($ls.fail -ne 0) { return ,(Fs-Fail 52 $ls.fail) }
        $more = -not $ls.done
        $all = New-Object 'System.Collections.ArrayList'
        $null = $all.Add((U32Bytes 0))
        $null = $all.Add((U32Bytes ([uint32]$count)))
        if ($more) {
            $null = $all.Add((U32Bytes 4))
            $null = $all.Add((U64Bytes ([uint64]$ls.id)))
            $null = $all.Add((U32Bytes 1))
        } elseif ($whole) { $null = $all.Add((U32Bytes 3)) }
        else {
            $null = $all.Add((U32Bytes 4))
            $null = $all.Add((U64Bytes ([uint64]$ls.id)))
            $null = $all.Add((U32Bytes 0))
        }
        foreach ($eb in $parts) { $null = $all.Add($eb) }
        return ,(Join-Bytes $all)
    }

    # ListDirectory. An empty path names the roots (the panel's "drives" row); anything else
    # is a directory. $req is the request's block: OPEN starts a listing and answers its
    # first page - the entry count it asks for, never 0 and never above 65536 - NEXT answers
    # the next page of the listing its cursor names, and CLOSE releases one and answers the
    # bare status word. A listing closes with its last page and with a failed one.
    function Fs-List([string]$path, $req) {
        if ($req.block -eq 3) {
            $ls = Fs-ListingAt ([uint64]$req.cursor)
            if ($ls) { Fs-ListingDrop $ls }
            return ,(Bare 0)
        }
        $opened = $req.block -eq 1
        if ($opened) {
            $max = [uint32]$req.max
            if ($max -eq 0 -or $max -gt 65536) { $max = [uint32]65536 }
            $ls = Fs-ListingOpen $path $max
            if (-not $ls) { return ,(Fs-Fail 50 $script:fsStatus) }
        } else {
            $ls = Fs-ListingAt ([uint64]$req.cursor)
            if (-not $ls) { return ,(Fs-Fail 66 0) }
            # asking for a page counts as reading the listing
            $script:listingUse = $script:listingUse + [uint64]1
            $ls.used = $script:listingUse
        }
        $r = Fs-ListingPage $ls $ls.max 1048576 5000 $opened
        if ((RdU32 $r 0) -ne 0) { Fs-ListingDrop $ls }
        elseif ($ls.done) { Fs-ListingDrop $ls }
        return ,$r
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


    # ── write / create / remove ──────────────────────────────────────────────────
    # The PIC agent's write-side wire (WriteFile, CreateDirectory, DeleteDirectory,
    # DeleteFile): the same layouts, the same refusals, the same cause codes.

    # The path at $off and where its wide NUL ends ($next) - the write commands' limit is
    # 2048 UTF-16 units, the PIC agent's. $null with $script:wireStatus = 59 when the path
    # runs past it, 66 when the terminator never comes; an empty path is '' with $next set.
    function Wire-PathEnd([byte[]]$f, [int]$off) {
        $script:wireStatus = 0
        $n = 0
        $max = [int][Math]::Floor(($f.Length - $off) / 2)
        while ($n -lt $max -and ([int]$f[($off + 2 * $n)] -ne 0 -or [int]$f[($off + 2 * $n + 1)] -ne 0)) { $n++ }
        if ($n -ge $max) { $script:wireStatus = 66; return $null }
        if ($n -ge 2048) { $script:wireStatus = 59; return $null }
        return @{ path = (S16 $f $off (2 * $n)).Replace('/', '\'); next = ($off + (2 * $n) + 2) }
    }

    # A request that is a path and nothing else (CreateDirectory, DeleteFile): $null with
    # $script:wireStatus = its cause when it is refused unread.
    function Fs-ParsePathRequest([byte[]]$f, [int]$extra) {
        $p = Wire-PathEnd $f 0
        if ($null -eq $p) { return $null }
        if ($p.path -eq '' -or ($p.next + $extra) -ne $f.Length) { $script:wireStatus = 66; return $null }
        return $p
    }

    # WriteFile's request: [size u64][offset u64][mode u8][path][size bytes]. The mode
    # carries the open flags Write 2 / Append 4 / Create 8 / Truncate 16 - every other bit
    # is dropped. @{ size; offset; mode; path; next }, or $null with $script:wireStatus =
    # the cause: 66 for a mode without Write or Append, a truncate without Write, with
    # Append or at a non-zero offset, a size above 16 MiB (never clamped), an empty or
    # unterminated path; 59 for a path too long. The caller checks size against the data.
    function Fs-ParseWrite([byte[]]$f) {
        if ($f.Length -lt 18) { $script:wireStatus = 66; return $null }
        $size = RdU64 $f 0
        $offset = RdU64 $f 8
        $mode = ([int]$f[16] -band 0x1E)
        $trunc = (($mode -band 0x10) -ne 0)
        if (($mode -band 0x06) -eq 0) { $script:wireStatus = 66; return $null }
        if ($trunc -and (($mode -band 0x02) -eq 0 -or ($mode -band 0x04) -ne 0 -or $offset -ne 0)) { $script:wireStatus = 66; return $null }
        if ($size -gt 16777216) { $script:wireStatus = 66; return $null }
        $p = Wire-PathEnd $f 17
        if ($null -eq $p) { return $null }
        if ($p.path -eq '' -or ([uint64]($f.Length - $p.next)) -ne $size) { $script:wireStatus = 66; return $null }
        return @{ size = $size; offset = $offset; mode = $mode; path = $p.path; next = $p.next }
    }

    # WriteFile: one chunk of an upload. The file is opened per chunk - created or truncated
    # as the mode says - written at the absolute offset (the append flag writes at the end
    # instead), and the count written is the reply [status 0][bytesWritten u64]. A chunk of
    # no data is how an empty file is made. Causes: 50 open, 53 write, and the OS's own.
    function Fs-Write([byte[]]$f) {
        $req = Fs-ParseWrite $f
        if ($null -eq $req) { return (Fs-Fail $script:wireStatus 0) }
        # write: FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE; append: FILE_APPEND_DATA
        # | SYNCHRONIZE, never FILE_WRITE_DATA. A writing open shares reading only, like the
        # PIC agent's: a file another process writes is refused, never truncated under it.
        # FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        $access = [uint32]1048706
        if (($req.mode -band 0x04) -ne 0) { $access = [uint32]1048580 }
        $disp = [uint32]1
        if (($req.mode -band 0x08) -ne 0) {
            $disp = [uint32]3
            if (($req.mode -band 0x10) -ne 0) { $disp = [uint32]5 }
        } elseif (($req.mode -band 0x10) -ne 0) { $disp = [uint32]4 }
        $h = Fs-Open $req.path $access 1 $disp 96
        if (-not $h) { return (Fs-Fail 50 $script:fsStatus) }
        $written = [uint64]0
        $st = 0
        if ($req.size -gt 0) {
            $data = Slice $f $req.next ([int]$req.size)
            $iosb = New-Iosb
            $zero = [IntPtr]::Zero
            # every write but an append carries its own byte offset
            $posp = [IntPtr]::Zero
            if (($req.mode -band 0x04) -eq 0) {
                $posp = MemAlloc 8
                MemWrBytes $posp 0 (U64Bytes $req.offset)
            }
            $st = [int](Nc $K.wrf @([IntPtr]$h, [IntPtr]$zero, [IntPtr]$zero, [IntPtr]$zero, [byte[]]$iosb, [byte[]]$data, [uint32]$data.Length, [IntPtr]$posp, [IntPtr]$zero))
            if ($st -eq 0) { $written = Iosb-Info $iosb }
            if ($posp -ne [IntPtr]::Zero) { MemFree $posp }
        }
        Nt-Close $h
        if ($st -lt 0) { return (Fs-Fail 53 $st) }
        return ,(Join-Bytes @((U32Bytes 0), (U64Bytes $written)))
    }

    # CreateDirectory: the one directory named - a missing parent is not made, one already
    # there is a success (FILE_OPEN_IF). Causes: 54, and the OS's own.
    function Fs-Mkdir([byte[]]$f) {
        $p = Fs-ParsePathRequest $f 0
        if ($null -eq $p) { return (Fs-Fail $script:wireStatus 0) }
        $h = Fs-Open $p.path 1048577 7 3 33
        if (-not $h) { return (Fs-Fail 54 $script:fsStatus) }
        Nt-Close $h
        return ,(Bare 0)
    }

    # The file attributes of $path itself - a link included, never its target - or -1 with
    # $script:fsStatus = the NTSTATUS. Opened with neither FILE_DIRECTORY_FILE nor
    # FILE_NON_DIRECTORY_FILE, so a file, a directory and a link all answer.
    function Fs-Attributes([string]$path) {
        $h = Fs-Open $path 1048704 7 1 2097184
        if (-not $h) { return -1 }
        $iosb = New-Iosb
        $buf = New-Object 'byte[]' 8
        $st = [int](Nc $K.qif @([IntPtr]$h, [byte[]]$iosb, [byte[]]$buf, [uint32]8, [int]35))
        Nt-Close $h
        if ($st -lt 0) { $script:fsStatus = $st; return -1 }
        return [int](RdU32 $buf 0)
    }

    # Removes a file or a link by opening it for deletion and closing it - the close is
    # the deletion. $options carries FILE_NON_DIRECTORY_FILE for a file (a link opened as
    # the reparse point itself) or FILE_DIRECTORY_FILE for a directory or a junction. The
    # NTSTATUS, 0 when gone.
    function Fs-DeleteOnClose([string]$path, [uint32]$options) {
        $h = Fs-Open $path 1114112 7 1 ([uint32]0x1000 -bor [uint32]0x200000 -bor [uint32]0x20 -bor $options)
        if (-not $h) { return $script:fsStatus }
        Nt-Close $h
        return 0
    }

    # Removes a directory only when it is empty - verified by listing it first: a
    # delete-on-close whose close finds entries in the directory says nothing (NtClose
    # carries no status) and the directory quietly stays, where the listing answers
    # STATUS_DIRECTORY_NOT_EMPTY (88) before anything is touched. The NTSTATUS.
    function Fs-DeleteEmpty([string]$path) {
        $entries = Fs-Entries $path
        if ($null -eq $entries) { return $script:fsStatus }
        if ($entries.Count -gt 0) { return (-1073741824 + 0x101) }
        return (Fs-DeleteOnClose $path 0x1)
    }

    # DeleteFile: a link goes as the link, a directory is refused unread (89), a read-only
    # file is refused with its attribute untouched. Causes: 51, and the OS's own.
    function Fs-Rmfile([byte[]]$f) {
        $p = Fs-ParsePathRequest $f 0
        if ($null -eq $p) { return (Fs-Fail $script:wireStatus 0) }
        $st = Fs-DeleteOnClose $p.path 0x40
        if ($st -eq 0) { return ,(Bare 0) }
        # a directory is refused unread - it has its own command; a link to one opens as the
        # reparse point, not as a file, and is taken in the directory's shape
        if (Fs-IsDirectoryStatus $st) {
            $attr = Fs-Attributes $p.path
            if ($attr -ge 0 -and ($attr -band 1024) -ne 0 -and (Fs-DeleteOnClose $p.path 0x1) -eq 0) { return ,(Bare 0) }
            return (Fs-Fail 89 0)
        }
        return (Fs-Fail 51 $st)
    }

    # A root no recursive remove accepts: a filesystem root (`\`, `C:\`, `C:`,
    # `\\server\share`, `\\?\C:\`, `\\?\UNC\server\share`, `\\?\Volume{..}\`), a drive-relative
    # path (`C:dir`), or any path with a `.` or `..` component. Nothing is touched then.
    function Fs-IsRefusedRoot([string]$path) {
        if ($path -eq '') { return $true }
        $parts = $path.Split([char]'\')
        foreach ($part in $parts) { if ($part -eq '.' -or $part -eq '..') { return $true } }
        $t = $path
        while ($t.Length -gt 1 -and $t.EndsWith('\')) { $t = $t.Substring(0, $t.Length - 1) }
        if ($t -eq '\') { return $true }
        if ($t.Length -gt 2 -and $t[1] -eq ':' -and $t[2] -ne '\') { return $true }
        if (Fs-IsDriveForm $t) { return $true }
        # the NT spellings name the same roots: skip the prefix and judge the rest alike
        if ($t.StartsWith('\\?\') -or $t.StartsWith('\\.\')) {
            $bare = $t.Substring(4)
            if ($bare -eq '\' -or (Fs-IsDriveForm $bare)) { return $true }
            if ($bare.StartsWith('Volume{') -and $bare.IndexOf('\') -lt 0) { return $true }
            if ($bare.StartsWith('UNC\')) { return (Fs-IsShareRoot $bare.Substring(4)) }
            return $false
        }
        if ($t.StartsWith('\\')) { return (Fs-IsShareRoot $t.Substring(2)) }
        return $false
    }
    # `server\share` and nothing after the share name; `server` alone is no share.
    function Fs-IsShareRoot([string]$share) {
        $p = $share.Split([char]'\')
        return ($p.Length -eq 2 -and $p[0] -ne '' -and $p[1] -ne '')
    }
    function Fs-IsDriveForm([string]$path) {
        if ($path.Length -lt 2 -or $path[1] -ne ':') { return $false }
        return ($path.Length -eq 2 -or $path.Length -eq 3)
    }

    # Every entry of $dir, read to the end through a listing of its own (never the panel's
    # table: a remove must not evict a listing the operator is paging through), its handle
    # closed before anything inside is removed. $null with $script:fsStatus = the NTSTATUS.
    function Fs-Entries([string]$dir) {
        $script:fsStatus = 0
        $h = Fs-Open $dir 1048577 7 1 33
        if (-not $h) { return $null }
        $ls = @{ id = [uint64]0; h = $h; roots = $null; idx = 0; max = [uint32]0; used = [uint64]0; restart = [byte]1; buf = (New-Object 'byte[]' 4096); fail = 0; done = $false }
        $entries = New-Object 'System.Collections.ArrayList'
        while ($true) {
            $e = Fs-ListingNext $ls
            if ($null -eq $e) { break }
            $null = $entries.Add($e)
        }
        $st = $ls.fail
        Nt-Close $h
        if ($st -ne 0) { $script:fsStatus = $st; return $null }
        return ,$entries
    }

    # One entry of a directory whose own level is $depth (the root's is 0): a link goes as the
    # link (its target is never entered), a file is deleted, a directory is walked and then
    # removed while its parent is inside the depth cap, past it only removed when empty. A
    # directory that cannot be listed is left whole and counted failed. A name the DOS path
    # rules cannot carry (a trailing dot or space) is left alone rather than resolved to its
    # neighbour. The counts live in $script:treeDeleted / $script:treeFailed.
    function Fs-TreeTake([string]$parent, $e, [int]$depth) {
        $name = S16 $e.name 0 $e.name.Length
        if ($name -eq '' -or $name.EndsWith('.') -or $name.EndsWith(' ')) { $script:treeFailed = $script:treeFailed + 1; return }
        $child = $parent + '\' + $name
        if ($e.link) {
            $form = [uint32]0x40
            if ($e.dir) { $form = [uint32]0x1 }
            Fs-Count (Fs-DeleteOnClose $child $form)
            return
        }
        if (-not $e.dir) { Fs-Count (Fs-DeleteOnClose $child 0x40); return }
        if ($depth -lt 16) {
            $entries = Fs-Entries $child
            if ($null -eq $entries) { $script:treeFailed = $script:treeFailed + 1; return }
            foreach ($sub in $entries) { Fs-TreeTake $child $sub ($depth + 1) }
        }
        Fs-Count (Fs-DeleteEmpty $child)
    }
    function Fs-Count([int]$st) {
        if ($st -eq 0) { $script:treeDeleted = $script:treeDeleted + 1 }
        else { $script:treeFailed = $script:treeFailed + 1 }
    }

    # DeleteDirectory: [path][flags u8], flags bit 0 takes the whole tree, otherwise only an
    # empty directory goes. The counts are the entries beneath the root - the root itself is
    # not one; a root that is a link is the one entry taken. The reply is
    # [status 0][entriesDeleted u32][failedEntries u32]; a root left standing answers
    # [status 1][cause][entriesDeleted][failedEntries] - the cause between the status and the
    # counts. A refused root answers [1][66][0][0].
    function Fs-Rmdir([byte[]]$f) {
        $p = Fs-ParsePathRequest $f 1
        if ($null -eq $p) { return (Fs-Fail $script:wireStatus 0) }
        $script:treeDeleted = [uint32]0
        $script:treeFailed = [uint32]0
        $cause = 66
        if (-not (Fs-IsRefusedRoot $p.path)) {
            $cause = 0
            $target = $p.path
            while ($target.Length -gt 1 -and $target.EndsWith('\')) { $target = $target.Substring(0, $target.Length - 1) }
            $isLink = $false
            $attr = Fs-Attributes $target
            if ($attr -ge 0) { $isLink = (($attr -band 1024) -ne 0) }
            if ($isLink) {
                # the link's own shape: a directory link opens as a directory, a file link as a file
                $form = [uint32]0x1
                if (($attr -band 16) -eq 0) { $form = [uint32]0x40 }
                $st = Fs-DeleteOnClose $target $form
                if ($st -eq 0) { $script:treeDeleted = [uint32]1 }
                else { $cause = (Fs-CauseOr 55 $st) }
            } else {
                if (([int]$f[$p.next] -band 1) -ne 0) {
                    $entries = Fs-Entries $target
                    if ($null -eq $entries) { $cause = (Fs-CauseOr 55 $script:fsStatus) }
                    else { foreach ($e in $entries) { Fs-TreeTake $target $e 0 } }
                }
                # whatever the walk could not remove is still here: the root stays with it
                if ($cause -eq 0) {
                    $st = Fs-DeleteEmpty $target
                    if ($st -ne 0) { $cause = (Fs-CauseOr 55 $st) }
                }
            }
        }
        $all = New-Object 'System.Collections.ArrayList'
        $status = [uint32]1
        if ($cause -eq 0) { $status = [uint32]0 }
        $null = $all.Add((U32Bytes $status))
        if ($cause -ne 0) { $null = $all.Add((U32Bytes ([uint32]$cause))) }
        $null = $all.Add((U32Bytes $script:treeDeleted))
        $null = $all.Add((U32Bytes $script:treeFailed))
        return ,(Join-Bytes $all)
    }

