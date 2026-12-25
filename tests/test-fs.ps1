# File-manager probe: the ntdll-only list / read / write / hash against what the operating
# system says through the managed APIs (the truth source lives in the TEST only), and the
# listing's wire format against a transliteration of the panel's own parser - whole
# directories and pages alike.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-fs.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

# The listing is paged (60-fs.ps1): the probe loads the crypto part too - a listing's cursor
# comes from its generator - and the dispatch, so every listing request goes through it.
# The dispatch's catch reports through the debug flavor's voice, a plain call in the source:
# give it one that prints, so a handler that throws says why.
$names = @('10-prelude.ps1', '20-kernel.ps1', '22-structs.ps1', '30-crypto.ps1', '50-identity.ps1', '60-fs.ps1', '80-dispatch.ps1')
Assert-PartsParse $names
function Dbg($step, $detail) { Write-Host ("     [dispatch] {0}: {1}" -f $step, $detail) }
foreach ($p in (Get-PartPaths $names)) { . $p }
# SHA-256 of a byte array as lowercase hex: the test's own, for engines without
# Get-FileHash (4.0+)
function Sha256-Hex([byte[]]$b) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash($b) } finally { $sha.Clear() }
    $s = ''
    foreach ($x in $h) { $s = $s + $x.ToString('x2') }
    return $s
}

function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }
function Assert-Hex([byte[]]$got, [string]$want, [string]$what) {
    $g = ''; foreach ($x in $got) { $g = $g + $x.ToString('x2') }
    if ($g -ne $want) { throw ("FAIL: {0}`n  got  {1}`n  want {2}" -f $what, $g, $want) }
    Write-Host "ok   $what"
}
# The wire frames the panel builds (AgentWire.BuildListCommand / BuildListCloseCommand /
# BuildFileCommand): [opcode][corrId u32le][payload]. A listing's payload is the path and
# then its block - OPEN [1][maxEntries u32], NEXT [2][cursor u64], CLOSE [3][cursor u64].
function ListCommand([string]$path, [uint64]$cursor, [uint32]$max, [uint32]$corrId) {
    $pb = [Text.Encoding]::Unicode.GetBytes(($path + [char]0))
    $open = ($cursor -eq 0)
    $n = 5 + $pb.Length + 9
    if ($open) { $n = 5 + $pb.Length + 5 }
    $r = New-Object 'byte[]' $n
    $r[0] = 5
    CopyBytes ([BitConverter]::GetBytes([uint32]$corrId)) 0 $r 1 4
    CopyBytes ([byte[]]$pb) 0 $r 5 $pb.Length
    $at = 5 + $pb.Length
    if ($open) {
        $r[$at] = 1
        CopyBytes ([BitConverter]::GetBytes([uint32]$max)) 0 $r ($at + 1) 4
    } else {
        $r[$at] = 2
        CopyBytes ([BitConverter]::GetBytes([uint64]$cursor)) 0 $r ($at + 1) 8
    }
    return ,$r
}
function ListCloseCommand([string]$path, [uint64]$cursor, [uint32]$corrId) {
    $pb = [Text.Encoding]::Unicode.GetBytes(($path + [char]0))
    $r = New-Object 'byte[]' (5 + $pb.Length + 9)
    $r[0] = 5
    CopyBytes ([BitConverter]::GetBytes([uint32]$corrId)) 0 $r 1 4
    CopyBytes ([byte[]]$pb) 0 $r 5 $pb.Length
    $at = 5 + $pb.Length
    $r[$at] = 3
    CopyBytes ([BitConverter]::GetBytes([uint64]$cursor)) 0 $r ($at + 1) 8
    return ,$r
}
# A listing command followed by whatever the caller wants after the path - the shapes a
# malformed request takes.
function ListCommandRaw([string]$path, [byte[]]$after, [uint32]$corrId) {
    $pb = [Text.Encoding]::Unicode.GetBytes(($path + [char]0))
    $r = New-Object 'byte[]' (5 + $pb.Length + $after.Length)
    $r[0] = 5
    CopyBytes ([BitConverter]::GetBytes([uint32]$corrId)) 0 $r 1 4
    CopyBytes ([byte[]]$pb) 0 $r 5 $pb.Length
    CopyBytes $after 0 $r (5 + $pb.Length) $after.Length
    return ,$r
}
function FileCommand([string]$path, [uint64]$count, [uint64]$offset) {
    $r = New-Object 'byte[]' (16 + 2 * $path.Length + 2)
    CopyBytes ([BitConverter]::GetBytes([uint64]$count)) 0 $r 0 8
    CopyBytes ([BitConverter]::GetBytes([uint64]$offset)) 0 $r 8 8
    CopyBytes ([Text.Encoding]::Unicode.GetBytes(($path + [char]0))) 0 $r 16 (2 * $path.Length + 2)
    return ,$r
}
# The payload the panel's BuildWriteCommand puts after [opcode][corrId] (0x0D
# PutFileContent): [size u64][offset u64][mode u8][path UTF-16LE, NUL][data] - the data
# follows the path's terminator. $mode is PIA's File::Open flag set: write 2 · append 4 ·
# create 8 · truncate 16.
function WriteCommand([string]$path, [uint64]$offset, [byte]$mode, [byte[]]$data) {
    $pb = [Text.Encoding]::Unicode.GetBytes(($path + [char]0))
    $r = New-Object 'byte[]' (17 + $pb.Length + $data.Length)
    CopyBytes ([BitConverter]::GetBytes([uint64]$data.Length)) 0 $r 0 8
    CopyBytes ([BitConverter]::GetBytes([uint64]$offset)) 0 $r 8 8
    $r[16] = $mode
    CopyBytes ([byte[]]$pb) 0 $r 17 $pb.Length
    CopyBytes ([byte[]]$data) 0 $r (17 + $pb.Length) $data.Length
    return ,$r
}
# A write payload as the frame the panel sends: [opcode 13][corrId u32le][payload].
function WriteFrame([byte[]]$payload, [uint32]$corrId) {
    $r = New-Object 'byte[]' (5 + $payload.Length)
    $r[0] = 13
    CopyBytes ([BitConverter]::GetBytes([uint32]$corrId)) 0 $r 1 4
    CopyBytes $payload 0 $r 5 $payload.Length
    return ,$r
}
# What a file holds, read back through the agent's own ReadFile.
function Read-Back([string]$path) {
    $r = Fs-Read (FileCommand $path 16777216 0)
    if ((Status $r) -ne 0) { throw ("FAIL: reading {0} back: {1}" -f $path, (Verdict $r)) }
    return [Text.Encoding]::UTF8.GetString($r, 12, [int][BitConverter]::ToUInt64($r, 4))
}
# One command through the agent's own dispatch: the reply frame [status][corrId][body].
function Agent-Reply([byte[]]$command) { return ,(DispatchCommand $command) }
# The panel's view of a reply frame, its correlation id stripped: [status][body].
function Panel-View([byte[]]$frame) {
    $r = New-Object 'byte[]' ($frame.Length - 4)
    CopyBytes $frame 0 $r 0 4
    if ($frame.Length -gt 8) { CopyBytes $frame 8 $r 4 ($frame.Length - 8) }
    return ,$r
}
# An OPEN (cursor 0) or a NEXT of $path, asked for $max entries a page: [status][body].
function List-Dir([string]$path, [uint64]$cursor, [uint32]$max) { return ,(Panel-View (Agent-Reply (ListCommand $path $cursor $max 7))) }
function Format-Of([byte[]]$r) { return [BitConverter]::ToUInt32($r, 8) }
function Count-Of([byte[]]$r) { return [BitConverter]::ToUInt32($r, 4) }
# The panel's listing reader, transliterated from DirEntry.ParseDirectoryResponse and
# ParseListingPage. The entries of a whole listing (format word 3) or of one page (4); a
# page also leaves its cursor and its has-more flag in $script:pageCursor / $script:pageMore.
function ParseListing([byte[]]$r) {
    $status = [BitConverter]::ToUInt32($r, 0)
    if ($status -ne 0) { return @(, @('error', [BitConverter]::ToUInt32($r, 4))) }
    if ($r.Length -lt 12) { throw 'Invalid response' }
    $format = [BitConverter]::ToUInt32($r, 8)
    $o = 12
    if ($format -eq 4) {
        if ($r.Length -lt 24) { throw 'Invalid response' }
        $script:pageCursor = [BitConverter]::ToUInt64($r, 12)
        $script:pageMore = (([BitConverter]::ToUInt32($r, 20) -band 1) -ne 0)
        $o = 24
    } elseif ($format -ne 3) { throw "Unsupported listing format ($format)" }
    $count = [BitConverter]::ToUInt32($r, 4)
    $list = New-Object 'System.Collections.ArrayList'
    for ($i = 0; $i -lt $count; $i++) {
        $attrs = $r[$o]; $o++
        $size = [uint64]0; $shift = 0
        while ($true) { $b = $r[$o]; $o++; $size = $size -bor ([uint64]($b -band 127) * [uint64]([Math]::Pow(2, $shift))); if (($b -band 128) -eq 0) { break }; $shift += 7 }
        $ct = [BitConverter]::ToUInt32($r, $o); $mt = [BitConverter]::ToUInt32($r, ($o + 4)); $o += 8
        $serial = [uint64]0
        if (($attrs -band 2) -ne 0) { $serial = [BitConverter]::ToUInt32($r, $o); $o += 4 }
        $nl = [BitConverter]::ToUInt16($r, $o); $o += 2
        $name = Decode-Wtf8 $r $o $nl; $o += $nl
        $null = $list.Add(@{ Name = $name; Size = $size; CTime = $ct; MTime = $mt; Serial = $serial; Dir = (($attrs -band 1) -ne 0); Drive = (($attrs -band 2) -ne 0); Hidden = (($attrs -band 4) -ne 0); System = (($attrs -band 8) -ne 0); ReadOnly = (($attrs -band 16) -ne 0); Type = (([int][Math]::Floor($attrs / 32)) -band 7) })
    }
    if ($o -ne $r.Length) { throw "trailing bytes after $count entries" }
    return ,@($list)
}
# the panel's name decoder: strict UTF-8 in which a 3-byte surrogate-range sequence is a
# LONE char (DirEntry.DecodeWtf8Name)
function Decode-Wtf8([byte[]]$d, [int]$o, [int]$len) {
    $sb = New-Object 'Text.StringBuilder'
    $p = 0
    while ($p -lt $len) {
        $b = [int]$d[($o + $p)]
        if ($b -lt 128) {
            $cp = $b; $w = 1
        } elseif ($b -lt 224) {
            $cp = (($b -band 31) * 64) + ([int]$d[($o + $p + 1)] -band 63); $w = 2
        } elseif ($b -lt 240) {
            $cp = ((($b -band 15) * 64) + ([int]$d[($o + $p + 1)] -band 63)) * 64 + ([int]$d[($o + $p + 2)] -band 63); $w = 3
        } else {
            $cp = (((($b -band 7) * 64) + ([int]$d[($o + $p + 1)] -band 63)) * 64 + ([int]$d[($o + $p + 2)] -band 63)) * 64 + ([int]$d[($o + $p + 3)] -band 63)
            $cp = $cp - 65536
            $null = $sb.Append([char](0xD800 + [int][Math]::Floor($cp / 1024)))
            $cp = 0xDC00 + ($cp -band 1023); $w = 4
        }
        $null = $sb.Append([char]$cp)
        $p += $w
    }
    return $sb.ToString()
}
function Status([byte[]]$r) { return [BitConverter]::ToUInt32($r, 0) }
function Cause([byte[]]$r) { return [BitConverter]::ToUInt32($r, 4) }
function Names-Of($entries) { return (@($entries | ForEach-Object { $_.Name }) | Sort-Object) -join '|' }
function Verdict([byte[]]$r) { return ('{0}/{1}' -f (Status $r), (Cause $r)) }

Assert-True (Init-Ntdll) 'Init-Ntdll'
Init-Ntbind

# ---- malformed frames ----
$r = Fs-Read (New-Object 'byte[]' 10)
Assert-Eq (Verdict $r) '1/66' 'ReadFile with a short frame: status 1, cause 66 (malformed command)'
$r = Fs-Hash (New-Object 'byte[]' 10)
Assert-Eq (Verdict $r) '1/66' 'HashFile with a short frame: status 1, cause 66'
# a path that never terminates: UTF-16 units to the last byte of the frame
$un = New-Object 'byte[]' 36
CopyBytes ([Text.Encoding]::Unicode.GetBytes('C:/Windows')) 0 $un 16 20
$r = Fs-Read $un
Assert-Eq (Verdict $r) '1/59' 'an unterminated path: status 1, cause 59 (path too long)'

# ---- the request block: the agent's parser against the panel's builder ----
$req = Fs-ParseListRequest (ListCommand 'C:/Windows' 0 32768 0) 5
Assert-Eq $req.block 1 'an OPEN block parses: the block'
Assert-Eq $req.max 32768 'an OPEN block parses: the entry count the panel asks for'
Assert-Eq $req.cursor 0 'an OPEN block parses: no cursor'
$cursor55 = [uint64]1234605616436508552   # 0x1122334455667788
$req = Fs-ParseListRequest (ListCommand 'C:/Windows' $cursor55 0 0) 5
Assert-Eq $req.block 2 'a NEXT block parses: the block'
Assert-Eq $req.cursor $cursor55 'a NEXT block parses: the cursor, little-endian'
$req = Fs-ParseListRequest (ListCloseCommand 'C:/Windows' $cursor55 0) 5
Assert-Eq $req.block 3 'a CLOSE block parses: the block'
Assert-Eq $req.cursor $cursor55 'a CLOSE block parses: the cursor'
$req = Fs-ParseListRequest (ListCommand '' 0 16384 0) 5
Assert-Eq ($req.block.ToString() + '/' + $req.max) '1/16384' 'an OPEN of the roots parses (the empty path is the bare terminator)'
Assert-Hex (ListCommand '' 0 16384 0) '050000000000000100400000' "the roots' OPEN on the wire: opcode, corrId 0, NUL, block, 16384"
Assert-True ($null -eq (Fs-ParseListRequest (ListCommandRaw 'C:/Windows' @() 0) 5)) 'a request without a block is malformed'
Assert-True ($null -eq (Fs-ParseListRequest (ListCommandRaw 'C:/Windows' @(1, 0, 0, 0) 0) 5)) 'an OPEN block a byte short is malformed'
Assert-True ($null -eq (Fs-ParseListRequest (ListCommandRaw 'C:/Windows' @(2, 1, 2, 3, 4, 5, 6, 7) 0) 5)) 'a NEXT block a byte short is malformed'
Assert-True ($null -eq (Fs-ParseListRequest (ListCommandRaw 'C:/Windows' @(3, 1, 2, 3, 4, 5, 6, 7) 0) 5)) 'a CLOSE block a byte short is malformed'
Assert-True ($null -eq (Fs-ParseListRequest (ListCommandRaw 'C:/Windows' @(9, 0, 0, 0, 0) 0) 5)) 'an unknown block tag is malformed'
$noNul = New-Object 'byte[]' 9
CopyBytes ([Text.Encoding]::Unicode.GetBytes('AB')) 0 $noNul 0 4
$noNul[4] = 1; $noNul[5] = 0; $noNul[6] = 0; $noNul[7] = 0; $noNul[8] = 0
Assert-True ($null -eq (Fs-ParseListRequest $noNul 0)) 'a path that never terminates is malformed'

# ---- causes ----
Assert-Eq (Fs-Cause (-1073741824 + 0x22)) 67 'STATUS_ACCESS_DENIED is access denied'
Assert-Eq (Fs-Cause (-1073741824 + 0x0E)) 69 'STATUS_NO_SUCH_DEVICE (0xC000000E) is device gone'
Assert-Eq (Fs-Cause (-1073741824 + 0xE6)) 0 '0xC00000E6 (STATUS_GENERIC_NOT_MAPPED) names no cause'
Assert-Eq (Fs-Cause (-2147483643)) 0 'a status the table does not know names no cause (the site answers)'

# ---- the roots ----
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = List-Dir '' 0 32768
$tDrives = $sw.ElapsedMilliseconds
$roots = ParseListing $r
$letters = @($roots | ForEach-Object { $_.Name.Substring(0, 1) }) -join ''
$truth = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -ne 'NoRootDirectory' } | ForEach-Object { $_.Name.Substring(0, 1) }) -join ''
Write-Host "     roots: $($roots | ForEach-Object { $_.Name + '(t' + $_.Type + ',s' + $_.Serial.ToString('X') + ')' }) in $tDrives ms"
Assert-Eq $letters $truth 'the root listing names exactly the OS''s ready logical drives'
Assert-Eq (Format-Of $r) 3 'the roots answer as the whole listing - they always fit one page'
$typeMap = @{ 'Unknown' = 0; 'NoRootDirectory' = 1; 'Removable' = 2; 'Fixed' = 3; 'Network' = 4; 'CdRom' = 5; 'Ram' = 6 }
$bad = ''
foreach ($e in $roots) { $d = New-Object 'IO.DriveInfo' ($e.Name.Substring(0, 1) + ':\'); if ($typeMap[[string]$d.DriveType] -ne $e.Type) { $bad += $e.Name } }
Assert-Eq $bad '' 'every drive type is the Win32 GetDriveType constant'
$sys = Get-WmiObject Win32_LogicalDisk -Filter "DeviceID='C:'"
$c = @($roots | Where-Object { $_.Name -like 'C:*' })[0]
Assert-Eq ('{0:X8}' -f $c.Serial) ('' + $sys.VolumeSerialNumber).ToLower() 'the C: volume serial is the one WMI prints'
Assert-True (@($roots | Where-Object { $_.Dir -and $_.Drive }).Count -eq $roots.Count) 'every root is flagged directory + drive'

# ---- the roots when a drive cannot be opened ----
# An empty optical drive, a card slot with no card: a letter that is in the map and whose
# root fails to open. It is a drive all the same - listed, with the serial 0 - and it must
# not fail the list. The map is the agent's own with one absent letter added, the highest
# there is, by a stand-in for the query the agent makes (Fs-DriveMap) - the way test-net
# stands in for the resolver.
$before = @($roots).Count
$cSerial = $c.Serial
$realDriveMap = ${function:Fs-DriveMap}
$dm0 = & $realDriveMap
$map0 = [BitConverter]::ToUInt32($dm0, 0)
$hole = -1
for ($i = 25; $i -ge 2; $i--) { if (($map0 -band [uint32][Math]::Pow(2, $i)) -eq 0) { $hole = $i; break } }
if ($hole -lt 0) { throw 'FAIL: no free drive letter between C and Z to stand in for a drive that cannot be opened' }
$script:hole = $hole
function StandIn-DriveMap {
    $dm = & $realDriveMap
    if ($null -eq $dm) { return $null }
    CopyBytes ([BitConverter]::GetBytes(([BitConverter]::ToUInt32($dm, 0) -bor [uint32][Math]::Pow(2, $script:hole)))) 0 $dm 0 4
    $dm[($script:hole + 4)] = [byte]5
    return ,$dm
}
Set-Item function:Fs-DriveMap ${function:StandIn-DriveMap}
try {
    $letter = [string][char](65 + $hole)
    $h = Fs-Open ($letter + ':\') 1114224 7 1 33
    $openStatus = $script:fsStatus
    if ($h) { Nt-Close $h }
    Assert-True ($null -eq $h -and $openStatus -lt 0) ('the added letter is a drive whose root cannot be opened (' + $letter + ':, status {0:X8})' -f $openStatus)
    $r = List-Dir '' 0 32768
    Assert-Eq (Status $r) 0 'the drive list still answers success when one drive cannot be opened'
    Assert-Eq (Format-Of $r) 3 '... as the whole listing'
    $roots = ParseListing $r
    $e = @($roots | Where-Object { $_.Name -eq ($letter + ':\') })[0]
    Assert-Eq ($e.Name + '/type ' + $e.Type + '/serial ' + $e.Serial) ($letter + ':\/type 5/serial 0') '... and lists that drive with its type and the serial 0'
    Assert-Eq (@($roots | Where-Object { $_.Name -like 'C:*' })[0].Serial) $cSerial '... C: keeps its volume serial'
    Assert-Eq (@($roots).Count) ($before + 1) '... and every other drive is still there'
} finally {
    Set-Item function:Fs-DriveMap $realDriveMap
}
# a map that cannot be read is the one failure the roots have
$script:mapStatus = -1073741824 + 0xE6
function Failed-DriveMap { $script:fsStatus = $script:mapStatus; return $null }
Set-Item function:Fs-DriveMap ${function:Failed-DriveMap}
try {
    $r = List-Dir '' 0 32768
    Assert-Eq (Verdict $r) '1/50' 'a device map that cannot be read fails the listing: status 1, the listing site as the cause'
} finally {
    Set-Item function:Fs-DriveMap $realDriveMap
}
$r = List-Dir '' 0 32768
Assert-Eq (Status $r) 0 'the real map is back: the drive list answers again'

# ---- a directory built for the test ----
$dir = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-fs-' + [Guid]::NewGuid().ToString('N'))
$null = New-Object 'IO.DirectoryInfo' $dir
$null = [IO.Directory]::CreateDirectory($dir)
$empty = Join-Path $dir 'empty'
$null = [IO.Directory]::CreateDirectory($empty)
$big = Join-Path $dir 'big.bin'
$data = New-Object 'byte[]' (5 * 1048576 + 12345)
(New-Object 'Random' 1234).NextBytes($data)
[IO.File]::WriteAllBytes($big, $data)
$t0 = [DateTime]::SpecifyKind([DateTime]::Parse('2021-03-04T05:06:07'), 'Utc')
[IO.File]::SetCreationTimeUtc($big, $t0)
[IO.File]::SetLastWriteTimeUtc($big, $t0.AddSeconds(3600))
$uni = Join-Path $dir ('caf' + [char]0x00E9 + ' ' + [char]0x4E2D + '.txt')
[IO.File]::WriteAllText($uni, 'hello')
$ro = Join-Path $dir 'readonly.txt'
[IO.File]::WriteAllText($ro, 'r')
[IO.File]::SetAttributes($ro, [IO.FileAttributes]::ReadOnly)
[IO.File]::WriteAllText((Join-Path $dir 'hidden.txt'), 'h')
[IO.File]::SetAttributes((Join-Path $dir 'hidden.txt'), [IO.FileAttributes]::Hidden)
# a lone-surrogate name (NTFS allows it): must round-trip as the same chars
$odd = Join-Path $dir ('odd' + [char]0xD83D + [char]0xD83D)
[IO.File]::WriteAllText($odd, 'x')
try {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = List-Dir $dir 0 32768
    $tList = $sw.ElapsedMilliseconds
    $entries = ParseListing $r
    $names = @($entries | ForEach-Object { $_.Name } | Sort-Object) -join '|'
    $truthNames = @([IO.Directory]::GetFileSystemEntries($dir) | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object) -join '|'
    Write-Host "     listed $($entries.Count) entries in $tList ms"
    Assert-Eq (Format-Of $r) 3 'a directory that fits one page answers as the whole listing (format word 3) - nothing streams'
    Assert-Eq $names $truthNames 'the listing names every entry once, "." and ".." aside'
    $b = @($entries | Where-Object { $_.Name -eq 'big.bin' })[0]
    Assert-Eq $b.Size ([uint64]$data.Length) 'big.bin: size'
    Assert-Eq (-not $b.Dir) $true 'big.bin: a file'
    Assert-Eq $b.CTime ([uint32](([DateTime]$t0).ToUniversalTime() - [DateTime]'1970-01-01').TotalSeconds) 'big.bin: creation time in unix seconds'
    Assert-Eq $b.MTime ([uint32](([DateTime]$t0).AddSeconds(3600) - [DateTime]'1970-01-01').TotalSeconds) 'big.bin: modification time in unix seconds'
    $e2 = @($entries | Where-Object { $_.Name -eq 'empty' })[0]
    Assert-Eq ($e2.Dir -and $e2.Size -eq 0) $true 'empty: a directory'
    $ro2 = @($entries | Where-Object { $_.Name -eq 'readonly.txt' })[0]
    Assert-Eq $ro2.ReadOnly $true 'readonly.txt carries the read-only flag'
    $h2 = @($entries | Where-Object { $_.Name -eq 'hidden.txt' })[0]
    Assert-Eq $h2.Hidden $true 'hidden.txt carries the hidden flag'
    $u2 = @($entries | Where-Object { $_.Name -like 'caf*' })[0]
    Assert-Eq $u2.Name ('caf' + [char]0x00E9 + ' ' + [char]0x4E2D + '.txt') 'a non-ASCII name arrives as its exact characters'
    $o2 = @($entries | Where-Object { $_.Name -like 'odd*' })[0]
    Assert-Eq ('{0:X4}' -f [int]$o2.Name[3]) 'D83D' 'a lone-surrogate name arrives as the lone char (WTF-8)'
    Assert-Eq (@($entries | Where-Object { $_.Drive -or $_.Serial -ne 0 }).Count) 0 'plain entries carry no drive flag and no serial'

    $r = List-Dir $empty 0 32768
    $entries = ParseListing $r
    Assert-Eq $entries.Count 0 'an empty directory lists zero entries'
    Assert-Eq (Format-Of $r) 3 '...as a whole listing of nothing'
    $r = List-Dir (Join-Path $dir 'no-such-dir') 0 32768
    Assert-Eq (Verdict $r) '1/68' 'a missing directory: status 1, cause 68 (path not found)'
    $r = List-Dir 'Q:\no\such' 0 32768
    Assert-True ((Verdict $r) -eq '1/68' -or (Verdict $r) -eq '1/69') "a path on a drive that does not exist: status 1, path not found or device gone ($(Verdict $r))"
    $r = List-Dir $big 0 32768
    Assert-Eq (Verdict $r) '1/50' 'listing a FILE: status 1, cause 50 (open failed - the path is not a directory)'
    $r = List-Dir ($dir.Replace('\', '/')) 0 32768
    Assert-Eq (Status $r) 0 'forward slashes (the panel''s NormalizePath form) list the same directory'
    $nDir = ([IO.Directory]::GetFileSystemEntries($dir)).Count
    $r = List-Dir $dir 0 0
    Assert-Eq ((Status $r).ToString() + '/' + (Count-Of $r)) ('0/' + $nDir) 'an OPEN asking for 0 entries a page is clamped up to the ceiling - the whole directory fits'
    $r = List-Dir $dir 0 99999999
    Assert-Eq ((Status $r).ToString() + '/' + (Count-Of $r)) ('0/' + $nDir) 'an OPEN asking for more than the ceiling is clamped down to it'

    # ---- pages ----
    # nine files, four to a page: three pages, the directory ended inside the third
    $paged = Join-Path $dir 'paged'
    $null = [IO.Directory]::CreateDirectory($paged)
    foreach ($i in 0..8) { [IO.File]::WriteAllText((Join-Path $paged ('f' + $i + '.txt')), 'p') }
    $r = List-Dir $paged 0 4
    Assert-Eq (Format-Of $r) 4 'nine entries at four a page: the OPEN answers a page (format word 4)'
    $p1 = ParseListing $r
    Assert-Eq $p1.Count 4 'page 1: four entries, the count the panel asked for'
    Assert-Eq $script:pageMore $true 'page 1: more pages follow'
    Assert-True ($script:pageCursor -ne 0) 'page 1: the listing carries a cursor'
    $cursor1 = $script:pageCursor
    $r = List-Dir $paged $cursor1 0
    $p2 = ParseListing $r
    Assert-Eq $p2.Count 4 'page 2: four entries'
    Assert-Eq $script:pageMore $true 'page 2: more pages follow'
    Assert-Eq $script:pageCursor $cursor1 'page 2 carries the same cursor - it names the listing'
    $r = List-Dir $paged $cursor1 0
    $p3 = ParseListing $r
    Assert-Eq $p3.Count 1 'page 3: the last entry'
    Assert-Eq $script:pageMore $false 'page 3: nothing follows - the directory ended inside it'
    $whole = List-Dir $paged 0 32768
    Assert-Eq (Format-Of $whole) 3 'the same directory, asked whole, answers the whole listing'
    Assert-Eq (Names-Of ($p1 + $p2 + $p3)) (Names-Of (ParseListing $whole)) 'the pages, in order, are the whole listing'
    $r = List-Dir $paged $cursor1 0
    Assert-Eq (Verdict $r) '1/66' 'a NEXT after the listing''s last page: the cursor is gone (malformed command)'
    Assert-Eq $script:listings.Count 0 'a listing closes with its last page - the table is empty'

    # eight files, four to a page: the second page is full and cannot see the end
    $exact = Join-Path $dir 'exact'
    $null = [IO.Directory]::CreateDirectory($exact)
    foreach ($i in 0..7) { [IO.File]::WriteAllText((Join-Path $exact ('f' + $i + '.txt')), 'p') }
    $null = ParseListing (List-Dir $exact 0 4)
    $cursor2 = $script:pageCursor
    $r = List-Dir $exact $cursor2 0
    $null = ParseListing $r
    Assert-Eq ((Count-Of $r).ToString() + '/' + $script:pageMore) '4/True' 'a page cut at its limit with the directory exhausted still says more follow'
    $r = List-Dir $exact $cursor2 0
    $null = ParseListing $r
    Assert-Eq ((Format-Of $r).ToString() + '/' + (Count-Of $r).ToString() + '/' + $script:pageMore) '4/0/False' 'the empty page after it ends the listing'
    $r = List-Dir $exact $cursor2 0
    Assert-Eq (Verdict $r) '1/66' '...and closes it'

    # ---- CLOSE, unknown cursors, malformed requests ----
    $never = [uint64]16045690984833335023   # 0xDEADBEEFCAFEBABE
    $openFrame = Agent-Reply (ListCommand $paged 0 1 4242)
    Assert-Eq ([BitConverter]::ToUInt32($openFrame, 0)) 0 'an OPEN the panel will leave before the end: status 0'
    Assert-Eq ([BitConverter]::ToUInt32($openFrame, 4)) 4242 '...echoing its correlation id'
    $null = ParseListing (Panel-View $openFrame)
    $cursor3 = $script:pageCursor
    Assert-Eq $script:listings.Count 1 'the listing is open'
    $closed = Agent-Reply (ListCloseCommand $paged $cursor3 4243)
    Assert-Eq $closed.Length 8 'CLOSE answers the bare status word: [status][corrId], nothing after'
    Assert-Eq ([BitConverter]::ToUInt32($closed, 0)) 0 '...status 0'
    Assert-Eq ([BitConverter]::ToUInt32($closed, 4)) 4243 '...echoing its correlation id'
    Assert-Eq $script:listings.Count 0 'the listing is closed'
    $r = List-Dir $paged $cursor3 0
    Assert-Eq (Verdict $r) '1/66' 'a NEXT for the closed listing'
    $r = Panel-View (Agent-Reply (ListCloseCommand $paged $cursor3 1))
    Assert-Eq (Status $r) 0 'a CLOSE for a listing already closed is acknowledged'
    $r = Panel-View (Agent-Reply (ListCloseCommand $paged $never 1))
    Assert-Eq (Status $r) 0 'a CLOSE for a cursor that was never issued is acknowledged'
    Assert-Eq $script:listings.Count 0 '...and opens nothing'
    $r = List-Dir $paged $never 0
    Assert-Eq (Verdict $r) '1/66' 'a NEXT for a cursor that was never issued'
    foreach ($shape in @(@(), @(1, 0, 0, 0), @(2, 1, 2, 3, 4, 5, 6, 7), @(9, 0, 0, 0, 0))) {
        $r = Panel-View (Agent-Reply (ListCommandRaw $paged ([byte[]]$shape) 1))
        Assert-Eq (Verdict $r) '1/66' ('a malformed listing request is refused, never listed whole: block [' + ($shape -join ',') + ']')
    }
    $r = Panel-View (Agent-Reply ([byte[]]@(5, 0, 0, 0, 0)))
    Assert-Eq (Verdict $r) '1/66' 'a ListDirectory that is the bare opcode'

    # ---- the table: four listings, the one read longest ago gives up its slot ----
    $cur = @{}
    foreach ($d in 0..4) {
        $dd = Join-Path $dir ('d' + $d)
        $null = [IO.Directory]::CreateDirectory($dd)
        # three files, one a page: a listing stays open across two reads
        foreach ($i in 0..2) { [IO.File]::WriteAllText((Join-Path $dd ('f' + $i + '.txt')), 'p') }
    }
    foreach ($d in 0..3) {
        $null = ParseListing (List-Dir (Join-Path $dir ('d' + $d)) 0 1)
        $cur[$d] = $script:pageCursor
    }
    Assert-Eq $script:listings.Count 4 'four listings are open - the table is full'
    $r = List-Dir (Join-Path $dir 'd0') $cur[0] 0
    $null = ParseListing $r
    Assert-Eq ((Status $r).ToString() + '/' + $script:pageMore) '0/True' 'reading a page of the oldest listing makes it the most recently used'
    $null = ParseListing (List-Dir (Join-Path $dir 'd4') 0 1)
    $cur[4] = $script:pageCursor
    Assert-Eq $script:listings.Count 4 'a fifth listing opens - and the table still holds four'
    $r = List-Dir (Join-Path $dir 'd1') $cur[1] 0
    Assert-Eq (Verdict $r) '1/66' 'the listing read longest ago gave up its slot'
    foreach ($d in @(0, 2, 3, 4)) {
        $r = List-Dir (Join-Path $dir ('d' + $d)) $cur[$d] 0
        $null = ParseListing $r
        Assert-Eq ((Status $r).ToString() + '/' + $script:pageMore) '0/True' "listing d$d answers its next page, and stays open"
    }
    $ids = @($cur.Values | Sort-Object -Unique)
    Assert-Eq $ids.Count 5 'every cursor differs'

    # ---- the session's end ----
    Fs-ListingCloseAll
    Assert-Eq $script:listings.Count 0 'the session ended: every listing is closed'
    foreach ($d in @(0, 2, 3, 4)) {
        $r = List-Dir (Join-Path $dir ('d' + $d)) $cur[$d] 0
        Assert-Eq (Verdict $r) '1/66' "a NEXT for listing d$d after the session's end"
    }
    $r = List-Dir (Join-Path $dir 'd0') 0 1
    Assert-Eq (Status $r) 0 'and the same directory opens again as a new listing'
    Fs-ListingCloseAll

    # ---- the page limits ----
    $ls = Fs-ListingOpen $paged 10
    $r = Fs-ListingPage $ls 10 1 5000 $false
    Assert-Eq ((Status $r).ToString() + '/' + (Count-Of $r).ToString()) '0/1' 'a one-byte ceiling still yields a page - of one entry: a listing always advances'
    $r = Fs-ListingPage $ls 10 1 5000 $false
    Assert-Eq (Count-Of $r) 1 'the next page is one entry again'
    $r = Fs-ListingPage $ls 10 1048576 5000 $false
    $null = ParseListing $r
    Assert-Eq ((Count-Of $r).ToString() + '/' + $script:pageMore) '7/False' 'with room the rest of the directory follows, to its end'
    Fs-ListingDrop $ls
    $ls = Fs-ListingOpen $paged 10
    $r = Fs-ListingPage $ls 10 1048576 0 $false
    Assert-Eq ((Count-Of $r).ToString() + '/' + (Format-Of $r).ToString()) '1/4' 'an exhausted time budget still yields one entry'
    Fs-ListingDrop $ls
    $ls = Fs-ListingOpen $paged 2
    $r = Fs-ListingPage $ls 2 1048576 5000 $false
    Assert-Eq (Count-Of $r) 2 'the entry count cuts the page too'
    Fs-ListingDrop $ls
    $ls = Fs-ListingOpen $paged 32768
    $r = Fs-ListingPage $ls 32768 1048576 5000 $true
    Assert-Eq ((Count-Of $r).ToString() + '/' + (Format-Of $r).ToString()) '9/3' 'a directory that ends inside its own OPEN page answers the whole listing'
    Fs-ListingDrop $ls
    Assert-Eq $script:listings.Count 0 'nothing is left open'

    # ---- a wide directory ----
    $wide = Join-Path $dir 'wide'
    $null = [IO.Directory]::CreateDirectory($wide)
    foreach ($i in 0..2999) { [IO.File]::WriteAllText((Join-Path $wide ('f' + $i.ToString('D5') + '.txt')), 'p') }
    $cursorW = [uint64]0
    $counts = @()
    $total = 0
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $more = $true
    while ($more) {
        $r = List-Dir $wide $cursorW 1024
        $null = ParseListing $r
        Assert-Eq (Status $r) 0 ("page $($counts.Count + 1) of the wide directory: status 0")
        $counts += (Count-Of $r)
        $total += (Count-Of $r)
        $cursorW = $script:pageCursor
        $more = $script:pageMore
        if ($counts.Count -gt 16) { throw 'FAIL: the pages never end' }
    }
    $tWide = $sw.ElapsedMilliseconds
    $rate = [int][Math]::Round($total * 1000.0 / [Math]::Max([double]$tWide, 1.0))
    Write-Host "     wide directory: $($counts -join '+') = $total entries in $tWide ms ($rate entries/s through the dispatch)"
    if ($script:ps2) {
    # A page is cut at its entry limit or at its reading-time budget, whichever comes first.
    # 2.0 reads slower, so the budget ends every page before the limit; the entries all arrive.
    $tooBig = @($counts | Where-Object { $_ -lt 1 -or $_ -gt 1024 })
    Assert-Eq $tooBig.Count 0 ('3000 entries page by page on 2.0, no page past 1024 (' + ($counts -join '+') + ')')
    } else {
    Assert-Eq ($counts -join '+') '1024+1024+952' '3000 entries at 1024 a page: two full pages, then the remaining 952'
    }
    Assert-Eq $total 3000 '...every entry once'

    # ── read ──
    $r = Fs-Read (FileCommand $big 1048576 0)
    Assert-Eq ('{0}/{1}/{2}' -f (Status $r), [BitConverter]::ToUInt64($r, 4), $r.Length) '0/1048576/1048588' 'ReadFile: 1 MiB from 0'
    $got = New-Object 'byte[]' 1048576
    CopyBytes $r 12 $got 0 1048576
    $want = New-Object 'byte[]' 1048576
    CopyBytes $data 0 $want 0 1048576
    $same = [BitConverter]::ToString($got) -eq [BitConverter]::ToString($want)
    Assert-Eq $same $true 'the 1 MiB page is byte-identical to the file'
    $r = Fs-Read (FileCommand $big 3000000 4194304)
    $n = [BitConverter]::ToUInt64($r, 4)
    Assert-Eq $n ([uint64]($data.Length - 4194304)) 'ReadFile past EOF returns only what is left'
    $got = New-Object 'byte[]' ([int]$n)
    CopyBytes $r 12 $got 0 ([int]$n)
    Assert-Eq ([BitConverter]::ToString($got)) ([BitConverter]::ToString($data[4194304..($data.Length - 1)])) 'the tail page is byte-identical'
    $r = Fs-Read (FileCommand $big 1000 99999999)
    Assert-Eq ([BitConverter]::ToUInt64($r, 4)) 0 'a read from beyond the file is empty'
    $r = Fs-Read (FileCommand $big 40000000 0)
    Assert-Eq ([BitConverter]::ToUInt64($r, 4)) ([uint64]$data.Length) 'a request above the 16 MiB cap still reads to the end of this smaller file'
    $r = Fs-Read (FileCommand $big 10 0)
    Assert-Eq ([BitConverter]::ToString($r[12..21])) ([BitConverter]::ToString($data[0..9])) 'a 10-byte read'
    $r = Fs-Read (FileCommand (Join-Path $dir 'nope.bin') 10 0)
    Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/68' 'reading a missing file: status 1, cause 68'
    $r = Fs-Read (FileCommand $dir 10 0)
    Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/50' 'reading a directory: status 1 (not a file)'
    $r = Fs-Read (FileCommand $ro 10 0)
    Assert-Eq ([BitConverter]::ToString($r[12..([Math]::Min(20, $r.Length - 1))])) '72' 'a read-only file reads'

    # ── hash ──
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Fs-Hash (FileCommand $big 0 0)
    $tHash = $sw.ElapsedMilliseconds
    $hex = ''; foreach ($x in $r[4..35]) { $hex = $hex + $x.ToString('x2') }
    Assert-Eq $hex (Sha256-Hex $data) "HashFile: the whole-file SHA-256 ($([Math]::Round($data.Length / 1MB, 1)) MiB in $tHash ms)"
    $r = Fs-Hash (FileCommand $big 1048576 262144)
    $hex = ''; foreach ($x in $r[4..35]) { $hex = $hex + $x.ToString('x2') }
    $slice = New-Object 'byte[]' 1048576
    CopyBytes $data 262144 $slice 0 1048576
    Assert-Eq $hex (Sha256-Hex ([byte[]]$slice)) 'HashFile: count + offset hash a slice of the file'
    $r = Fs-Hash (FileCommand (Join-Path $dir 'empty-file.bin') 0 0)
    Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/68' 'hashing a missing file: status 1, cause 68'
    [IO.File]::WriteAllBytes((Join-Path $dir 'zero.bin'), (New-Object 'byte[]' 0))
    $r = Fs-Hash (FileCommand (Join-Path $dir 'zero.bin') 0 0)
    $hex = ''; foreach ($x in $r[4..35]) { $hex = $hex + $x.ToString('x2') }
    Assert-Eq $hex 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' 'HashFile: the empty file hashes to SHA-256("")'

    # ── write (0x0D PutFileContent) ──
    # Every upload shape the panel sends, written into this suite's directory and read back
    # through ReadFile - the panel's two mode words, the empty file, and the refusals.
    $up = Join-Path $dir 'upload.bin'
    $hello = [Text.Encoding]::ASCII.GetBytes('hello')
    $world = [Text.Encoding]::ASCII.GetBytes('world')
    $bang = [Text.Encoding]::ASCII.GetBytes('!!')
    $two = [Text.Encoding]::ASCII.GetBytes('hi')
    $none = New-Object 'byte[]' 0
    $r = Fs-Write (WriteCommand $up 0 0x1A $hello)
    Assert-Eq ('{0}/{1}/{2}' -f (Status $r), [BitConverter]::ToUInt64($r, 4), $r.Length) '0/5/12' 'WriteFile: chunk 0 (create|write|truncate at 0) answers 5 bytes written, a 12-byte reply'
    Assert-Eq (Read-Back $up) 'hello' '... and the file holds exactly the chunk'
    $r = Fs-Write (WriteCommand ($up.Replace('\', '/')) 5 0x0A $world)
    Assert-Eq ('{0}/{1}' -f (Status $r), [BitConverter]::ToUInt64($r, 4)) '0/5' 'WriteFile: chunk 1 (create|write at the running offset) answers 5 bytes written'
    Assert-Eq (Read-Back $up) 'helloworld' '... it lands after chunk 0, forward slashes and all (the panel''s NormalizePath form)'
    $trunc = Join-Path $dir 'truncate.bin'
    [IO.File]::WriteAllText($trunc, '0123456789')
    $r = Fs-Write (WriteCommand $trunc 0 0x1A $hello)
    Assert-Eq ('{0}/{1}' -f (Status $r), [BitConverter]::ToUInt64($r, 4)) '0/5' 'a chunk 0 over a longer file: 5 bytes written'
    Assert-Eq (Read-Back $trunc) 'hello' '... and the file is now exactly the chunk - create|write|truncate truncates'
    $over = Join-Path $dir 'overwrite.bin'
    [IO.File]::WriteAllText($over, '0123456789')
    $null = Fs-Write (WriteCommand $over 0 0x0A $hello)
    Assert-Eq (Read-Back $over) 'hello56789' 'the later-chunk mode at offset 0 overwrites the head and keeps the tail'
    $r = Fs-Write (WriteCommand (Join-Path $dir 'no-such-upload.bin') 0 0x02 $hello)
    Assert-Eq (Verdict $r) '1/68' 'write without create over a missing file: status 1, cause 68 (path not found)'
    $r = Fs-Write (WriteCommand $up 99 0x0C $bang)
    Assert-Eq ('{0}/{1}' -f (Status $r), [BitConverter]::ToUInt64($r, 4)) '0/2' 'append answers the 2 bytes it wrote'
    Assert-Eq (Read-Back $up) 'helloworld!!' '... at the end, whatever offset the request named'
    $blank = Join-Path $dir 'blank.bin'
    $r = Fs-Write (WriteCommand $blank 0 0x1A $none)
    Assert-Eq ('{0}/{1}/{2}' -f (Status $r), [BitConverter]::ToUInt64($r, 4), $r.Length) '0/0/12' 'an empty chunk with create over a missing file: status 0, 0 bytes written'
    Assert-Eq ([IO.File]::Exists($blank)) $true '... it made the file'
    Assert-Eq (Read-Back $blank) '' '... and the file is empty'
    [IO.File]::WriteAllText($blank, 'something was here')
    $null = Fs-Write (WriteCommand $blank 0 0x1A $none)
    Assert-Eq (Read-Back $blank) '' 'an empty chunk with truncate empties the file it finds'
    # the panel's own chunk size, one byte over four full 256 KiB pieces: each piece's first
    # and last byte carry its number, so a piece landing early, late or over another shows
    $piece = New-Object 'byte[]' 262144
    for ($i = 0; $i -lt 262144; $i++) { $piece[$i] = [byte](($i * 7) -band 255) }
    $big = New-Object 'byte[]' (1048576 + 1)
    for ($p = 0; $p -lt 4; $p++) {
        CopyBytes $piece 0 $big ($p * 262144) 262144
        $big[($p * 262144)] = [byte](0x10 + $p)
        $big[(($p + 1) * 262144) - 1] = [byte](0x20 + $p)
    }
    $big[1048576] = 0xAA
    $bigPath = Join-Path $dir 'big.bin'
    $r = Fs-Write (WriteCommand $bigPath 0 0x1A $big)
    Assert-Eq ('{0}/{1}' -f (Status $r), [BitConverter]::ToUInt64($r, 4)) '0/1048577' 'WriteFile: a 1 MiB + 1 chunk - five pieces - answers every byte written'
    $r = Fs-Hash (FileCommand $bigPath 0 0)
    $hex = ''; foreach ($x in $r[4..35]) { $hex = $hex + $x.ToString('x2') }
    Assert-Eq $hex (Sha256-Hex $big) '... and the file hashes to the chunk: the pieces landed in order, each at its own offset'
    $r = Fs-Write (WriteCommand $bigPath 1048577 0x0A $hello)
    Assert-Eq ('{0}/{1}' -f (Status $r), [BitConverter]::ToUInt64($r, 4)) '0/5' '... and the next chunk lands after it, at the running offset'
    $r = Fs-Hash (FileCommand $bigPath 0 0)
    $hex = ''; foreach ($x in $r[4..35]) { $hex = $hex + $x.ToString('x2') }
    $all = New-Object 'byte[]' (1048576 + 1 + 5)
    CopyBytes $big 0 $all 0 $big.Length
    CopyBytes $hello 0 $all $big.Length 5
    Assert-Eq $hex (Sha256-Hex $all) '... so the whole upload hashes to what was sent'

    # ---- malformed requests: refused before anything is opened ----
    $r = Fs-Write (WriteCommand '' 0 0x1A $hello)
    Assert-Eq (Verdict $r) '1/66' 'an empty path is malformed'
    $short = WriteCommand $up 0 0x1A $two
    CopyBytes ([BitConverter]::GetBytes([uint64]4)) 0 $short 0 8
    $r = Fs-Write $short
    Assert-Eq (Verdict $r) '1/66' 'a size that disagrees with the data present is malformed - never clamped'
    # a path that never terminates: its units run to the last byte, the data lost inside it
    $unterm = New-Object 'byte[]' 29
    CopyBytes ([BitConverter]::GetBytes([uint64]2)) 0 $unterm 0 8
    $unterm[16] = 0x0A
    CopyBytes ([Text.Encoding]::Unicode.GetBytes('C:/abc')) 0 $unterm 17 10
    CopyBytes ([byte[]]$two) 0 $unterm 27 2
    $r = Fs-Write $unterm
    Assert-Eq (Verdict $r) '1/66' 'a path that never terminates is malformed'
    foreach ($m in @(0, 1, 8)) {
        $r = Fs-Write (WriteCommand $up 0 ([byte]$m) $hello)
        Assert-Eq (Verdict $r) '1/66' ('mode 0x{0:X2} names neither write nor append: malformed' -f $m)
    }
    $r = Fs-Write (WriteCommand $up 0 0x14 $hello)
    Assert-Eq (Verdict $r) '1/66' 'truncate with append is malformed'
    $r = Fs-Write (WriteCommand $up 4096 0x1A $hello)
    Assert-Eq (Verdict $r) '1/66' 'truncate at an offset other than 0 is malformed'
    $r = Fs-Write (New-Object 'byte[]' 18)
    Assert-Eq (Verdict $r) '1/66' 'an 18-byte payload - a header and one unit short of a terminator - is malformed'
    Assert-Eq (Read-Back $up) 'helloworld!!' '... and none of them touched the file'
    $r = Fs-Write (WriteCommand ($dir + '\' + ('x' * 4001)) 0 0x1A $none)
    Assert-Eq (Verdict $r) '1/59' 'a path past the agent''s 4000-unit cap: status 1, cause 59 (path too long)'
    $r = Fs-Write (WriteCommand $dir 0 0x1A $hello)
    Assert-Eq (Verdict $r) '1/50' 'writing a DIRECTORY: status 1, cause 50 (STATUS_FILE_IS_A_DIRECTORY names no cause)'

    # ---- through the dispatch: the id is spliced in, the body is the count ----
    $sent = Join-Path $dir 'dispatched.bin'
    $frame = Agent-Reply (WriteFrame (WriteCommand $sent 0 0x1A $hello) 0x2A)
    Assert-Eq $frame.Length 16 'a write through the dispatch: [status][corrId][bytesWritten u64], 16 bytes'
    Assert-Eq ([BitConverter]::ToUInt32($frame, 0)) 0 '... status 0'
    Assert-Eq ([BitConverter]::ToUInt32($frame, 4)) 0x2A '... echoing its correlation id'
    Assert-Eq ([BitConverter]::ToUInt64($frame, 8)) 5 '... and the byte count in the body'
    Assert-Eq (Read-Back $sent) 'hello' '... and the file is written'
    $r = Panel-View (Agent-Reply (WriteFrame (WriteCommand '' 0 0x1A $hello) 0x2A))
    Assert-Eq (Verdict $r) '1/66' 'a malformed write answers the same refusal through the dispatch'
} finally {
    [IO.File]::SetAttributes($ro, [IO.FileAttributes]::Normal)
    $null = [IO.Directory]::Delete($dir, $true)
}
Write-Host 'ALL FS CHECKS PASSED'
