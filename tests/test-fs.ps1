# File-manager probe: the ntdll-only list / read / hash against what the operating system
# says through the managed APIs (the truth source lives in the TEST only), and the
# listing's wire format against a transliteration of the panel's own parser.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-fs.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1', '22-structs.ps1', '50-identity.ps1', '60-fs.ps1')
Assert-PartsParse $names
foreach ($p in (Get-PartPaths $names)) { . $p }

function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }
function Assert-Hex([byte[]]$got, [string]$want, [string]$what) {
    $g = ''; foreach ($x in $got) { $g = $g + $x.ToString('x2') }
    if ($g -ne $want) { throw ("FAIL: {0}`n  got  {1}`n  want {2}" -f $what, $g, $want) }
    Write-Host "ok   $what"
}
# The wire frames the panel builds (AgentWire.BuildPathCommand / BuildFileCommand).
function FileCommand([string]$path, [uint64]$count, [uint64]$offset) {
    $r = New-Object 'byte[]' (16 + 2 * $path.Length + 2)
    CopyBytes ([BitConverter]::GetBytes([uint64]$count)) 0 $r 0 8
    CopyBytes ([BitConverter]::GetBytes([uint64]$offset)) 0 $r 8 8
    CopyBytes ([Text.Encoding]::Unicode.GetBytes(($path + [char]0))) 0 $r 16 (2 * $path.Length + 2)
    return ,$r
}
# ── the panel's listing parser, transliterated from DirEntry.ParseDirectoryResponse ──
function ParseListing([byte[]]$r) {
    $status = [BitConverter]::ToUInt32($r, 0)
    if ($status -ne 0) { return @(, @('error', [BitConverter]::ToUInt32($r, 4))) }
    if ($r.Length -lt 12) { throw 'Invalid response' }
    $format = [BitConverter]::ToUInt32($r, 8)
    if ($format -ne 3) { throw "Unsupported listing format ($format)" }
    $count = [BitConverter]::ToUInt32($r, 4)
    $o = 12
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
        $null = $list.Add(@{ Name = $name; Size = $size; CTime = $ct; MTime = $mt; Serial = $serial; Dir = (($attrs -band 1) -ne 0); Drive = (($attrs -band 2) -ne 0); Hidden = (($attrs -band 4) -ne 0); System = (($attrs -band 8) -ne 0); ReadOnly = (($attrs -band 16) -ne 0); Type = (($attrs -shr 5) -band 7) })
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

Assert-True (Init-Ntdll) 'Init-Ntdll'
Init-Ntbind

# ── malformed frames ──
$r = Fs-Read (New-Object 'byte[]' 10)
Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/66' 'ReadFile with a short frame: status 1, cause 66 (malformed command)'
$r = Fs-Hash (New-Object 'byte[]' 10)
Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/66' 'HashFile with a short frame: status 1, cause 66'
# a path that never terminates: UTF-16 units to the last byte of the frame
$un = New-Object 'byte[]' 36
CopyBytes ([Text.Encoding]::Unicode.GetBytes('C:/Windows')) 0 $un 16 20
$r = Fs-Read $un
Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/59' 'an unterminated path: status 1, cause 59 (path too long)'

# ── the roots ──
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Fs-List ''
$tDrives = $sw.ElapsedMilliseconds
$roots = ParseListing $r
$letters = @($roots | ForEach-Object { $_.Name.Substring(0, 1) }) -join ''
$truth = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -ne 'NoRootDirectory' } | ForEach-Object { $_.Name.Substring(0, 1) }) -join ''
Write-Host "     roots: $($roots | ForEach-Object { $_.Name + '(t' + $_.Type + ',s' + $_.Serial.ToString('X') + ')' }) in $tDrives ms"
Assert-Eq $letters $truth 'the root listing names exactly the OS''s ready logical drives'
$typeMap = @{ 'Unknown' = 0; 'NoRootDirectory' = 1; 'Removable' = 2; 'Fixed' = 3; 'Network' = 4; 'CdRom' = 5; 'Ram' = 6 }
$bad = ''
foreach ($e in $roots) { $d = New-Object 'IO.DriveInfo' ($e.Name.Substring(0, 1) + ':\'); if ($typeMap[[string]$d.DriveType] -ne $e.Type) { $bad += $e.Name } }
Assert-Eq $bad '' 'every drive type is the Win32 GetDriveType constant'
$sys = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$c = @($roots | Where-Object { $_.Name -like 'C:*' })[0]
Assert-Eq ('{0:X8}' -f $c.Serial) ('' + $sys.VolumeSerialNumber).ToLower() 'the C: volume serial is the one WMI prints'
Assert-True (@($roots | Where-Object { $_.Dir -and $_.Drive }).Count -eq $roots.Count) 'every root is flagged directory + drive'

# ── a directory built for the test ──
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
    $r = Fs-List $dir
    $tList = $sw.ElapsedMilliseconds
    $entries = ParseListing $r
    $names = @($entries | ForEach-Object { $_.Name } | Sort-Object) -join '|'
    $truthNames = @([IO.Directory]::GetFileSystemEntries($dir) | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object) -join '|'
    Write-Host "     listed $($entries.Count) entries in $tList ms"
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

    $r = Fs-List $empty
    $entries = ParseListing $r
    Assert-Eq $entries.Count 0 'an empty directory lists zero entries'
    $r = Fs-List (Join-Path $dir 'no-such-dir')
    Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/68' 'a missing directory: status 1, cause 68 (path not found)'
    $r = Fs-List 'Q:\no\such'
    Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/68' 'a path on a drive that does not exist: status 1, cause 68'
    $r = Fs-List $big
    Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/50' 'listing a FILE: status 1, cause 50 (open failed - the path is not a directory)'
    $r = Fs-List ($dir.Replace('\', '/'))
    Assert-Eq (Status $r) 0 'forward slashes (the panel''s NormalizePath form) list the same directory'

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
    Assert-Eq $hex ('' + (Get-FileHash $big -Algorithm SHA256).Hash).ToLower() "HashFile: the whole-file SHA-256 ($([Math]::Round($data.Length / 1MB, 1)) MiB in $tHash ms)"
    $r = Fs-Hash (FileCommand $big 1048576 262144)
    $hex = ''; foreach ($x in $r[4..35]) { $hex = $hex + $x.ToString('x2') }
    $slice = New-Object 'byte[]' 1048576
    CopyBytes $data 262144 $slice 0 1048576
    Assert-Eq $hex ('' + (Get-FileHash -InputStream (New-Object 'IO.MemoryStream' (,$slice)) -Algorithm SHA256).Hash).ToLower() 'HashFile: count + offset hash a slice of the file'
    $r = Fs-Hash (FileCommand (Join-Path $dir 'empty-file.bin') 0 0)
    Assert-Eq ('{0}/{1}' -f (Status $r), (Cause $r)) '1/68' 'hashing a missing file: status 1, cause 68'
    [IO.File]::WriteAllBytes((Join-Path $dir 'zero.bin'), (New-Object 'byte[]' 0))
    $r = Fs-Hash (FileCommand (Join-Path $dir 'zero.bin') 0 0)
    $hex = ''; foreach ($x in $r[4..35]) { $hex = $hex + $x.ToString('x2') }
    Assert-Eq $hex 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' 'HashFile: the empty file hashes to SHA-256("")'
} finally {
    [IO.File]::SetAttributes($ro, [IO.FileAttributes]::Normal)
    $null = [IO.Directory]::Delete($dir, $true)
}
Write-Host 'ALL FS CHECKS PASSED'
