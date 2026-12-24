# Identity probe: the ntdll-only identity against what the operating system says through
# its managed APIs (the truth source lives in the TEST only).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-identity.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1', '22-structs.ps1', '50-identity.ps1')
Assert-PartsParse $names
foreach ($p in (Get-PartPaths $names)) { . $p }

function Hex2Bytes([string]$h) {
    $b = New-Object 'byte[]' ($h.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [byte][Convert]::ToInt32($h.Substring($i * 2, 2), 16) }
    return ,$b
}
function Bytes2Hex([byte[]]$b) { $s = ''; foreach ($x in $b) { $s = $s + $x.ToString('x2') }; return $s }
function Assert-Hex([byte[]]$got, [string]$want, [string]$what) {
    $g = Bytes2Hex $got
    if ($g -ne $want) { throw ("FAIL: {0}`n  got  {1}`n  want {2}" -f $what, $g, $want) }
    Write-Host "ok   $what"
}
function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }

# ── the helpers the identity and the listing rest on ──
$u = U16 'a'
Assert-Hex (Wtf8 $u 0 1) '61' 'Wtf8: ASCII'
$u = U16 ([string][char]0x00E9)
Assert-Hex (Wtf8 $u 0 1) 'c3a9' 'Wtf8: U+00E9'
# a surrogate pair (U+1F600) and a LONE high surrogate (U+D83D): NTFS names carry both
$u = New-Object 'byte[]' 8
CopyBytes ([BitConverter]::GetBytes([uint16]0xD83D)) 0 $u 0 2
CopyBytes ([BitConverter]::GetBytes([uint16]0xDE00)) 0 $u 2 2
Assert-Hex (Wtf8 $u 0 2) 'f09f9880' 'Wtf8: a surrogate pair'
Assert-Hex (Wtf8 $u 0 1) 'eda0bd' 'Wtf8: a lone surrogate rides as 3 bytes (the panel decodes it back as a lone char)'
Assert-Hex (Wtf8 $u 2 1) 'edb880' 'Wtf8: a lone low surrogate'
Assert-Hex (Leb128 0) '00' 'LEB128: 0'
Assert-Hex (Leb128 127) '7f' 'LEB128: 127'
Assert-Hex (Leb128 128) '8001' 'LEB128: 128'
Assert-Hex (Leb128 300) 'ac02' 'LEB128: 300'
Assert-Hex (Leb128 4294967296) '8080808010' 'LEB128: 2^32'
Assert-Eq (Filetime-Unix 0) 0 'Filetime-Unix: 0 stays 0'
Assert-Eq (Filetime-Unix 116444736000000000) 0 'Filetime-Unix: the epoch itself'
Assert-Eq (Filetime-Unix 116444735990000000) 0 'Filetime-Unix: before 1970 reads 0'
Assert-Eq (Filetime-Unix 116444736010000000) 1 'Filetime-Unix: 1970-01-01 00:00:01'
Assert-Eq (Filetime-Unix 116444737000000000) 100 'Filetime-Unix: 1970-01-01 00:01:40'
Assert-Eq (Filetime-Unix ([uint64](116444736000000000 + 1325376000 * 10000000))) 1325376000 'Filetime-Unix: 2012-01-01T00:00:00Z'
Assert-Eq (Filetime-Unix ([uint64](116444736000000000 + 1704067199 * 10000000))) 1704067199 'Filetime-Unix: the last second of 2023'

Assert-True (Init-Ntdll) 'Init-Ntdll'
Init-Ntbind
$script:sessionKey = '00000000-0000-0000-0000-000000000000'

# ── identity against the OS ──
# The 64-bit registry view for the cross-check, on every engine and bitness.
$truthGuid = ''
if ('Microsoft.Win32.RegistryView' -as [type]) {
    $reg64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $truthGuid = '' + $reg64.OpenSubKey('SOFTWARE\Microsoft\Cryptography').GetValue('MachineGuid')
    $reg64.Close()
} elseif ([IntPtr]::Size -eq 8) {
    # a 64-bit process holds the 64-bit view by default
    $reg64 = [Microsoft.Win32.Registry]::LocalMachine
    $truthGuid = '' + $reg64.OpenSubKey('SOFTWARE\Microsoft\Cryptography').GetValue('MachineGuid')
    $reg64.Close()
} else {
    # A 32-bit process on the 2.0/3.5 CLR cannot open the 64-bit view (the key is
    # redirected under WOW64): reg.exe is asked for it. The agent reads the key through
    # ntdll, which knows no redirection.
    $regLines = @(& reg.exe query 'HKLM\SOFTWARE\Microsoft\Cryptography' /v MachineGuid /reg:64)
    foreach ($rl in $regLines) { if ($rl -match '^\s*MachineGuid\s+REG_SZ\s+(\S+)') { $truthGuid = $Matches[1] } }
}
$mg = Get-MachineGuid
Write-Host "     MachineGuid $mg (the registry says $($truthGuid.ToLower()))"
Assert-Eq $mg $truthGuid.ToLower() 'MachineGuid, 64-bit registry view'
$smb = Get-SmbiosUuid
$wmiUuid = (('' + (Get-WmiObject Win32_ComputerSystemProduct).UUID).ToLower())
Write-Host "     SMBIOS UUID  $smb (WMI says $wmiUuid)"
Assert-Eq $smb $wmiUuid 'SMBIOS Type 1 UUID, byte order undone (WMI agrees)'
Assert-Eq (Peb-Env 'COMPUTERNAME') $env:COMPUTERNAME 'COMPUTERNAME from the PEB environment'
Assert-Eq (Peb-Env 'USERNAME') $env:USERNAME 'USERNAME from the PEB environment'
Assert-Eq (Peb-Env 'SystemRoot') $env:SystemRoot 'SystemRoot from the PEB environment (case-insensitive name)'
Assert-Eq (Peb-Env 'NO_SUCH_VARIABLE_XYZ') '' 'a missing variable reads empty'
Assert-Eq (Peb-Env 'PATH') $env:Path 'PATH, a long value, survives the block walk'
Assert-Eq (Reg-ReadString 'SYSTEM\CurrentControlSet\Control\Nls\CodePage' 'OEMCP' 0) ('' + [Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage) 'OEMCP through NtQueryValueKey is the system OEM code page'
$os = [Environment]::OSVersion.Version
$mo = MemRd32 $script:peb (Off-Peb 280 164); $mi = MemRd32 $script:peb (Off-Peb 284 168); $bd = MemRdU16 $script:peb (Off-Peb 288 172)
Write-Host "     PEB version $mo.$mi build $bd (the OS says $os)"

# ── the header block ──
$agentCommit = 'deadbee'
$hdr = Build-Identity
Write-Host '--- identity headers ---'
Write-Host $hdr.TrimEnd()
Write-Host '------------------------'
$lines = $hdr.Split([string[]]@("`r`n"), [StringSplitOptions]::RemoveEmptyEntries)
function Head([string]$n) { foreach ($l in $lines) { if ($l.StartsWith($n + ': ')) { return $l.Substring($n.Length + 2) } }; return $null }
Assert-Eq (Head 'X-Api-Version') '1' 'X-Api-Version'
# The canonical chain every breed shares: the SMBIOS uuid first, MachineGuid only when the
# firmware table carries none.
$wantDev = $truthGuid.ToLower(); if ($smb) { $wantDev = $smb }
Assert-Eq (Head 'X-Device-Id') $wantDev 'X-Device-Id is the SMBIOS uuid (MachineGuid as the fallback)'
Assert-Eq (Head 'X-Session-Id') $script:sessionKey 'X-Session-Id'
# header values are HTTP-safe (a character outside 32..126 becomes '?'): a non-ASCII
# computer name or user name - Cyrillic on more than one target - arrives replaced
Assert-Eq (Head 'X-Device-Name') (Http-Safe $env:COMPUTERNAME) 'X-Device-Name is the HTTP-safe computer name'
Assert-Eq (Head 'X-User-Id') (Http-Safe $env:USERNAME) 'X-User-Id is the HTTP-safe user name'
Assert-Eq (Head 'X-Platform') 'Windows' 'X-Platform'
Assert-Eq (Head 'X-Client-Id') '3' 'X-Client-Id is the PowerShell breed'
Assert-Eq (Head 'X-Client-Features') '1f00000000000000' 'X-Client-Features: Shell + FileSystem + Display + 0x0B + 0x0C'
Assert-Eq (Head 'X-Client-Commit') 'deadbee' 'X-Client-Commit carries the stamped revision'
Assert-Eq (Head 'X-OS-Version') ('' + $mo + '.' + $mi + '.' + $bd) 'X-OS-Version is major.minor.build'
Assert-Eq (Head 'X-OS-Build') ('' + $bd) 'X-OS-Build'
$pm = Get-ProcessMachine
Write-Host "     process machine 0x$($pm.ToString('X'))  app $(Head 'X-App-Arch')  device $(Head 'X-Device-Arch')"
if ([IntPtr]::Size -eq 8) {
    Assert-Eq (Head 'X-App-Arch') 'x86_64' 'X-App-Arch of a 64-bit process'
} else {
    Assert-Eq (Head 'X-App-Arch') 'i386' 'X-App-Arch of a 32-bit process'
    Assert-Eq (Head 'X-Device-Arch') 'x86_64' 'X-Device-Arch reports the 64-bit host of a WOW64 process'
}
Assert-Eq (Http-Safe ('ab' + [char]0x00E9 + [char]10 + [char]127 + 'z')) ('ab' + [char]0x00E9 + '??z') 'Http-Safe replaces a control byte and DEL, keeps a non-ASCII char'
Assert-Hex (U8 (Http-Safe ('x' + [char]0x0445 + '32'))) '78d1853332' 'a Cyrillic name reaches the wire as its UTF-8 bytes (d1 85), never as 3f'
Assert-True ($hdr.EndsWith("`r`n") -and -not $hdr.EndsWith("`r`n`r`n")) 'the block has no blank line'
Write-Host 'ALL IDENTITY CHECKS PASSED'
