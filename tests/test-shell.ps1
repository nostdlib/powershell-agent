# Shell probe: cmd.exe on native pipes - spawn, transcode, drain, teardown - against the
# process's own report of itself (the truth source lives in the TEST only).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-shell.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1', '22-structs.ps1', '30-crypto.ps1', '50-identity.ps1', '70-shell.ps1')
Assert-PartsParse $names
foreach ($p in (Get-PartPaths $names)) { . $p }

function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }
function Assert-Like([string]$a, [string]$pattern, [string]$what) { if ($a -notlike $pattern) { throw "FAIL: $what`n  got: $a" }; Write-Host "ok   $what" }
function U32([byte[]]$r, [int]$o) { return [BitConverter]::ToUInt32($r, $o) }
# the wire frames the panel builds (AgentWire.BuildOpenShell / WriteShell / ReadShell / CloseShell)
function WriteFrame([uint64]$id, [string]$text) { return ,([byte[]]([BitConverter]::GetBytes([uint64]$id) + (New-Object 'Text.UTF8Encoding' $false).GetBytes($text + [char]0))) }
function IdFrame([uint64]$id) { return ,([byte[]]([BitConverter]::GetBytes([uint64]$id))) }
# WriteShell as the panel sends it: [id u64][UTF-8 text + NUL]; the agent gets the text.
function Send([uint64]$id, [string]$text) {
    $f = WriteFrame $id $text
    return (Shell-Write $id $f 8 ($f.Length - 8))
}
function ReadText([byte[]]$r) { return (New-Object 'Text.UTF8Encoding' $false).GetString($r, 4, ($r.Length - 4)) }
# poll until $text shows up in the shell's output (the panel polls the same way)
function ReadUntil([uint64]$id, [string]$pattern, [int]$maxMs) {
    $all = ''
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $maxMs) {
        $r = Shell-Read $id
        if ((U32 $r 0) -ne 0) { return @($all, $false) }
        $all += (ReadText $r)
        if ($all -like $pattern) { return @($all, $true) }
        Start-Sleep -Milliseconds 100
    }
    return @($all, $false)
}
# test-side window census: every VISIBLE top-level window owned by the processes, as
# "class:title". A console program owns its window through conhost, so the census looks at
# the processes AND their conhost children.
Add-Type -Namespace Win32 -Name W -MemberDefinition @'
public delegate bool EnumProc(IntPtr h, IntPtr l);
[DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, System.Text.StringBuilder sb, int n);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder sb, int n);
'@
function VisibleWindowsOf([int[]]$pids) {
    $found = New-Object 'System.Collections.ArrayList'
    $cb = [Win32.W+EnumProc] { param($h, $l)
        $p = [uint32]0
        $null = [Win32.W]::GetWindowThreadProcessId($h, [ref]$p)
        if ([Win32.W]::IsWindowVisible($h) -and ($pids -contains [int]$p)) {
            $c = New-Object 'System.Text.StringBuilder' 256
            $t = New-Object 'System.Text.StringBuilder' 256
            $null = [Win32.W]::GetClassName($h, $c, 256)
            $null = [Win32.W]::GetWindowText($h, $t, 256)
            $null = $found.Add(($c.ToString() + ':' + $t.ToString()))
        }
        return $true }
    $null = [Win32.W]::EnumWindows($cb, [IntPtr]::Zero)
    return ($found -join '; ')
}
# the window classes a console shows up in (the console host's, a pseudo-console's)
function ConsoleWindows([string]$census) {
    $n = 0
    foreach ($c in @($census -split '; ')) { if ($c -like 'ConsoleWindowClass:*' -or $c -like 'PseudoConsoleWindow:*') { $n++ } }
    return $n
}

Assert-True (Init-Ntdll) 'Init-Ntdll'
Init-Ntbind

# ── an id that was never opened ──
$r = Shell-Read 7
Assert-Eq (U32 $r 0) 1 'ReadShell on a closed id: status 1 (the panel reopens on this)'
$r = Shell-Write 7 (New-Object 'byte[]' 3) 0 0
Assert-Eq (U32 $r 0) 1 'WriteShell on a closed id: status 1'
$r = Shell-Close 7
Assert-Eq (U32 $r 0) 0 'CloseShell on a closed id: status 0'

# ── open ──
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Shell-Open
$tOpen = $sw.ElapsedMilliseconds
Assert-Eq (U32 $r 0) 0 "OpenShell: status 0 ($tOpen ms)"
try {
$id = [BitConverter]::ToUInt64($r, 4)
Write-Host "     shell id $id"
$sh = $script:shells[[int]$id]
$buf = New-Object 'byte[]' (6 * $ptrSize)
$null = Nc $K.qip @([IntPtr]$sh.proc, [int]0, [byte[]]$buf, [uint32](6 * $ptrSize), [IntPtr]::Zero)
$pid2 = [int](RdPtr $buf (Off-Peb 32 16)).ToInt64()
$wow = New-Object 'byte[]' $ptrSize
$null = Nc $K.qip @([IntPtr]$sh.proc, [int]26, [byte[]]$wow, [uint32]$ptrSize, [IntPtr]::Zero)
$isWow = (RdPtr $wow 0) -ne [IntPtr]::Zero
$procInfo = Get-Process -Id $pid2 -ErrorAction Stop
$bits = 32
if ($is64) { $bits = 64 }
$parentPid = [int](Get-CimInstance Win32_Process -Filter ('ProcessId=' + $pid2)).ParentProcessId
Write-Host "     cmd.exe pid $pid2 ($($procInfo.ProcessName)), WOW64: $isWow, parent $parentPid (this test: $PID), started by a $bits-bit agent"
Assert-Eq $procInfo.ProcessName 'cmd' 'the shell process is cmd.exe'
Assert-Eq $parentPid $PID 'it was started by this process'
if ($is64) { Assert-Eq $isWow $false 'a 64-bit agent starts the native cmd.exe' }
else { Write-Host "     (a 32-bit agent starts a WOW64 cmd.exe: $isWow)" }

# ── the shell answers ──
# A console cmd.exe on a hidden console (PIA's CREATE_NO_WINDOW shape) prints its banner,
# shows the prompt, echoes the typed command and then its output.
$null = Send $id "echo hello-from-cmd`r`n"
$res = ReadUntil $id '*echo hello-from-cmd*hello-from-cmd*' 15000
$norm = ($res[0] -replace "`r`n", "`n")
Write-Host ('     first output: ' + (($norm.Trim() -replace "`n", ' | ')))
Assert-Eq $res[1] $true 'the banner, the prompt, the echoed command and its output come back'
Assert-Eq ([regex]::IsMatch($norm, 'Microsoft Windows \[Version \d+')) $true 'the console banner is printed'
Assert-Eq ($norm -like '*Not enough memory*') $false 'no console error line before the first prompt'
Assert-Like $norm '*>echo hello-from-cmd*hello-from-cmd*' 'the prompt precedes the echoed command, the output follows'
$null = Send $id "set /a 6*7`r`n"
$res = ReadUntil $id '*42*' 15000
Assert-Eq $res[1] $true 'a command runs and its output is read'
$r = Shell-Read $id
Assert-Eq ((U32 $r 0).ToString() + '/' + $r.Length) '0/4' 'an idle shell reads as an empty success (nothing pending)'

# ── environment inherited, identity of the child ──
$null = Send $id "echo PWD=%CD% SRC=%PROCESSOR_ARCHITECTURE%`r`n"
$res = ReadUntil $id '*SRC=*' 15000
Write-Host "     child says: $($res[0].Trim())"
Assert-Like $res[0] "*SRC=$env:PROCESSOR_ARCHITECTURE*" 'the child inherits the process environment'
Assert-Like $res[0] "*PWD=$(($PWD.Path -replace '\[','`[' -replace '\]','`]'))*" 'the working directory is inherited'

# ── a non-ASCII round trip through the console code page ──
$oem = Get-OemEncoding
Write-Host "     console code page $($oem.CodePage): $($oem.EncodingName)"
$ch = [string][char]0x00E9
if (-not ($oem.GetBytes($ch) -join ',').StartsWith('63')) {
    $null = Send $id "echo e$ch`r`n"
    $res = ReadUntil $id "*echo e$ch*e$ch*" 15000
    Assert-Eq $res[1] $true "a character of the console code page round-trips (U+00E9)`n  got: $($res[0].Trim())"
} else { Write-Host '     (U+00E9 is not in this console code page - round trip skipped)' }

# ── many lines, read in pieces (the decoder keeps split characters) ──
$null = Send $id "for /L %i in (1,1,300) do @echo line-%i`r`n"
$res = ReadUntil $id "*line-300*" 60000
Assert-Eq $res[1] $true '300 lines of output arrive'
Assert-Eq ([regex]::Matches($res[0], 'line-\d+').Count) 300 'each line exactly once'

# ── several shells at once, closed in any order ──
$r = Shell-Open
$id2 = [BitConverter]::ToUInt64($r, 4)
$r = Shell-Open
$id3 = [BitConverter]::ToUInt64($r, 4)
Assert-Eq (($id2 -ne $id) -and ($id3 -ne $id) -and ($id3 -ne $id2)) $true 'OpenShell hands out distinct ids'
$r = Shell-Close $id2
Assert-Eq (U32 $r 0) 0 'CloseShell: status 0'
Assert-Eq $script:shells.ContainsKey([int]$id2) $false 'the closed slot is free again'
$r = Send $id2 "echo x`r`n"
Assert-Eq (U32 $r 0) 1 'the closed id answers status 1'
$null = Send $id3 "echo three`r`n"
$res = ReadUntil $id3 '*three*' 15000
Assert-Eq $res[1] $true 'another shell keeps working while a sibling was closed'
$r = Shell-Close $id3
Assert-Eq (U32 $r 0) 0 'CloseShell (second): status 0'

# ── no window on the desktop ──
Start-Sleep -Milliseconds 400
$family = @($pid2) + @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$pid2" | ForEach-Object { [int]$_.ProcessId })
$census = VisibleWindowsOf $family
Write-Host "     visible top-level windows of the shell and its conhost: [$census]"
Assert-Eq (ConsoleWindows $census) 0 'the shell has no console window (a console without a window)'
Assert-Eq ($census -like '*PseudoConsoleWindow*') $false 'no pseudo-console window either'
# a child console program spawned from the shell must not pop one either
$null = Send $id "start /b cmd /c echo grandchild-said-hi`r`n"
$res = ReadUntil $id '*echo grandchild-said-hi*grandchild-said-hi*' 20000
Assert-Eq $res[1] $true "a grandchild started by the shell writes into the same pipe`n  got: $(($res[0].Trim() -replace "`r`n", ' | '))"
$kids = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$pid2" | ForEach-Object { [int]$_.ProcessId })
$census = VisibleWindowsOf (@($pid2) + $kids)
Write-Host "     after the grandchild: [$census]"
Assert-Eq (ConsoleWindows $census) 0 'neither has a grandchild'

# ── the shell dies on its own: exit ──
$null = Send $id "exit`r`n"
$sw = [Diagnostics.Stopwatch]::StartNew()
$dead = $false
while ($sw.ElapsedMilliseconds -lt 15000) {
    $r = Shell-Read $id
    if ((U32 $r 0) -ne 0) { $dead = $true; break }
    Start-Sleep -Milliseconds 100
}
Assert-Eq $dead $true 'after `exit` the shell reads as dead (status 1)'
Assert-Eq $script:shells.ContainsKey([int]$id) $false 'a dead shell frees its slot'
$gone = (Get-Process -Id $pid2 -ErrorAction SilentlyContinue) -eq $null
Assert-Eq $gone $true 'cmd.exe has actually exited'

# ── CloseShell terminates a live shell ──
$r = Shell-Open
$id4 = [BitConverter]::ToUInt64($r, 4)
$sh = $script:shells[[int]$id4]
$null = Nc $K.qip @([IntPtr]$sh.proc, [int]0, [byte[]]$buf, [uint32](6 * $ptrSize), [IntPtr]::Zero)
$pid4 = [int](RdPtr $buf (Off-Peb 32 16)).ToInt64()
$r = Shell-Close $id4
Assert-Eq (U32 $r 0) 0 'CloseShell on a live shell: status 0'
Start-Sleep -Milliseconds 300
Assert-Eq ((Get-Process -Id $pid4 -ErrorAction SilentlyContinue) -eq $null) $true 'the live shell was terminated'
Assert-Eq $script:shells.Count 0 'no slot is left behind'

# ── a reopened shell is a fresh cmd.exe (the panel's stale-shell recovery) ──
$r = Shell-Open
$id5 = [BitConverter]::ToUInt64($r, 4)
Assert-Eq $id5 $id "the freed lowest id is reused ($id5)"
$null = Send $id5 "echo fresh`r`n"
$res = ReadUntil $id5 '*fresh*' 15000
Assert-Eq $res[1] $true 'the reopened shell works'
Shell-CloseAll
Assert-Eq $script:shells.Count 0 'Shell-CloseAll leaves nothing'
} finally { Shell-CloseAll }
Write-Host 'ALL SHELL CHECKS PASSED'
