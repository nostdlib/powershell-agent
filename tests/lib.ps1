# Test loader: dot-sources agent parts into the caller's scope, in order. Parts are
# fragments of Invoke-Agent's body (function definitions + initialization statements);
# at script scope they behave the same - nested functions read the enclosing scope's
# variables dynamically and write through $script:.
$script:PartsDir = Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) 'src/parts'

# Dot-sourcing must happen in the CALLER's scope (a dot-source inside a helper function
# lands in the helper's scope), so tests iterate the paths themselves:
#   foreach ($p in (Get-PartPaths @('10-prelude.ps1', ...))) { . $p }
function Get-PartPaths([string[]]$names) {
    if (-not $names -or $names.Count -eq 0) {
        $names = @()
        foreach ($f in ([IO.File]::GetFiles($script:PartsDir, '*.ps1') | Sort-Object { [IO.Path]::GetFileName($_) })) { $names += (Split-Path -Leaf $f) }
    }
    $paths = @()
    foreach ($n in $names) {
        $path = Join-Path $script:PartsDir $n
        if (-not [IO.File]::Exists($path)) { throw "part not found: $path" }
        $paths += $path
    }
    return $paths
}

# Every part must parse on its own (a fragment is valid PowerShell at script scope).
function Assert-PartsParse([string[]]$names) {
    foreach ($n in $names) {
        $path = Join-Path $script:PartsDir $n
        $tokens = $null; $errs = $null
        [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errs) | Out-Null
        if ($errs -and $errs.Count -gt 0) {
            foreach ($e in $errs) { Write-Host ("PARSE ERROR {0} line {1}: {2}" -f $n, $e.Extent.StartLineNumber, $e.Message) }
            throw "$n does not parse"
        }
    }
}

# The same name hash the kernel uses (h = h*33 + upper(c), seed 77777) - for cross-checks.
function Hash-Str([string]$s) {
    $h = [uint64]77777
    foreach ($ch in $s.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 97 -and $c -le 122) { $c = $c - 32 }
        $h = (($h * [uint64]33) + [uint64]$c) -band [uint64]4294967295
    }
    return [uint32]$h
}

function Assert-True($cond, [string]$what) {
    if (-not $cond) { throw "FAIL: $what" }
    Write-Host "ok   $what"
}

# Starts one of the loopback peers (tests/wspeer.py, tests/hubpeer.py) on a port the
# operating system picks, and waits until it listens. The peer is asked for port 0 and
# reports the port it got in its "<report>.ready" file: a fixed port may be reserved or
# taken on any given machine (CI runners reserve whole ranges), and a peer that dies at
# startup must show WHY - its stderr rides into the failure instead of a bare "not
# listening". Returns @{ proc; port; ready; out; err } - hand it to Stop-LoopbackPeer.
#   Start-LoopbackPeer <peer script> <report file> <the peer's arguments after the port> [<seconds>] [<label>]
function Start-LoopbackPeer([string]$peerScript, [string]$report, [string[]]$afterPort, [int]$waitSec = 20, [string]$label = '') {
    $py = (Get-Command python -ErrorAction Stop).Source
    $info = @{ proc = $null; port = 0; ready = ($report + '.ready'); out = ($report + '.stdout'); err = ($report + '.stderr') }
    $argv = @('-I', ('"' + $peerScript + '"'), '0')
    foreach ($a in $afterPort) { $argv += ('"' + $a + '"') }
    $info.proc = Start-Process -FilePath $py -ArgumentList $argv -PassThru -NoNewWindow -RedirectStandardOutput $info.out -RedirectStandardError $info.err
    $null = $info.proc.Handle      # Windows PowerShell 5.1 reports no exit code unless the handle is taken while the process lives
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $port = ''
    while ($sw.Elapsed.TotalSeconds -lt $waitSec) {
        if ([IO.File]::Exists($info.ready)) {
            $text = ''
            try { $text = ([IO.File]::ReadAllText($info.ready)).Trim() } catch { $text = '' }
            if ($text -match '^\d+$') { $port = $text; break }
        }
        if ($info.proc.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($port -ne '') {
        $info.port = [int]$port
        return $info
    }
    $why = ''
    if ([IO.File]::Exists($info.err)) { try { $why = ([IO.File]::ReadAllText($info.err)).Trim() } catch { $why = '' } }
    $state = "no ready file after $waitSec s"
    if ($info.proc.HasExited) { $state = 'it exited at once with code ' + $info.proc.ExitCode }
    Stop-LoopbackPeer $info
    throw ("FAIL: {0}the loopback peer {1} is not listening - {2}{3}" -f $label, (Split-Path -Leaf $peerScript), $state, $(if ($why) { ': ' + $why } else { '' }))
}

# Ends a peer Start-LoopbackPeer started (if it still runs) and removes its scratch files -
# the report itself stays for the caller to read.
function Stop-LoopbackPeer($peer) {
    if (-not $peer) { return }
    try {
        if ($peer.proc -and -not $peer.proc.HasExited) { $peer.proc.Kill(); $null = $peer.proc.WaitForExit(5000) }
    } catch { }
    # the redirected streams are copied to the files asynchronously: a file can still be
    # held for a moment after the process is gone, so each removal is retried briefly
    for ($i = 0; $i -lt 10; $i++) {
        $left = @($peer.ready, $peer.out, $peer.err | Where-Object { $_ -and [IO.File]::Exists($_) })
        if ($left.Count -eq 0) { break }
        foreach ($f in $left) { Remove-Item $f -ErrorAction SilentlyContinue }
        if ($left.Count -gt 0) { Start-Sleep -Milliseconds 100 }
    }
}
