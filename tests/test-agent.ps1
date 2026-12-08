# End to end: the BUILT agent as a real Windows PowerShell process, against a loopback
# stand-in for the panel's agent hub (tests/hubpeer.py) over plain ws://.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-agent.ps1 [-X86] [-SkipBuild]
# The release flavor runs (the debug flavor blocks on its popups). Scenarios:
#   commands  the command battery, then two server-side closes: one re-dial, then the
#             agent ends on its own with the one output line 'result: fail'
#   exit      an Exit command: acknowledged, then the process ends (no output at all)
#   refuse    the upgrade answered with a 404: the agent gives up at once ('result: fail')
#   -Master <path>  run another agent text instead of dist/powershell-agent.ps1 (a file that
#                   already holds `function Invoke-Agent { ... }`) - the way to prove an
#                   OBFUSCATED build (the C2 panel's shipped form) still behaves
param([switch]$X86, [switch]$SkipBuild, [string]$Master = '')
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$repo = Split-Path -Parent $PSScriptRoot
if ($Master -eq '' -and -not $SkipBuild) { $null = & (Join-Path $repo 'build.ps1') }
$psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ($X86) { $psExe = Join-Path $env:WINDIR 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe' }
$py = (Get-Command python -ErrorAction Stop).Source
$work = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-agent-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Force $work

function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }
function Assert-True($cond, [string]$what) { if (-not $cond) { throw "FAIL: $what" }; Write-Host "ok   $what" }

# The master the way the panel's generator emits it: the agent text, then the call. An
# obfuscated text has renamed its entry function, so the call names whatever top-level
# function the text defines.
$agentText = Join-Path $repo 'dist/powershell-agent.ps1'
if ($Master -ne '') { $agentText = $Master }
$master = Join-Path $work 'master.ps1'
$agentSource = [IO.File]::ReadAllText($agentText)
$entry = 'Invoke-Agent'
$m = [regex]::Match($agentSource, '(?m)^function\s+([\w-]+)\s*\{')
if ($m.Success) { $entry = $m.Groups[1].Value }
if ($entry -notmatch '^[\w-]+$') { throw "the agent text's entry function name is not a plain name: '$entry'" }
$text = $agentSource + "`r`n" + ('Write-Output ("result: " + (' + $entry + '))') + "`r`n"
[IO.File]::WriteAllText($master, $text, (New-Object 'Text.UTF8Encoding' $true))
Assert-True ($text.Length -gt 100000) ('the master carries the agent (' + [Math]::Round($text.Length / 1024) + ' KiB)')
# the master must parse before anything runs (an obfuscated build that does not is a dead payload)
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseFile($master, [ref]$null, [ref]$parseErrors) | Out-Null
if ($parseErrors -and $parseErrors.Count -gt 0) {
    $parseErrors | Select-Object -First 5 | ForEach-Object { Write-Host ("PARSE ERROR line {0}: {1}" -f $_.Extent.StartLineNumber, $_.Message) }
    throw "FAIL: the master does not parse ($($parseErrors.Count) errors)"
}
Write-Host 'ok   the master parses'

function Run-Scenario([string]$scenario) {
    $port = 47300 + (Get-Random -Maximum 400)
    $wd = Join-Path $work $scenario
    $null = New-Item -ItemType Directory -Force $wd
    $report = Join-Path $wd 'report.json'
    $hub = Start-Process -FilePath $py -ArgumentList @('-I', ('"' + (Join-Path $PSScriptRoot 'hubpeer.py') + '"'), $port, ('"' + (Join-Path $wd 'files') + '"'), $scenario, ('"' + $report + '"')) -PassThru -WindowStyle Hidden
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not ([IO.File]::Exists($report + '.ready')) -and $sw.ElapsedMilliseconds -lt 30000) { Start-Sleep -Milliseconds 100 }
    Assert-True ([IO.File]::Exists($report + '.ready')) "[$scenario] the hub peer is listening"
    $env:W_URL = "ws://127.0.0.1:$port/"
    $out = ''
    $code = -1
    $ErrorActionPreference = 'Continue'
    try {
        # 32-bit Windows PowerShell now and then fails to start ("error while creating
        # the pipeline"): an empty output with a non-zero code is retried
        for ($try = 0; $try -lt 3; $try++) {
            $out = (& $psExe -NoProfile -ExecutionPolicy Bypass -File $master 2>&1 | Out-String)
            $code = $LASTEXITCODE
            if ($out.Length -gt 0 -or $code -eq 0) { break }
        }
    } finally {
        Remove-Item Env:W_URL -ErrorAction SilentlyContinue
        $ErrorActionPreference = 'Stop'
    }
    if (-not $hub.WaitForExit(150000)) { $hub.Kill() }
    Assert-True ([IO.File]::Exists($report)) "[$scenario] the hub peer wrote its report"
    $rep = [IO.File]::ReadAllText($report) | ConvertFrom-Json
    foreach ($l in $rep.log) { Write-Host "       $l" }
    $errs = (@($rep.errors) -join '; ')
    Write-Host "       hub: $($rep.connections) connection(s), first after $($rep.seconds_to_connect) s$(", re-dial after " + $rep.redial_after_s + " s")"
    Assert-Eq $errs '' "[$scenario] the hub saw what it expected"
    return @{ out = $out.Trim(); code = $code; rep = $rep }
}

try {
    $r = Run-Scenario 'commands'
    Assert-Eq $r.rep.connections 2 "[commands] exactly one re-dial after the server closed the socket"
    Assert-Eq $r.out 'result: fail' "[commands] the agent ends with its one output line (exit code $($r.code))"
    $r = Run-Scenario 'exit'
    Assert-Eq $r.out '' "[exit] the process ended inside the agent - no output line (exit code $($r.code))"
    Assert-Eq $r.code 0 '[exit] exit code 0'
    $r = Run-Scenario 'refuse'
    Assert-Eq $r.rep.connections 1 '[refuse] a refused first dial is final: no second dial'
    Assert-Eq $r.out 'result: fail' "[refuse] the agent ends with 'result: fail'"
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host 'ALL AGENT CHECKS PASSED'
