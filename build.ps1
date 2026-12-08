# build.ps1 - assembles the agent and splits it into the two flavors.
#
# The source is layered: src/header.ps1 (the file comment and `function Invoke-Agent {`),
# then every src/parts/*.ps1 in file-name order - each a fragment of the function's body -
# then the closing brace. Nothing is compiled: the fragments are concatenated verbatim, so
# a part is valid PowerShell at script scope on its own (that is what the tests rely on).
#
# The flavor split is the "#if DEBUG" analog (PowerShell has no preprocessor, so the
# marker is a LINE TAG). Source lines ending in a #dbg comment exist ONLY in the debug
# build:
#   dist/powershell-agent.ps1        release - every tagged line REMOVED (zero diagnostics)
#   dist-debug/powershell-agent.ps1  debug   - tagged lines kept, the tag suffix dropped
# The tag is the flavor: CI publishes dist/ to the rolling 'release' tag and dist-debug/
# to the rolling 'debug' tag (same asset filename - the tag, not the filename, carries the
# flavor). Gates (the build FAILS, not warns): both flavors keep the fetch-contract
# needle and parse clean; the release flavor carries none of the debug surface and no
# leftover tag suffix.
#
#   ./build.ps1 [-Commit <revision>]     -Commit stamps X-Client-Commit (the short hash)

param(
    [string]$Commit = ''
)

$ErrorActionPreference = 'Stop'
$srcDir = Join-Path $PSScriptRoot 'src'
$partsDir = Join-Path $srcDir 'parts'

# ── assemble ────────────────────────────────────────────────────────
$lines = New-Object 'System.Collections.Generic.List[string]'
foreach ($l in [IO.File]::ReadAllLines((Join-Path $srcDir 'header.ps1'))) { $lines.Add($l) }
$parts = @([IO.Directory]::GetFiles($partsDir, '*.ps1') | Sort-Object { [IO.Path]::GetFileName($_) })
if ($parts.Count -lt 10) { throw "src/parts holds only $($parts.Count) parts - the layered source is incomplete" }
foreach ($part in $parts) {
    $lines.Add('')
    foreach ($l in [IO.File]::ReadAllLines($part)) { $lines.Add($l) }
}
$lines.Add('}')
$stamp = ''
if ($Commit -eq '' -and (Test-Path (Join-Path $PSScriptRoot '.git'))) {
    try { $stamp = ('' + (& git -C $PSScriptRoot rev-parse --short HEAD 2>$null)).Trim() } catch { $stamp = '' }
} else { $stamp = $Commit }
$stamped = 0
if ($stamp -ne '') {
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -ceq "    `$agentCommit = ''") { $lines[$i] = "    `$agentCommit = '" + $stamp + "'"; $stamped++ }
    }
}
if ($stamped -ne 1) { throw "the commit stamp slot (`$agentCommit = '') was found $stamped times - expected exactly one in the prelude" }

# ── the flavor split ────────────────────────────────────────────────
$release = New-Object 'System.Collections.Generic.List[string]'
$debug = New-Object 'System.Collections.Generic.List[string]'
$tagged = 0
foreach ($line in $lines) {
    # The tag is ' #dbg' at end-of-line (trailing whitespace allowed). A tag ANYWHERE
    # else - mid-line, misspelled, text after it - is NOT a tag: the line stays in the
    # release flavor and the release gate below fails the build loudly instead of a
    # silent diagnostic leak.
    if ($line -match '^(.*?)\s#dbg\s*$') { $debug.Add($Matches[1]); $tagged++ }
    else { $release.Add($line); $debug.Add($line) }
}
$releaseText = ($release -join "`r`n") + "`r`n"
$debugText = ($debug -join "`r`n") + "`r`n"

# ── gates ───────────────────────────────────────────────────────────
# Both flavors ship through AgentBinaryService.LooksLikePowerShellAgent - keep the needle.
foreach ($t in @('release', 'debug')) {
    $text = ''
    if ($t -eq 'release') { $text = $releaseText } else { $text = $debugText }
    if ([regex]::Matches($text, 'function Invoke-Agent').Count -ne 1) { throw "$t flavor must carry exactly one 'function Invoke-Agent' (the fetch-contract needle AND the one-symbol contract)" }
    if ($text.Length -le 200) { throw "$t flavor too short ($($text.Length) chars)" }
    if (-not $text.Contains("ReadEnv 'W_URL'")) { throw "$t flavor lost its one input (ReadEnv 'W_URL')" }
    if (-not $text.Contains("'X-Client-Features: 1b00000000000000'")) { throw "$t flavor lost its capability mask (Shell + FileSystem + 0x0B + 0x0C)" }
    $errs = $null
    [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errs) | Out-Null
    if ($errs -and $errs.Count -gt 0) {
        $errs | ForEach-Object { Write-Host ("$t PARSE ERROR line {0}: {1}" -f $_.Extent.StartLineNumber, $_.Message) }
        throw "$t flavor does not parse"
    }
}
# Release carries ZERO debug surface, and none of the surfaces the standalone agent exists
# to drop. The checks run over the CODE: comments are stripped first (a comment may name
# what the code must never call).
$releaseCode = New-Object 'System.Text.StringBuilder'
foreach ($l in $release) { $null = $releaseCode.Append(($l -replace '#.*$', '') + "`n") }
$releaseCode = $releaseCode.ToString()
foreach ($t in @('WScript.Shell', 'Popup', 'ps-agent dbg', 'System.Console')) {
    if ($releaseCode.Contains($t)) { throw "release flavor carries debug surface: '$t'" }
}
if ($releaseText -match '(?m)^.*\s#dbg\s*$') { throw 'release flavor carries a leftover #dbg-tagged line' }
if ($releaseCode -cmatch '(?<![.\w-])Dbg\s') { throw "release flavor references the debug popup helper (an un-tagged call slipped the marker?)" }
if ($releaseCode -cmatch '(?m)^\s*Con\s') { throw "release flavor references the debug console writer (an un-tagged call slipped the marker?)" }
# The agent is WebSocket-only and has no log ship: the beacon era's tokens must not return,
# and nothing may compile or import native code (the delegates are emitted at runtime).
foreach ($t in @("'H_URL'", 'X-Log-Only', 'HttpWebRequest', 'WinHttpRequest', 'Get-WmiObject', '[wmiclass]', 'Add-Type', 'DllImport', 'Write-Host', 'Write-Output', 'Write-Error')) {
    if ($releaseCode.Contains($t)) { throw "release flavor carries a surface the standalone agent must not have: '$t'" }
}

# ── write ───────────────────────────────────────────────────────────
$dist = Join-Path $PSScriptRoot 'dist'
$distDebug = Join-Path $PSScriptRoot 'dist-debug'
New-Item -ItemType Directory -Force $dist | Out-Null
New-Item -ItemType Directory -Force $distDebug | Out-Null
[IO.File]::WriteAllText((Join-Path $dist 'powershell-agent.ps1'), $releaseText)
[IO.File]::WriteAllText((Join-Path $distDebug 'powershell-agent.ps1'), $debugText)
Write-Host ("OK  release {0} parts -> dist/powershell-agent.ps1 ({1} lines, commit {2})" -f $parts.Count, $release.Count, $stamp)
Write-Host ("OK  debug   {0} parts -> dist-debug/powershell-agent.ps1 ({1} lines, {2} tagged lines)" -f $parts.Count, $debug.Count, $tagged)
