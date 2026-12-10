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
# leftover tag suffix; every function a flavor defines is called inside it (the entry
# excepted); and a #dbg line outside the debug voices' own part carries nothing but those
# voices - the tag is debug-only BY THE LINE, so live code sharing it would leave the
# release without a word.
#
#   ./build.ps1 [-Commit <revision>]     -Commit stamps X-Client-Commit (the short hash)

param(
    [string]$Commit = ''
)

$ErrorActionPreference = 'Stop'
$srcDir = Join-Path $PSScriptRoot 'src'
$partsDir = Join-Path $srcDir 'parts'

# The one function no line of the agent calls: the host master does.
$entryFunction = 'Invoke-Agent'
# The part that holds the debug voices' own bodies: every line of it is debug-only, and its
# lines call the agent's real functions by design.
$debugVoicesPart = '12-debug.ps1'

# ── flavor gates ────────────────────────────────────────────────────
# A #dbg line is dropped from the release flavor whole. Outside the debug voices' own part a
# tagged line may therefore hold nothing but those voices: a comment, or statements that
# call Dbg / Con and do nothing else. Returns the offending items, or an empty list.
function Get-TaggedLineLiveCode([string]$body) {
    if ($body -match '^\s*(#|$)') { return @() }
    $tokens = $null; $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($body, [ref]$tokens, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) { return @('a line that does not stand on its own (it only parses together with lines around it)') }
    $bad = New-Object 'System.Collections.Generic.List[string]'
    Add-NonVoiceStatements $ast.EndBlock.Statements $bad
    return $bad.ToArray()
}

# Every statement of the given block must be one bare call of a debug voice; an `if` may wrap
# it (its own blocks are checked the same way). What a voice call computes as its arguments is
# its own - the walk never enters a command's arguments. An assignment, a second command in
# the pipeline, a try/catch, a return, a bare expression: any other statement is live code.
# Offenders are appended to $bad.
function Add-NonVoiceStatements($statements, $bad) {
    if (-not $statements) { return }
    foreach ($s in $statements) {
        if ($s -is [System.Management.Automation.Language.IfStatementAst]) {
            foreach ($clause in $s.Clauses) { Add-NonVoiceStatements $clause.Item2.Statements $bad }
            if ($s.ElseClause -and $s.ElseClause.Statements.Count -eq 1 -and $s.ElseClause.Statements[0] -is [System.Management.Automation.Language.IfStatementAst]) {
                Add-NonVoiceStatements $s.ElseClause.Statements $bad
            } elseif ($s.ElseClause) { Add-NonVoiceStatements $s.ElseClause.Statements $bad }
            continue
        }
        $c = $s -as [System.Management.Automation.Language.CommandAst]
        if (-not $c) {
            $pipe = $s -as [System.Management.Automation.Language.PipelineAst]
            if ($pipe -and $pipe.PipelineElements.Count -eq 1) { $c = $pipe.PipelineElements[0] -as [System.Management.Automation.Language.CommandAst] }
        }
        if ($c) {
            $n = $c.GetCommandName()
            if ($n -ieq 'Dbg' -or $n -ieq 'Con') { continue }
            $bad.Add($n)
        } else {
            $first = @($s.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true))
            if ($first.Count -gt 0 -and $first[0].GetCommandName()) { $bad.Add($first[0].GetCommandName()) }
            else { $bad.Add('a ' + $s.GetType().Name) }
        }
    }
}

# The functions a text DEFINES but never CALLS (command invocations by name).
function Get-UnreferencedFunctions([string]$text) {
    $tokens = $null; $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
    $calls = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $n = $c.GetCommandName()
        if ($n) { $null = $calls.Add($n) }
    }
    $dead = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        if ($f.Name -ne $entryFunction -and -not $calls.Contains($f.Name)) { $dead.Add($f.Name) }
    }
    return $dead.ToArray()
}

# ── assemble ────────────────────────────────────────────────────────
$lines = New-Object 'System.Collections.Generic.List[string]'
$where = New-Object 'System.Collections.Generic.List[string]'
foreach ($l in [IO.File]::ReadAllLines((Join-Path $srcDir 'header.ps1'))) { $lines.Add($l); $where.Add('header.ps1') }
$parts = @([IO.Directory]::GetFiles($partsDir, '*.ps1') | Sort-Object { [IO.Path]::GetFileName($_) })
if ($parts.Count -lt 10) { throw "src/parts holds only $($parts.Count) parts - the layered source is incomplete" }
foreach ($part in $parts) {
    $lines.Add(''); $where.Add((Split-Path -Leaf $part))
    $n = 0
    foreach ($l in [IO.File]::ReadAllLines($part)) { $n++; $lines.Add($l); $where.Add(((Split-Path -Leaf $part)) + ':' + $n) }
}
$lines.Add('}'); $where.Add('build')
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
for ($i = 0; $i -lt $lines.Count; $i++) {
    $line = $lines[$i]
    # The tag is ' #dbg' at end-of-line (trailing whitespace allowed). A tag ANYWHERE
    # else - mid-line, misspelled, text after it - is NOT a tag: the line stays in the
    # release flavor and the release gate below fails the build loudly instead of a
    # silent diagnostic leak.
    if ($line -match '^(.*?)\s#dbg\s*$') {
        $body = $Matches[1]
        $debug.Add($body); $tagged++
        # The tag drops the WHOLE line from the release, so outside the debug voices' own
        # part a tagged line may hold nothing but those voices.
        if ($where[$i] -notlike ($debugVoicesPart + ':*')) {
            $live = @(Get-TaggedLineLiveCode $body)
            if ($live.Count -gt 0) {
                throw ("a #dbg line carries live code - the release flavor would silently lose it ($($where[$i])): " + ($live -join ', ') + ' :: ' + $body.Trim())
            }
        }
    }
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
# Every function a flavor defines is called inside it. A function with no call site is dead
# weight - or, when the debug flavor does call it, live code that a #dbg line took away from
# the release. The gate reads the parsed text, so a function named only in a comment or a
# string is not called.
$deadRelease = @(Get-UnreferencedFunctions $releaseText)
$deadDebug = @(Get-UnreferencedFunctions $debugText)
$uncalled = New-Object 'System.Collections.Generic.List[string]'
foreach ($n in $deadRelease) {
    if ($deadDebug -notcontains $n) { $uncalled.Add("release flavor: '$n' is never called there, the debug flavor calls it - a #dbg line holds its call") }
    else { $uncalled.Add("both flavors: '$n' is defined and never called") }
}
foreach ($n in $deadDebug) {
    if ($deadRelease -notcontains $n) { $uncalled.Add("debug flavor: '$n' is defined and never called") }
}
if ($uncalled.Count -gt 0) { throw ("a flavor defines functions nothing calls:`n  " + ($uncalled -join "`n  ")) }

# ── write ───────────────────────────────────────────────────────────
$dist = Join-Path $PSScriptRoot 'dist'
$distDebug = Join-Path $PSScriptRoot 'dist-debug'
New-Item -ItemType Directory -Force $dist | Out-Null
New-Item -ItemType Directory -Force $distDebug | Out-Null
[IO.File]::WriteAllText((Join-Path $dist 'powershell-agent.ps1'), $releaseText)
[IO.File]::WriteAllText((Join-Path $distDebug 'powershell-agent.ps1'), $debugText)
Write-Host ("OK  release {0} parts -> dist/powershell-agent.ps1 ({1} lines, commit {2})" -f $parts.Count, $release.Count, $stamp)
Write-Host ("OK  debug   {0} parts -> dist-debug/powershell-agent.ps1 ({1} lines, {2} tagged lines)" -f $parts.Count, $debug.Count, $tagged)
