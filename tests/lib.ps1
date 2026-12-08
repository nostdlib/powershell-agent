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
