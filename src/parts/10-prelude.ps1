# ── 10-prelude.ps1 ─ the reflection layer ────────────────────────────────────────
# Every .NET surface - type names AND member names - travels as string literals (the
# obfuscator's string pass encodes them). One top-level symbol owns all of this
# (Invoke-Agent); these functions read the enclosing scope's constants through dynamic
# scoping and write shared state through $script: prefixes.
#
# Rules the bindings rest on (Windows PowerShell 2.0 / .NET 2.0 and 5.1 / .NET 4.8):
#   • InvokeMember flags MUST name Static or Instance explicitly - plain 'Public' misses
#     static methods ("method not found").
#   • Type.GetType only searches mscorlib + the calling assembly: System.dll types resolve
#     through a WebClient-anchored Assembly object, mscorlib types through ''.GetType().
#   • The default binder refuses string->enum: enum values come from the enum's own fields.
#   • Helpers return comma-wrapped (so byte[] survives the pipeline): unwrap @(…)[0] and
#     CAST at every re-bind - the CLR2 binder refuses a PSObject-wrapped argument.
#   • Every statement-level helper call whose result is unused is $null =-captured.
#   • ',' binds LOOSER than arithmetic: never put a binary operator inside a comma-list
#     element - hoist it into a variable or parenthesize it.
#   • PS 2.0 has no -shl/-shr; shifts are arithmetic (ShL/ShR/RotL in the math layer).
#   • Hex literals >= 0x80000000 are negative Int32 bit patterns: constants that must be
#     unsigned are built by cast or [Convert], never from a bare hex literal.

    # mscorlib types via the String Type's assembly; System.dll types via a WebClient anchor.
    function ResolveM($n) { return ''.GetType().Assembly.GetType([string]$n) }
    $sysAsm = (New-Object 'Net.WebClient').GetType().Assembly
    function ResolveS($n) { return $sysAsm.GetType([string]$n) }
    # Static vs instance members get separate helpers (flags must say which); args travel in
    # @() - every non-primitive argument is CAST at the call site so no PSObject wrapper
    # reaches the binder. Results return comma-wrapped.
    function CallStatic($t, $n, $a) { return ,($t.InvokeMember([string]$n, 'InvokeMethod,Public,Static', $null, $null, $a)) }
    function CallInst($o, $n, $a) { return ,($o.GetType().InvokeMember([string]$n, 'InvokeMethod,Public,Instance', $null, $o, $a)) }
    function GetProp($o, $n) { return ,($o.GetType().InvokeMember([string]$n, 'GetProperty,Public,Instance', $null, $o, $null)) }
    function SetProp($o, $n, $v) { $null = $o.GetType().InvokeMember([string]$n, 'SetProperty,Public,Instance', $null, $o, @($v)) }
    function GetPropS($t, $n) { return ,($t.InvokeMember([string]$n, 'GetProperty,Public,Static', $null, $null, $null)) }
    function GetFieldS($t, $n) { return ,($t.InvokeMember([string]$n, 'GetField,Public,Static', $null, $null, $null)) }
    # 'Public,Static' -> the enum's boxed value. Enum.Parse is the one string->enum path
    # that works everywhere (System.Enum is mscorlib; the CLR2 DefaultBinder refuses the
    # conversion inside InvokeMember).
    function EnumVal($enumT, $names) {
        return [enum]::Parse([Type]$enumT, [string]$names, $true)
    }

    # Shared encoders, resolved once.
    $utf8 = ResolveM 'System.Text.Encoding'
    $enc = @(CallStatic $utf8 'GetEncoding' @(65001))[0]
    $enc16 = @(CallStatic $utf8 'GetEncoding' @(1200))[0]
    # A function that returns an array comma-wraps it: a bare array on the output pipeline
    # is unrolled into its elements and the caller collects an object[] of loose bytes.
    function U8($s) { return ,([byte[]](@(CallInst $enc 'GetBytes' @([string]$s))[0])) }
    # a solo array in @(...) unrolls - the unary comma keeps it ONE argument
    function S8([byte[]]$b) { return ('' + @(CallInst $enc 'GetString' (,[byte[]]$b))[0]) }
    # UTF-16LE (the wire's path encoding and the NT string encoding).
    function U16($s) { return ,([byte[]](@(CallInst $enc16 'GetBytes' @([string]$s))[0])) }
    function S16([byte[]]$b, [int]$o, [int]$len) { return ('' + @(CallInst $enc16 'GetString' @([byte[]]$b, [int]$o, [int]$len))[0]) }
    function BytesOf([byte[]]$a, [byte[]]$b) { return ,([byte[]]($a + $b)) }
    function U32Bytes([uint32]$n) { return ,([byte[]](@(CallStatic (ResolveM 'System.BitConverter') 'GetBytes' @([uint32]$n))[0])) }
    function U64Bytes([uint64]$n) { return ,([byte[]](@(CallStatic (ResolveM 'System.BitConverter') 'GetBytes' @([uint64]$n))[0])) }
    function RdU16([byte[]]$b, [int]$o) { return [uint32]([BitConverter]::ToUInt16($b, $o)) }
    function RdU32([byte[]]$b, [int]$o) { return [uint32]([BitConverter]::ToUInt32($b, $o)) }
    function RdU64([byte[]]$b, [int]$o) { return [uint64]([BitConverter]::ToUInt64($b, $o)) }
    function CopyBytes([byte[]]$src, [int]$so, [byte[]]$dst, [int]$do, [int]$n) { [Array]::Copy($src, $so, $dst, $do, $n) }
    # Process env reads through the env: drive; '' + x is a guaranteed RAW System.String on
    # every PS version, and a missing var reads as '' (falsy).
    function ReadEnv($name) { return ('' + (Get-Item ('env:' + $name) -ErrorAction SilentlyContinue).Value) }

    # The source revision build.ps1 stamps ('' = not stamped: the header is omitted).
    $agentCommit = ''

    # A run of digits in radix $radix (10 or 16, either letter case) as an int64, -1 when it
    # is not one or exceeds 32 bits. No exception path, so it is safe on untrusted text.
    function Digits-Int([string]$s, [int]$radix) {
        if ($s.Length -eq 0) { return -1 }
        $v = [int64]0
        foreach ($ch in $s.ToCharArray()) {
            $d = [int]$ch
            if ($d -ge 48 -and $d -le 57) { $d = $d - 48 }
            elseif ($d -ge 65 -and $d -le 70) { $d = $d - 55 }
            elseif ($d -ge 97 -and $d -le 102) { $d = $d - 87 }
            else { return -1 }
            if ($d -ge $radix) { return -1 }
            $v = ($v * $radix) + $d
            if ($v -gt 4294967295) { return -1 }
        }
        return $v
    }

    # ── math ─ shifts without operators (PS 2.0 has none) ───────────────────────
    # Cold-path helpers only: a PowerShell function call costs tens of microseconds, so the
    # crypto loops inline the same arithmetic. uint64 math is exact while nothing overflows;
    # a uint64 operand mixed with an int32/int64 literal is converted by PowerShell to a
    # narrower or floating type - so every constant here carries an explicit cast, and a
    # quotient that may be fractional goes through [double] before Floor.
    $M32 = [uint64]4294967295
    $M16 = [uint64]65535
    $M8 = [uint64]255
    $pow2 = New-Object 'uint64[]' 64
    $pp = [uint64]1
    for ($pi = 0; $pi -lt 64; $pi++) {
        $pow2[$pi] = $pp
        if ($pi -lt 63) { $pp = $pp * [uint64]2 }
    }
    function FloorD($x) { return [uint64][Math]::Floor([double]$x) }
    # v >> n for any 64-bit v, 0 <= n < 64 (exact: the high half splits off first).
    function ShR([uint64]$v, [int]$n) {
        $hi = [uint64](($v -band [uint64]18446744069414584320) / [uint64]4294967296)
        if ($n -eq 0) { return $v }
        if ($n -ge 32) { return (FloorD ($hi / $pow2[($n - 32)])) }
        $lo = FloorD (($v -band $M32) / $pow2[$n])
        return [uint64](($hi * $pow2[(32 - $n)]) + $lo)
    }
    # v << n; the caller guarantees the product stays below 2^64 (a silent float otherwise).
    function ShL([uint64]$v, [int]$n) { return ($v * $pow2[$n]) }
