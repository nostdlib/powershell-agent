    # ── 12-debug.ps1 ─ the debug flavor's two voices ────────────────────────────── #dbg
    # Both exist only on #dbg lines (build.ps1 drops every tagged line from the release #dbg
    # flavor, so the release agent has no diagnostic surface at all). #dbg
    #   Con  PIA's Console.Write: a line on the process's standard output, straight through #dbg
    #        NtWriteFile - once the native layer is up. For the unattended runs (the lab #dbg
    #        rig reads stdout); never a per-poll line. #dbg
    #   Dbg  the csharp-agent Diag.Show contract: one blocking topmost popup per MILESTONE #dbg
    #        (hand debugging - every call costs a click), the same line on stdout. #dbg
    # NEVER fatal: both are wrapped, and a debug line may run before anything is bound. #dbg
    function Con([string]$line) { #dbg
        try { #dbg
            if (-not $K.wrf) { return } #dbg
            $b = U8 ($line + "`r`n") #dbg
            $iosb = New-Iosb #dbg
            $out = MemRdPtr $script:params (Off-Peb 40 28) #dbg
            $st = [int](Nc $K.wrf @([IntPtr]$out, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [byte[]]$iosb, [byte[]]$b, [uint32]$b.Length, [IntPtr]::Zero, [IntPtr]::Zero)) #dbg
            # a console handle before Windows 8 is a CSRSS pseudo-handle NtWriteFile refuses #dbg
            if ($st -lt 0) { $null = CallStatic (ResolveM 'System.Console') 'WriteLine' @([string]$line) } #dbg
        } catch {} #dbg
    } #dbg
    function Dbg($step, $detail) { #dbg
        $line = ('' + $step) #dbg
        if ($detail -ne $null) { $line = $line + ' ' + ('' + $detail) } #dbg
        Con $line #dbg
        try { #dbg
            $sh = New-Object -ComObject 'WScript.Shell' #dbg
            $null = $sh.Popup(('' + $detail), 0, ('ps-agent dbg ' + $step), 327744) #dbg
        } catch {} #dbg
    } #dbg
