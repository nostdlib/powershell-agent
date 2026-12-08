    # ── 40-sock.ps1 ─ TCP over the AFD driver ─────────────────────────────────────
    # PIA's socket layer, transliterated: \Device\Afd\Endpoint is opened with NtCreateFile
    # and driven with NtDeviceIoControlFile (bind / connect / send / recv) - no Winsock,
    # no provider DLL, no handle a child process could inherit.
    #
    # The endpoint is an asynchronous file handle: a request that cannot complete at once
    # returns STATUS_PENDING and the driver finishes it later - into the caller's buffers
    # and status block. Those therefore live in unmanaged memory for the socket's whole
    # life (a managed array is pinned only while the call that names it runs). A timed-out
    # request is abandoned by CLOSING the socket, never by reusing it: the driver still
    # owns the request and its buffers.
    #
    # A socket is a table:
    #   h     endpoint handle          ev    event the requests signal
    #   iosb  status block             info  the send/recv request (AFD_SEND_RECV_INFO)
    #   buf   staging copy (cap bytes) to    one relative timeout
    #   bd    bind request             ct    connect request

    function Sock-Create($addr, [int]$port) {
        # sockaddr for $addr (@{ v6; b = 16 bytes }) or the wildcard of its family.
        $fam = 2
        if ($addr.v6) { $fam = 23 }
        $s = @{ h = [IntPtr]::Zero; ev = [IntPtr]::Zero; iosb = [IntPtr]::Zero; info = [IntPtr]::Zero; buf = [IntPtr]::Zero; to = [IntPtr]::Zero; bd = [IntPtr]::Zero; ct = [IntPtr]::Zero; cap = 65536 }
        $ea = New-Object 'byte[]' 64
        # FILE_FULL_EA_INFORMATION: NextEntryOffset 0, Flags 0, EaNameLength 15,
        # EaValueLength 30, the name, then AFD's open packet: Flags, GroupId,
        # AddressFamily, SocketType (STREAM), Protocol (TCP).
        $ea[5] = 15; $ea[6] = 30
        CopyBytes (U8 'AfdOpenPacketXX') 0 $ea 8 15
        CopyBytes ([BitConverter]::GetBytes([int]$fam)) 0 $ea 32 4
        $ea[36] = 1
        $ea[40] = 6
        $eaPtr = MemAlloc 64
        MemWrBytes $eaPtr 0 $ea
        $us = New-UnicodeString '\Device\Afd\Endpoint'
        $oa = New-ObjectAttributes $us 0x40 ([IntPtr]::Zero)     # OBJ_CASE_INSENSITIVE
        $h = New-Object 'byte[]' $ptrSize
        $iosb = New-Iosb
        # GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, share read|write, FILE_OPEN_IF
        $st = [int](Nc $K.crf @([byte[]]$h, [uint32]3222274048, [IntPtr]$oa, [byte[]]$iosb, [IntPtr]::Zero, [uint32]0, [uint32]3, [uint32]3, [uint32]0, [IntPtr]$eaPtr, [uint32]64))
        MemFree $eaPtr; MemFree $oa; MemFree $us
        if ($st -lt 0) { return $null }
        $s.h = (RdPtr $h 0)
        $s.iosb = MemAlloc (2 * $ptrSize)
        $s.info = MemAlloc 48
        $s.buf = MemAlloc $s.cap
        $s.to = MemAlloc 8
        $s.bd = MemAlloc 64
        $s.ct = MemAlloc 64
        $evh = New-Object 'byte[]' $ptrSize
        $st = [int](Nc $K.cev @([byte[]]$evh, [uint32]0x1F0003, [IntPtr]::Zero, [int]1, [byte]0))
        if ($st -lt 0) { Sock-Close $s; return $null }
        $s.ev = (RdPtr $evh 0)

        # AFD wants an explicit bind to the wildcard address of the family first, and it
        # checks each request's length against the exact structure size.
        $saLen = 16
        if ($fam -eq 23) { $saLen = 28 }
        MemWr32 $s.bd 0 1                                      # AFD_SHARE_REUSE
        Sock-SetAddr $s.bd 4 $fam $null 0
        $st = Sock-Ioctl $s ([uint32]0x12003) $s.bd ([uint32](4 + $saLen)) $s.buf 40 0
        if ($st -lt 0) { Sock-Close $s; return $null }

        # AFD_CONNECT_INFO: UseSAN, Root, Unknown (pointer-sized, all zero), then the
        # peer's address. Five seconds to connect, as PIA.
        $ciLen = (3 * $ptrSize) + $saLen
        Sock-SetAddr $s.ct (3 * $ptrSize) $fam $addr.b $port
        $st = Sock-Ioctl $s ([uint32]0x12007) $s.ct ([uint32]$ciLen) ([IntPtr]::Zero) 0 (Timeout-Ticks 5)
        if ($st -lt 0) { Sock-Close $s; return $null }
        return $s
    }
    function Sock-Close($s) {
        if (-not $s) { return }
        Nt-Close $s.h
        Nt-Close $s.ev
        foreach ($p in @($s.iosb, $s.info, $s.buf, $s.to, $s.bd, $s.ct)) { if ($p -ne [IntPtr]::Zero) { MemFree $p } }
        $s.iosb = [IntPtr]::Zero; $s.info = [IntPtr]::Zero; $s.buf = [IntPtr]::Zero; $s.to = [IntPtr]::Zero; $s.bd = [IntPtr]::Zero; $s.ct = [IntPtr]::Zero
    }
    # A sockaddr_in (16 bytes) or sockaddr_in6 (28 bytes) at $p+$off: family, the port in
    # network order, then the address (4 or 16 bytes; all zero = wildcard).
    function Sock-SetAddr([IntPtr]$p, [int]$off, [int]$fam, $b, [int]$port) {
        MemWr16 $p $off $fam
        MemWr8 $p ($off + 2) ([int][Math]::Floor([double]$port / 256.0))
        MemWr8 $p ($off + 3) ($port -band 255)
        if ($b) {
            if ($fam -eq 23) { MemWrBytes $p ($off + 8) ([byte[]]$b) }
            else { $a4 = New-Object 'byte[]' 4; CopyBytes $b 0 $a4 0 4; MemWrBytes $p ($off + 4) $a4 }
        }
    }

    # One AFD request. $ticks < 0 limits the wait (relative), 0 = no limit. Returns the
    # NTSTATUS; the byte count the driver reported is left in $script:ioInfo.
    function Sock-Ioctl($s, [uint32]$code, [IntPtr]$in, [uint32]$inLen, [IntPtr]$out, [uint32]$outLen, [int64]$ticks) {
        $script:ioInfo = [int64]0
        $tp = [IntPtr]::Zero
        if ($ticks -ne 0) { MemWrBytes $s.to 0 ([BitConverter]::GetBytes([int64]$ticks)); $tp = $s.to }
        # The event is an auto-reset one, but a request the driver finished inline leaves
        # it signaled with nobody waiting: the next pending request would read a stale
        # status block. Cleared before every request, it only ever means "this request".
        $null = Nc $K.resev @([IntPtr]$s.ev, [IntPtr]::Zero)
        $st = [int](Nc $K.diom @([IntPtr]$s.h, [IntPtr]$s.ev, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]$s.iosb, [uint32]$code, [IntPtr]$in, [uint32]$inLen, [IntPtr]$out, [uint32]$outLen))
        if ($st -eq 0x103) {
            $w = [int](Nc $K.wfs @([IntPtr]$s.ev, [byte]0, [IntPtr]$tp))
            if ($w -lt 0 -or $w -eq 0x102) { $st = $w } else { $st = MemRd32 $s.iosb 0 }
        }
        $script:ioInfo = [int64](PtrToU64 (MemRdPtr $s.iosb $ptrSize))
        return $st
    }
    # The send/recv request: BufferArray -> one WSABUF { Length; Buffer } at offset 32,
    # BufferCount 1, AfdFlags 0, TdiFlags $tdi.
    function Sock-Request($s, [uint32]$n, [uint32]$tdi) {
        MemWrPtr $s.info 0 (PtrAdd $s.info 32)
        MemWr32 $s.info $ptrSize 1
        MemWr32 $s.info ($ptrSize + 4) 0
        MemWrU32 $s.info ($ptrSize + 8) $tdi
        MemWrU32 $s.info 32 $n
        if ($is64) { MemWrPtr $s.info 40 $s.buf } else { MemWrPtr $s.info 36 $s.buf }
    }

    # $data[$off .. $off+$len) onto the wire, staged through unmanaged memory in cap-sized
    # pieces. One minute per piece, as PIA. $false = the socket is dead.
    function Sock-Send($s, [byte[]]$data, [int]$off, [int]$len) {
        while ($len -gt 0) {
            $n = $len
            if ($n -gt $s.cap) { $n = $s.cap }
            $null = CallStatic $marshal 'Copy' @([byte[]]$data, [int]$off, [IntPtr]$s.buf, [int]$n)
            Sock-Request $s ([uint32]$n) 0
            # only STATUS_SUCCESS is success: a wait that timed out leaves the request
            # pending and the status block untouched
            $st = Sock-Ioctl $s ([uint32]0x1201F) $s.info 24 ([IntPtr]::Zero) 0 (Timeout-Ticks 60)
            if ($st -ne 0) { return $false }
            $sent = [int]$script:ioInfo
            if ($sent -le 0) { return $false }
            $off += $sent; $len -= $sent
        }
        return $true
    }
    # Up to $len bytes (at most the staging size) into $data at $off. Returns the count,
    # 0 = orderly EOF, -1 = error or timeout: the socket is dead either way.
    function Sock-Recv($s, [byte[]]$data, [int]$off, [int]$len, [int64]$ticks) {
        if ($len -gt $s.cap) { $len = $s.cap }
        Sock-Request $s ([uint32]$len) 0x20                          # TDI_RECE_NORMAL
        $st = Sock-Ioctl $s ([uint32]0x12017) $s.info 24 ([IntPtr]::Zero) 0 $ticks
        if ($st -ne 0) { return -1 }
        $n = [int]$script:ioInfo
        if ($n -gt 0) { $null = CallStatic $marshal 'Copy' @([IntPtr]$s.buf, [byte[]]$data, [int]$off, [int]$n) }
        return $n
    }
