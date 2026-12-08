    # ── 46-ws.ps1 ─ WebSocket client (RFC 6455) ───────────────────────────────────
    # PIA's client: the opening handshake over the TLS stream, then frames. Client
    # frames are masked (the server would drop them unmasked); the server's are not.
    # A message is one logical unit: a frame with FIN set, or a first frame followed by
    # continuation frames. Ping is answered with Pong carrying the same payload, Pong is
    # dropped, Close is echoed and ends the connection.

    function Base64([byte[]]$b) { return ('' + @(CallStatic (ResolveM 'System.Convert') 'ToBase64String' (,[byte[]]$b))[0]) }

    # $url (ws:// or wss://) → an open connection (@{ c; url }), or $null. $hdrs carries
    # extra request lines, each CRLF-terminated: the agent's identity headers.
    function Ws-Open([string]$url, [string]$hdrs) {
        $u = Parse-Url $url
        if (-not $u) { return $null }
        # AAAA first, A when there is no IPv6 answer or no IPv6 road
        $addr = Resolve-Host $u.host $true
        $c = $null
        if ($addr) { $c = Conn-Open $addr $u.port $u.secure $u.host (Timeout-Ticks 300) }
        if (-not $c) {
            $addr = Resolve-Host $u.host $false
            if ($addr) { $c = Conn-Open $addr $u.port $u.secure $u.host (Timeout-Ticks 300) }
        }
        if (-not $c) { return $null }
        $nl = "`r`n"
        $origin = 'http://'
        if ($u.secure) { $origin = 'https://' }
        $hostLine = $u.host
        if ($u.host.IndexOf(':') -ge 0) { $hostLine = '[' + $u.host + ']' }
        # the port belongs in Host unless it is the scheme's default
        if (-not ($u.port -eq 80 -or $u.port -eq 443)) { $hostLine = $hostLine + ':' + $u.port }
        $req = 'GET ' + $u.path + ' HTTP/1.1' + $nl + 'Host: ' + $hostLine + $nl + 'Upgrade: websocket' + $nl + 'Connection: Upgrade' + $nl + 'Sec-WebSocket-Key: ' + (Base64 (Rand-Bytes 16)) + $nl + 'Sec-WebSocket-Version: 13' + $nl + 'Origin: ' + $origin + $u.host + $nl + $hdrs + $nl
        $rb = U8 $req
        if (-not (Tls-Write $c $rb 0 $rb.Length)) { Conn-Close $c; return $null }
        $head = Http-ReadHead $c
        if (-not $head -or $head.status -ne 101) { Conn-Close $c; return $null }
        return @{ c = $c; url = $url; hdrs = $hdrs }
    }
    function Ws-Close($w) { if ($w -and $w.c) { Conn-Close $w.c; $w.c = $null } }

    # One frame out: FIN | $op, MASK | 7/16/64-bit length (the shortest that fits), the
    # 4-byte mask, then the masked payload.
    function Ws-Send($c, [byte[]]$data, [int]$off, [int]$len, [int]$op) {
        $mask = Rand-Bytes 4
        $hl = 6
        if ($len -gt 65535) { $hl = 14 } elseif ($len -gt 125) { $hl = 8 }
        $f = New-Object 'byte[]' ($hl + $len)
        $f[0] = [byte]($op -bor 0x80)
        if ($hl -eq 6) { $f[1] = [byte]($len -bor 0x80); CopyBytes $mask 0 $f 2 4 }
        elseif ($hl -eq 8) { $f[1] = 254; Wr16BE $f 2 ([uint32]$len); CopyBytes $mask 0 $f 4 4 }
        else { $f[1] = 255; Wr64BE $f 2 ([uint64]$len); CopyBytes $mask 0 $f 10 4 }
        $i = 0
        while ($i -lt $len) { $f[($hl + $i)] = [byte]($data[($off + $i)] -bxor $mask[($i -band 3)]); $i++ }
        return (Tls-Write $c $f 0 $f.Length)
    }
    function Ws-ReadExact($c, [byte[]]$buf, [int]$off, [int]$len) {
        while ($len -gt 0) {
            $n = Tls-Read $c $buf $off $len
            if ($n -le 0) { return $false }
            $off += $n; $len -= $n
        }
        return $true
    }

    # The next data message as a byte[] (binary or text - the wire protocol is binary,
    # a text frame is still handed over). $null = the connection is over; on the secure
    # leg $c.err names the reason, 'closed' after a Close frame.
    function Ws-Read($c) {
        $parts = New-Object 'System.Collections.ArrayList'
        $total = 0
        $h = New-Object 'byte[]' 8
        while ($true) {
            if (-not (Ws-ReadExact $c $h 0 2)) { return $null }
            $fin = ([int]$h[0] -band 0x80) -ne 0
            $op = [int]($h[0] -band 15)
            if (([int]$h[0] -band 0x70) -ne 0) { $c.err = 'rsv'; return $null }
            $masked = ([int]$h[1] -band 0x80) -ne 0
            # the payload length stays an unsigned 64 until it passed the size bound: a
            # 64-bit length with its sign bit set cannot become a negative count
            $l = [uint64]([int]$h[1] -band 127)
            if ($l -eq 126) {
                if (-not (Ws-ReadExact $c $h 0 2)) { return $null }
                $l = [uint64](Rd16BE $h 0)
            } elseif ($l -eq 127) {
                if (-not (Ws-ReadExact $c $h 0 8)) { return $null }
                $l = Rd64BE $h 0
            }
            # no message the panel sends is anywhere near 64 MiB
            if ($l -gt [uint64]67108864 -or ([uint64]$total + $l) -gt [uint64]67108864) { $c.err = 'frame size'; return $null }
            $l = [int]$l
            $mk = $null
            if ($masked) {
                $mk = New-Object 'byte[]' 4
                if (-not (Ws-ReadExact $c $mk 0 4)) { return $null }
            }
            $d = New-Object 'byte[]' ([int]$l)
            if ($l -gt 0 -and -not (Ws-ReadExact $c $d 0 $d.Length)) { return $null }
            if ($op -eq 8) {
                # Close: echo the status code back, then the connection is over
                if ($d.Length -ge 2) { $null = Ws-Send $c $d 0 2 8 }
                $c.err = 'closed'
                return $null
            }
            if ($op -eq 9) { $null = Ws-Send $c $d 0 $d.Length 10; continue }
            if ($op -eq 10) { continue }
            if ($op -ne 0 -and $op -ne 1 -and $op -ne 2) { $c.err = 'opcode'; return $null }
            if ($l -gt 0) {
                if ($masked) {
                    $i = 0
                    while ($i -lt $l) { $d[$i] = [byte]($d[$i] -bxor $mk[($i -band 3)]); $i++ }
                }
                $null = $parts.Add($d)
                $total += [int]$l
            }
            if ($fin) { return (Join-Bytes $parts) }
        }
    }
