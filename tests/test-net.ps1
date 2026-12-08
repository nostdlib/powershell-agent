# Network probe: AFD socket, TLS 1.3, DoH, WebSocket on the real host.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-net.ps1 [-NoNetwork] [-NoLoopback]
# (-NoNetwork skips the public endpoints; -NoLoopback skips the peer, which needs python)
# The network section talks to public endpoints only (Cloudflare / Google DoH) and to a
# loopback WebSocket peer the test starts itself (tests/wspeer.py, stdlib Python); the
# agent never touches any of it.
param([switch]$NoNetwork, [switch]$NoLoopback)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1', '22-structs.ps1', '30-crypto.ps1', '31-crypto-hot.ps1', '32-ecc.ps1', '40-sock.ps1', '42-tls.ps1', '44-http.ps1', '46-ws.ps1')
Assert-PartsParse $names
foreach ($p in (Get-PartPaths $names)) { . $p }

Assert-True (Init-Ntdll) 'Init-Ntdll (seed, exports, RWX scan, TEB stub, PEB)'
Init-Ntbind

# ── URL and address parsing (no network) ──
$u = Parse-Url 'wss://2r5r.mom/abc?x=1'
Assert-True ($u.secure -and $u.host -eq '2r5r.mom' -and $u.port -eq 443 -and $u.path -eq '/abc?x=1') 'Parse-Url: wss default port'
$u = Parse-Url 'ws://127.0.0.1:5001'
Assert-True (-not $u.secure -and $u.host -eq '127.0.0.1' -and $u.port -eq 5001 -and $u.path -eq '/') 'Parse-Url: ws with a port, empty path'
$u = Parse-Url 'ws://[::1]:5001/x'
Assert-True ($u.host -eq '::1' -and $u.port -eq 5001 -and $u.path -eq '/x') 'Parse-Url: bracketed IPv6 literal'
$u = Parse-Url 'ftp://x/'
Assert-True ($u -eq $null) 'Parse-Url refuses an unknown scheme'
$u = Parse-Url 'ws://x:0/'
Assert-True ($u -eq $null) 'Parse-Url refuses port 0'
$a = Parse-Addr '1.2.3.4'
Assert-True (-not $a.v6 -and $a.b[0] -eq 1 -and $a.b[3] -eq 4 -and $a.b[15] -eq 0) 'Parse-Addr: IPv4'
$a = Parse-Addr '2001:db8::1'
Assert-True ($a.v6 -and $a.b[1] -eq 1 -and $a.b[2] -eq 13 -and $a.b[3] -eq 0xB8 -and $a.b[15] -eq 1 -and $a.b[4] -eq 0) 'Parse-Addr: IPv6 with ::'
$a = Parse-Addr '::ffff:1.2.3.4'
Assert-True ($a.v6 -and $a.b[10] -eq 255 -and $a.b[12] -eq 1 -and $a.b[15] -eq 4) 'Parse-Addr: IPv4-mapped IPv6'
$a = Parse-Addr '::1'
Assert-True ($a.v6 -and $a.b[15] -eq 1) 'Parse-Addr: loopback IPv6'
Assert-True ((Parse-Addr 'example.com') -eq $null) 'Parse-Addr: a name is not an address'
Assert-True ((Parse-Addr '1.2.3.999') -eq $null) 'Parse-Addr: out-of-range octet'
Assert-True ((Parse-Addr '1:2:3:4:5:6:7:8:9') -eq $null) 'Parse-Addr: nine groups'

# ── DNS wire format (no network) ──
$q = Dns-Query 'a.b.example' $true
$qhex = ($q | ForEach-Object { $_.ToString('X2') }) -join ''
Assert-True ($qhex -eq '24A10100000100000000000001610162076578616D706C6500001C0001') 'Dns-Query: AAAA wire format'
$q = Dns-Query 'a.b.example' $false
$qhex = ($q | ForEach-Object { $_.ToString('X2') }) -join ''
Assert-True ($qhex.EndsWith('0000010001')) 'Dns-Query: A wire format'
# a response built by hand: one question, CNAME skipped, an A record, then an AAAA record
$resp = [byte[]]@(0x24,0xA1, 0x81,0x80, 0,1, 0,3, 0,0, 0,0,
    2,0x61,0x62, 7,0x65,0x78,0x61,0x6D,0x70,0x6C,0x65, 0, 0,1, 0,1,
    0xC0,0x0C, 0,5, 0,1, 0,0,0,60, 0,2, 0xC0,0x0C,
    0xC0,0x0C, 0,1, 0,1, 0,0,0,60, 0,4, 203,0,113,9,
    0xC0,0x0C, 0,28, 0,1, 0,0,0,60, 0,16, 0x26,0x06,0x47,0x00,0,0,0,0,0,0,0,0,0,0,0x68,0x88)
$a = Dns-Answer $resp $false
Assert-True ($a -and -not $a.v6 -and $a.b[0] -eq 203 -and $a.b[1] -eq 0 -and $a.b[3] -eq 9) 'Dns-Answer: the A record behind a CNAME'
$a = Dns-Answer $resp $true
Assert-True ($a -and $a.v6 -and $a.b[0] -eq 0x26 -and $a.b[15] -eq 0x88) 'Dns-Answer: the AAAA record'
$resp[3] = 3
Assert-True ((Dns-Answer $resp $false) -eq $null) 'Dns-Answer refuses an error response'
$a = Resolve-Host '127.0.0.1' $false
Assert-True ($a -and $a.b[0] -eq 127) 'Resolve-Host answers a literal locally'
$a = Resolve-Host 'localhost' $true
Assert-True ($a -and $a.v6 -and $a.b[15] -eq 1) 'Resolve-Host answers localhost locally'
Assert-True ((Resolve-Host '127.0.0.1' $true) -eq $null) 'an IPv4 literal has no AAAA'

if (-not $NoNetwork) {
    # ── plain HTTP/1.1 over the AFD socket ──
    $addr = @{ v6 = $false; b = [byte[]](1, 1, 1, 1) }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $s = Sock-Create $addr 80
    Assert-True ($s -ne $null) 'AFD endpoint connects to 1.1.1.1:80'
    $sw.Stop()
    Write-Host ("connect {0} ms" -f $sw.ElapsedMilliseconds)
    $req = U8 "GET / HTTP/1.1`r`nHost: one.one.one.one`r`nConnection: close`r`n`r`n"
    Assert-True (Sock-Send $s $req 0 $req.Length) 'send'
    $buf = New-Object 'byte[]' 65536
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $n = Sock-Recv $s $buf 0 $buf.Length (Timeout-Ticks 15)
    $sw.Stop()
    Assert-True ($n -gt 0) 'recv'
    Write-Host ("first read {0} bytes in {1} ms" -f $n, $sw.ElapsedMilliseconds)
    Write-Host ((S8 (Slice $buf 0 $n)).Substring(0, 60))
    $total = $n
    $n = 1
    while ($n -gt 0) { $n = Sock-Recv $s $buf 0 $buf.Length (Timeout-Ticks 15); $total += $n }
    Assert-True ($n -eq 0) 'orderly EOF reads as 0'
    Write-Host ("response {0} bytes" -f $total)
    Sock-Close $s

    # ── a receive that must time out leaves a dead socket, promptly ──
    # (a loopback listener that never answers: a public peer may just close)
    $lst = New-Object 'System.Net.Sockets.TcpListener' ([Net.IPAddress]::Loopback), 0
    $lst.Start()
    $lp = $lst.LocalEndpoint.Port
    $s = Sock-Create @{ v6 = $false; b = [byte[]](127, 0, 0, 1) } $lp
    Assert-True ($s -ne $null) 'AFD endpoint connects to the loopback listener'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $n = Sock-Recv $s $buf 0 $buf.Length (Timeout-Ticks 2)
    $sw.Stop()
    Sock-Close $s
    $lst.Stop()
    Assert-True ($n -eq -1) 'a 2 s receive on a silent peer returns -1'
    Assert-True ($sw.ElapsedMilliseconds -ge 1500 -and $sw.ElapsedMilliseconds -lt 8000) 'the timeout is honored'
    Write-Host ("timed out after {0} ms" -f $sw.ElapsedMilliseconds)

    # ── back-to-back requests on one socket (an inline completion must not leave a stale event) ──
    $s = Sock-Create $addr 80
    $req = U8 "GET / HTTP/1.1`r`nHost: one.one.one.one`r`n`r`n"
    $null = Sock-Send $s $req 0 20
    $null = Sock-Send $s $req 20 ($req.Length - 20)
    $n = Sock-Recv $s $buf 0 100 (Timeout-Ticks 15)
    # short reads while more data is queued: the driver completes them inline
    $n2 = Sock-Recv $s $buf 100 5 (Timeout-Ticks 15)
    $n3 = Sock-Recv $s $buf 105 10 (Timeout-Ticks 15)
    Sock-Close $s
    Assert-True ($n -gt 0 -and $n2 -eq 5 -and $n3 -eq 10) 'three receives in a row on one endpoint'

    # ── TLS 1.3 + DoH against the public resolvers ──
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $a6 = Resolve-Host 'www.microsoft.com' $true
    $t6 = $sw.ElapsedMilliseconds
    $a4 = Resolve-Host 'www.microsoft.com' $false
    Write-Host ("DoH: AAAA {0} ms, A {1} ms" -f $t6, ($sw.ElapsedMilliseconds - $t6))
    Assert-True ($a6 -and $a6.v6 -and $a6.b.Length -eq 16) 'DoH resolves an AAAA record'
    Assert-True ($a4 -and -not $a4.v6) 'DoH resolves an A record'
    Write-Host ('      AAAA ' + (($a6.b[0..15] | ForEach-Object { $_.ToString('X2') }) -join '') + '  A ' + ($a4.b[0..3] -join '.'))
    Assert-True ((Resolve-Host 'www.microsoft.com' $false) -eq $a4) 'a resolved name is remembered'
    $sw2 = [Diagnostics.Stopwatch]::StartNew()
    $null = Resolve-Host 'www.microsoft.com' $false
    Assert-True ($sw2.ElapsedMilliseconds -lt 50) 'the remembered answer costs nothing'

    # TLS 1.3 to a name with no AAAA: the fallback path to A
    $a4b = Resolve-Host 'one.one.one.one' $false
    Assert-True ($a4b -and -not $a4b.v6) 'DoH resolves one.one.one.one (the resolver itself, by name)'

    # ── TLS 1.3 + HTTP over it: a large body through many records ──
    $c = Conn-Open @{ v6 = $false; b = [byte[]](1, 1, 1, 1) } 443 $true 'one.one.one.one' (Timeout-Ticks 60)
    Assert-True ($c -ne $null) 'TLS 1.3 handshake with one.one.one.one'
    Write-Host ("      handshake {0} ms" -f $sw2.ElapsedMilliseconds)
    $rb = U8 "GET / HTTP/1.1`r`nHost: one.one.one.one`r`nConnection: close`r`n`r`n"
    Assert-True (Tls-Write $c $rb 0 $rb.Length) 'TLS write'
    $head = Http-ReadHead $c
    Assert-True ($head -ne $null) 'HTTP head over TLS'
    Write-Host ("      status {0}, content-length {1}" -f $head.status, $head.length)
    $body = New-Object 'byte[]' 1048576
    $bt = 0
    while ($true) {
        $n = Tls-Read $c $body $bt 1048576
        if ($n -le 0) { break }
        $bt += $n
    }
    Assert-True ($bt -gt 0) 'HTTP body over TLS'
    Write-Host ("      body {0} bytes" -f $bt)
    Conn-Close $c

}

if (-not $NoLoopback) {
    # ── WebSocket against the loopback peer the test starts (tests/wspeer.py) ──
    # The peer plays the server's side of a fixed conversation and reports what it saw.
    $port = 47001
    $dir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $resFile = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-ws-' + [Guid]::NewGuid().ToString('N') + '.json')
    $peer = Start-Process -FilePath 'python' -ArgumentList @('-I', ('"' + (Join-Path $dir 'wspeer.py') + '"'), $port, ('"' + $resFile + '"')) -PassThru -WindowStyle Hidden
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($resFile + '.ready') -and $sw.ElapsedMilliseconds -lt 15000) { Start-Sleep -Milliseconds 100 }
        Assert-True ([IO.File]::Exists($resFile + '.ready')) 'the loopback WebSocket peer is listening'
        $w = Ws-Open "ws://127.0.0.1:$port/abc" "X-Device-Id: 11111111-2222-3333-4444-555555555555`r`n"
        Assert-True ($w -ne $null) 'WebSocket opening handshake'
        $c = $w.c
        $hello = U8 'hello'
        Assert-True (Ws-Send $c $hello 0 5 2) 'WebSocket send'
        $m = Ws-Read $c
        Assert-True ($m -ne $null -and (S8 $m) -eq 'hello!') 'fragmented message reassembled, the ping answered on the way'
        $m = Ws-Read $c
        Assert-True ($m -ne $null -and $m.Length -eq 70000 -and $m[69999] -eq [byte]((69999 * 7 + 3) % 251)) '70,000-byte message'
        Assert-True (Ws-Send $c $m 0 $m.Length 2) 'WebSocket send of a 64-bit-length frame'
        $m = Ws-Read $c
        Ws-Close $w
        Assert-True ($m -eq $null -and $c.err -eq 'closed') 'Close frame echoed, connection over'
        $null = $peer.WaitForExit(15000)
        Assert-True ([IO.File]::Exists($resFile)) 'the peer wrote its report'
        $res = [IO.File]::ReadAllText($resFile) | ConvertFrom-Json
        $saw = @($res.errors) -join '; '
        Assert-True ($saw -eq '') ('the peer saw the conversation it expected: ' + $saw)
        $saw = 'method ' + $res.method + ' ' + $res.version + ', path ' + $res.path + ', device ' + $res.device + ', host ' + $res.host + ', origin ' + $res.origin + ', pong ' + $res.pong + ', echo ' + $res.m2len + ', close ' + $res.close
        Assert-True ($res.method -eq 'GET' -and $res.version -eq 'HTTP/1.1' -and $res.path -eq '/abc' -and $res.device -eq '11111111-2222-3333-4444-555555555555' -and $res.host -eq '127.0.0.1:47001' -and $res.origin -eq 'http://127.0.0.1') ('the upgrade carried the path, the identity header, Host and Origin: ' + $saw)
        Assert-True ($res.m1 -eq 'hello' -and $res.pong -eq '10:ping!' -and $res.m2same -and $res.close -eq '8:03e8') ('frames: ' + $saw)
    } finally {
        if (-not $peer.HasExited) { $peer.Kill() }
        Remove-Item $resFile, ($resFile + '.ready') -ErrorAction SilentlyContinue
    }
}
Write-Host 'ALL NET CHECKS PASSED'
