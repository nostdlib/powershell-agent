    # ── 44-http.ps1 ─ URLs, HTTP/1.1 response headers, DNS over HTTPS ─────────────
    # PIA's resolver posture: the agent never asks the operating system for a name.
    # Every hostname is resolved over DoH (RFC 8484, POST, TLS 1.3) against public
    # resolvers reached by IP literal, and the answer is remembered for the process's
    # life - a reconnect never resolves again.

    # ws:// · wss:// · http:// · https:// → @{ secure; host; port; path }, or $null.
    # An IPv6 literal host sits in brackets, as in a URL.
    function Parse-Url([string]$url) {
        $u = $url.Trim()
        $secure = $false
        if ($u.StartsWith('wss://')) { $secure = $true; $u = $u.Substring(6) }
        elseif ($u.StartsWith('ws://')) { $u = $u.Substring(5) }
        elseif ($u.StartsWith('https://')) { $secure = $true; $u = $u.Substring(8) }
        elseif ($u.StartsWith('http://')) { $u = $u.Substring(7) }
        else { return $null }
        $path = '/'
        $i = $u.IndexOf('/')
        if ($i -ge 0) { $path = $u.Substring($i); $u = $u.Substring(0, $i) }
        $port = 80
        if ($secure) { $port = 443 }
        $hname = $u
        if ($u.StartsWith('[')) {
            $j = $u.IndexOf(']')
            if ($j -lt 0) { return $null }
            $hname = $u.Substring(1, ($j - 1))
            if (($j + 1) -lt $u.Length) {
                if ($u[($j + 1)] -ne ':') { return $null }
                $port = Digits-Int $u.Substring(($j + 2)) 10
            }
        } else {
            $j = $u.LastIndexOf(':')
            if ($j -ge 0) { $hname = $u.Substring(0, $j); $port = Digits-Int $u.Substring(($j + 1)) 10 }
        }
        if ($hname.Length -eq 0 -or $port -le 0 -or $port -gt 65535) { return $null }
        $port = [int]$port
        return @{ secure = $secure; host = $hname; port = $port; path = $path }
    }

    # An address literal → @{ v6; b = 16 bytes (the first 4 are the IPv4 address) },
    # anything else $null.
    function Parse-Addr([string]$s) {
        if ($s.Length -eq 0) { return $null }
        $b = New-Object 'byte[]' 16
        if ($s.IndexOf(':') -lt 0) {
            $d = $s.Split('.')
            if ($d.Length -ne 4) { return $null }
            for ($i = 0; $i -lt 4; $i++) {
                $v = Digits-Int $d[$i] 10
                if ($v -lt 0 -or $v -gt 255) { return $null }
                $b[$i] = [byte]$v
            }
            return @{ v6 = $false; b = $b }
        }
        # IPv6: 8 groups of 4 hex digits, "::" standing for one run of zero groups, an
        # optional IPv4 tail in the last 32 bits
        $head = $s
        $tail = 0
        $k = $s.LastIndexOf(':')
        if ($k -ge 0 -and $s.Substring(($k + 1)).IndexOf('.') -ge 0) {
            $v4 = Parse-Addr $s.Substring(($k + 1))
            if (-not $v4 -or $v4.v6) { return $null }
            CopyBytes $v4.b 0 $b 12 4
            # the group separator before the IPv4 tail is not a group of its own
            $head = $s.Substring(0, ($k + 1))
            if (-not $head.EndsWith('::')) { $head = $head.Substring(0, ($head.Length - 1)) }
            $tail = 2
        }
        $dc = $head.IndexOf('::')
        $left = @(); $right = @()
        if ($dc -ge 0) {
            $ls = $head.Substring(0, $dc); $rs = $head.Substring(($dc + 2))
            if ($ls.Length -gt 0) { $left = $ls.Split(':') }
            if ($rs.Length -gt 0) { $right = $rs.Split(':') }
            if ($head.IndexOf('::', ($dc + 1)) -ge 0) { return $null }
        } else { $left = $head.Split(':') }
        $ng = 8 - $tail
        $g = New-Object 'int[]' 8
        $gi = 0
        foreach ($x in $left) {
            $v = Digits-Int $x 16
            if ($v -lt 0 -or $x.Length -gt 4 -or $gi -ge $ng) { return $null }
            $g[$gi] = [int]$v; $gi++
        }
        if ($dc -ge 0) {
            if (($ng - $left.Length - $right.Length) -lt 1) { return $null }
            $gi = $ng - $right.Length
            if ($gi -lt $left.Length) { return $null }
        } elseif ($ng -ne $left.Length) { return $null }
        foreach ($x in $right) {
            $v = Digits-Int $x 16
            if ($v -lt 0 -or $x.Length -gt 4 -or $gi -ge $ng) { return $null }
            $g[$gi] = [int]$v; $gi++
        }
        for ($i = 0; $i -lt $ng; $i++) { Wr16BE $b (2 * $i) ([uint32]$g[$i]) }
        return @{ v6 = $true; b = $b }
    }

    # ── HTTP/1.1 response head ────────────────────────────────────────────────────
    # Reads up to the empty line: @{ status; length } (length -1 = no Content-Length),
    # $null if the head never ends within 16 KiB or the connection goes first. The body,
    # if any, is left on the stream for the caller.
    function Http-ReadHead($c) {
        $one = New-Object 'byte[]' 1
        $parts = New-Object 'System.Collections.ArrayList'
        $tail = 0
        $n = 0
        while ($n -lt 16384) {
            if ((Tls-Read $c $one 0 1) -le 0) { return $null }
            $n++
            $tail = (($tail -band 16777215) * 256) + [int]$one[0]
            if ($tail -eq 0x0D0A0D0A) { break }
            $null = $parts.Add($one[0])
        }
        if ($tail -ne 0x0D0A0D0A) { return $null }
        $lines = (S8 ([byte[]]$parts.ToArray([byte]))).Split([string[]]@("`r`n"), [StringSplitOptions]::None)
        $st = -1
        if ($lines.Length -gt 0 -and $lines[0].StartsWith('HTTP/') -and $lines[0].Length -ge 12) { $st = Digits-Int $lines[0].Substring(9, 3) 10 }
        if ($st -lt 0) { return $null }
        $len = -1
        for ($i = 1; $i -lt $lines.Length; $i++) {
            $ln = $lines[$i]
            $k = $ln.IndexOf(':')
            if ($k -lt 1) { continue }
            if ($ln.Substring(0, $k).Trim().ToLower() -eq 'content-length') { $len = Digits-Int $ln.Substring(($k + 1)).Trim() 10 }
        }
        return @{ status = [int]$st; length = $len }
    }
    # Exactly $len bytes into $data at $off (left there by Http-ReadHead).
    function Http-ReadBody($c, [byte[]]$data, [int]$off, [int]$len) {
        while ($len -gt 0) {
            $n = Tls-Read $c $data $off $len
            if ($n -le 0) { return $false }
            $off += $n; $len -= $n
        }
        return $true
    }

    # ── DNS over HTTPS ────────────────────────────────────────────────────────────
    # The query: id 0x24a1, RD set, one question, no EDNS. The id is fixed because the
    # HTTP exchange pairs request and answer (RFC 8484 §4.1).
    function Dns-Query([string]$name, [bool]$aaaa) {
        $n = $name.TrimEnd('.')
        $parts = New-Object 'System.Collections.ArrayList'
        $h = New-Object 'byte[]' 12
        $h[0] = 0x24; $h[1] = 0xA1; $h[2] = 1; $h[5] = 1
        $null = $parts.Add($h)
        foreach ($lbl in $n.Split('.')) {
            $lb = U8 $lbl
            if ($lb.Length -lt 1 -or $lb.Length -gt 63) { return $null }
            $p = New-Object 'byte[]' (1 + $lb.Length)
            $p[0] = [byte]$lb.Length
            CopyBytes $lb 0 $p 1 $lb.Length
            $null = $parts.Add($p)
        }
        # root label, QTYPE, QCLASS IN - both big-endian
        $t = New-Object 'byte[]' 5
        $t[4] = 1
        if ($aaaa) { $t[2] = 28 } else { $t[2] = 1 }
        $null = $parts.Add($t)
        return ,(Join-Bytes $parts)
    }
    function Dns-SkipName([byte[]]$d, [int]$p) {
        while ($p -lt $d.Length) {
            $l = [int]$d[$p]
            if ($l -eq 0) { return ($p + 1) }
            if (($l -band 0xC0) -ne 0) { return ($p + 2) }      # compression pointer
            $p += 1 + $l
        }
        return -1
    }
    # The first record of the asked type in the answer section → an address table.
    function Dns-Answer([byte[]]$d, [bool]$aaaa) {
        if ($d.Length -lt 12) { return $null }
        $fl = Rd16BE $d 2
        if (($fl -band 0x8000) -eq 0 -or ($fl -band 15) -ne 0) { return $null }
        $qc = [int](Rd16BE $d 4)
        $an = [int](Rd16BE $d 6)
        $p = 12
        for ($i = 0; $i -lt $qc; $i++) {
            $p = Dns-SkipName $d $p
            if ($p -lt 0) { return $null }
            $p += 4
        }
        for ($i = 0; $i -lt $an; $i++) {
            $p = Dns-SkipName $d $p
            # name, TYPE, CLASS, TTL (4), RDLENGTH, RDATA
            if ($p -lt 0 -or ($p + 10) -gt $d.Length) { return $null }
            $t = [int](Rd16BE $d $p)
            $rl = [int](Rd16BE $d ($p + 8))
            $p += 10
            if (($p + $rl) -gt $d.Length) { return $null }
            if ($aaaa -and $t -eq 28 -and $rl -eq 16) { return @{ v6 = $true; b = (Slice $d $p 16) } }
            if (-not $aaaa -and $t -eq 1 -and $rl -eq 4) {
                $b = New-Object 'byte[]' 16
                CopyBytes $d $p $b 0 4
                return @{ v6 = $false; b = $b }
            }
            $p += $rl
        }
        return $null
    }
    # One DoH exchange on an open connection.
    function Doh-Ask($c, [string]$sni, [byte[]]$q, [bool]$aaaa) {
        $nl = "`r`n"
        $req = 'POST /dns-query HTTP/1.1' + $nl + 'Host: ' + $sni + $nl + 'Content-Type: application/dns-message' + $nl + 'Accept: application/dns-message' + $nl + 'Content-Length: ' + $q.Length + $nl + $nl
        $rb = U8 $req
        if (-not (Tls-Write $c $rb 0 $rb.Length)) { return $null }
        if (-not (Tls-Write $c $q 0 $q.Length)) { return $null }
        $head = Http-ReadHead $c
        if (-not $head -or $head.status -ne 200 -or $head.length -le 0 -or $head.length -gt 512) { return $null }
        $body = New-Object 'byte[]' ([int]$head.length)
        if (-not (Http-ReadBody $c $body 0 $body.Length)) { return $null }
        return (Dns-Answer $body $aaaa)
    }
    # $name → an address table, or $null. A literal (or localhost) is answered locally;
    # a name goes to Cloudflare's resolvers, then Google's, over one TLS connection each.
    $script:dnsCache = @{}
    function Resolve-Host([string]$name, [bool]$aaaa) {
        $key = $name.ToLower() + '/' + $aaaa
        if ($script:dnsCache.ContainsKey($key)) { return $script:dnsCache[$key] }
        $r = $null
        $lit = Parse-Addr $name
        if ($lit) {
            if ($lit.v6 -eq $aaaa) { $r = $lit }
        } elseif ($name.ToLower() -eq 'localhost' -or $name.ToLower().EndsWith('.localhost')) {
            $lb = New-Object 'byte[]' 16
            if ($aaaa) { $lb[15] = 1 } else { $lb[0] = 127 }
            $r = @{ v6 = $aaaa; b = $lb }
        } else {
            $q = Dns-Query $name $aaaa
            if ($q) {
                $cf = @(@{ v6 = $false; b = [byte[]](1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) }, @{ v6 = $false; b = [byte[]](1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) })
                $gg = @(@{ v6 = $false; b = [byte[]](8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) }, @{ v6 = $false; b = [byte[]](8, 8, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) })
                foreach ($prov in @(@{ ips = $cf; sni = 'one.one.one.one' }, @{ ips = $gg; sni = 'dns.google' })) {
                    foreach ($ip in $prov.ips) {
                        $c = Conn-Open $ip 443 $true $prov.sni (Timeout-Ticks 20)
                        if (-not $c) { continue }
                        $r = Doh-Ask $c $prov.sni $q $aaaa
                        Conn-Close $c
                        if ($r) { break }
                    }
                    if ($r) { break }
                }
            }
        }
        if ($r) { $script:dnsCache[$key] = $r }
        return $r
    }
