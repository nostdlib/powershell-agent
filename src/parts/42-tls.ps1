    # ── 42-tls.ps1 ─ TLS 1.3 client ───────────────────────────────────────────────
    # PIA's client with the TLS 1.2 shapes dropped: one cipher suite
    # (TLS_CHACHA20_POLY1305_SHA256), one group (secp256r1), one key share in the
    # ClientHello - a conforming server answers a real ServerHello or fails, so there is
    # no HelloRetryRequest to handle. The server is NOT authenticated: Certificate and
    # CertificateVerify are hashed into the transcript and otherwise ignored; the server
    # Finished is verified (it binds the handshake and the ECDH key, which a breaker
    # without the key cannot forge).
    #
    # A connection is a table:
    #   s        the AFD socket           secure  TLS in force (false = plain TCP)
    #   hs       0 hello sent · 1 handshake keys · 2 application keys
    #   cKey/sKey (32) · cIv/sIv (12) · cSeq/sSeq   the two record channels
    #   tr       transcript chunks · hb pending handshake bytes · priv the ECDH scalar
    #   raw     the phase's secret · hsSecret/svSecret its client/server traffic secrets
    #   pend     decrypted plaintext not read yet · poff where the next read resumes
    #   rto      socket receive limit · err  the last failure, for the debug lines
    # The same read/write entry points serve the plain and the secure leg, so the layers
    # above never branch on it.

    function Tr-Add($c, [byte[]]$b) { $null = $c.tr.Add($b) }
    function Tls-TrHash($c) { return ,(Sha256 (Join-Bytes $c.tr)) }

    # ── key schedule (RFC 8446 §7.1) ─────────────────────────────────────────────────────────
    # One phase - the same chain for the handshake and the application phase:
    #   early (handshake phase only) = Extract(0, 0)
    #   secret                       = Extract(Derive-Secret(prev, "derived", ""), ikm)
    #   client                       = Derive-Secret(secret, "c <hs|ap> traffic", th)
    #   server                       = Derive-Secret(secret, "s <hs|ap> traffic", th)
    # with th = the transcript hash at the phase's boundary. The "derived" step's Messages
    # is EMPTY - its transcript hash is the hash of nothing, never $th. The handshake
    # phase's ikm is the ECDH output and it starts from the early secret; the application
    # phase's ikm is zeros and it starts from the HANDSHAKE secret, not from early.
    # $c = @{ raw = the phase's secret; hsSecret = client traffic; svSecret = server }.
    function Tls-Phase($c, [byte[]]$ikm, [byte[]]$th, [string]$dir, [bool]$first) {
        $z = New-Object 'byte[]' 32
        $base = $c.raw
        if ($first) { $base = Hmac $z $z }
        $derived = HkdfLabel $base 'derived' (Sha256 (New-Object 'byte[]' 0)) 32
        $c.raw = Hmac $derived $ikm
        $c.hsSecret = HkdfLabel $c.raw ('c ' + $dir + ' traffic') $th 32
        $c.svSecret = HkdfLabel $c.raw ('s ' + $dir + ' traffic') $th 32
    }
    function Tls-RecordKeys($c) {
        $e = New-Object 'byte[]' 0
        $c.cKey = HkdfLabel $c.hsSecret 'key' $e 32
        $c.cIv = HkdfLabel $c.hsSecret 'iv' $e 12
        $c.sKey = HkdfLabel $c.svSecret 'key' $e 32
        $c.sIv = HkdfLabel $c.svSecret 'iv' $e 12
        $c.cSeq = [uint64]0
        $c.sSeq = [uint64]0
    }
    # verify_data of a Finished: HMAC(finished_key, transcript hash)
    function Tls-Verify($secret, [byte[]]$th) { return ,(Hmac (HkdfLabel $secret 'finished' (New-Object 'byte[]' 0) 32) $th) }

    # ── records ───────────────────────────────────────────────────────────────────
    # One record out: type | content. With keys in force everything but ChangeCipherSpec
    # goes as application data sealed with the client key: the inner plaintext is the
    # content followed by its type byte, ALL of it encrypted (the type rides as the last
    # plaintext byte), AAD = the five header bytes, nonce = iv XOR sequence number.
    function Tls-SendRecord($c, [byte[]]$data, [int]$off, [int]$len, [int]$type) {
        if ($c.secure -and $c.hs -ge 1 -and $type -ne 20) {
            $total = $len + 17
            $rec = New-Object 'byte[]' (5 + $total)
            $rec[0] = 23; $rec[1] = 3; $rec[2] = 3
            Wr16BE $rec 3 ([uint32]$total)
            CopyBytes $data $off $rec 5 $len
            $rec[(5 + $len)] = [byte]$type
            $st = ChaCha-State $c.cKey $c.cIv $c.cSeq
            $c.cSeq = $c.cSeq + [uint64]1
            $null = Aead-Seal $st $rec 5 ($len + 1) $rec 5 $rec (6 + $len)
        } else {
            $rec = New-Object 'byte[]' (5 + $len)
            $rec[0] = [byte]$type; $rec[1] = 3; $rec[2] = 3
            Wr16BE $rec 3 ([uint32]$len)
            if ($len -gt 0) { CopyBytes $data $off $rec 5 $len }
        }
        if (-not (Sock-Send $c.s $rec 0 $rec.Length)) { $c.err = 'send'; return $false }
        return $true
    }
    function Tls-ReadExact($c, [byte[]]$buf, [int]$off, [int]$len) {
        while ($len -gt 0) {
            $n = Sock-Recv $c.s $buf $off $len $c.rto
            if ($n -le 0) { return $false }
            $off += $n; $len -= $n
        }
        return $true
    }
    # One record in: read, opened, handed to the layer it belongs to (handshake
    # plaintext → Tls-Handshake, application data → $c.pend). $false = the connection is
    # finished or broken, $c.err says which.
    function Tls-Record($c) {
        $h = New-Object 'byte[]' 5
        if (-not (Tls-ReadExact $c $h 0 5)) { $c.err = 'eof'; return $false }
        $type = [int]$h[0]
        $len = [int](Rd16BE $h 3)
        # a plaintext record is at most 2^14 bytes, a sealed one carries 17 more
        if ($len -gt 16401) { $c.err = 'record size'; return $false }
        $body = New-Object 'byte[]' $len
        if ($len -gt 0 -and -not (Tls-ReadExact $c $body 0 $len)) { $c.err = 'eof'; return $false }
        if ($c.secure -and $c.hs -ge 1 -and $type -ne 20 -and $type -ne 21) {
            if ($len -lt 17) { $c.err = 'short record'; return $false }
            $st = ChaCha-State $c.sKey $c.sIv $c.sSeq
            $c.sSeq = $c.sSeq + [uint64]1
            if (-not (Aead-Open $st $body 0 ($len - 16) $h 5 $body ($len - 16))) { $c.err = 'bad tag'; return $false }
            $type = [int]$body[($len - 17)]
            $len = $len - 17
        }
        if ($type -eq 22) { return (Tls-Handshake $c $body 0 $len) }
        if ($type -eq 23) {
            if ($c.hs -ne 2) { $c.err = 'early data'; return $false }
            $c.pend = Slice $body 0 $len
            $c.poff = 0
            return $true
        }
        if ($type -eq 20) { return $true }
        if ($type -eq 21) {
            # close_notify (warning, 0) is an orderly shutdown; every other alert is a failure
            $c.err = 'alert'
            if ($len -ge 2) { $c.err = ('alert ' + [int]$body[0] + ' ' + [int]$body[1]) }
            return $false
        }
        $c.err = 'record type'
        return $false
    }

    # ── handshake messages ────────────────────────────────────────────────────────
    # Handshake plaintext (one record's worth) joins the pending bytes, then every
    # complete message in there is handled: messages may be split across records or
    # packed several to one.
    function Tls-Handshake($c, [byte[]]$data, [int]$off, [int]$len) {
        $c.hb = Join-Bytes @($c.hb, (Slice $data $off $len))
        while ($c.hb.Length -ge 4) {
            $ml = [int](Rd24BE $c.hb 1)
            if ($ml -gt 262144) { $c.err = 'handshake size'; return $false }
            if ($c.hb.Length -lt (4 + $ml)) { return $true }
            if (-not (Tls-Message $c (Slice $c.hb 0 (4 + $ml)))) { return $false }
            $c.hb = Slice $c.hb (4 + $ml) ($c.hb.Length - 4 - $ml)
        }
        return $true
    }
    function Tls-Message($c, [byte[]]$m) {
        $mt = [int]$m[0]
        if ($c.hs -eq 2) {
            # after the handshake only NewSessionTicket can arrive, and it is of no use here
            if ($mt -eq 4) { return $true }
            $c.err = 'late handshake message'
            return $false
        }
        if ($mt -eq 2) {
            if ($c.hs -ne 0) { $c.err = 'second ServerHello'; return $false }
            Tr-Add $c $m
            return (Tls-ServerHello $c $m)
        }
        if ($c.hs -ne 1) { $c.err = 'unexpected handshake message'; return $false }
        if ($mt -eq 20) {
            # verify_data = HMAC(finished_key, Transcript-Hash(CH ... CertificateVerify)):
            # the transcript WITHOUT the Finished itself. It joins the transcript
            # afterwards - the application secrets and the client Finished hash it.
            if ($ml -ne 32) { $c.err = 'server Finished'; return $false }
            $v = Tls-Verify $c.svSecret (Tls-TrHash $c)
            for ($i = 0; $i -lt 32; $i++) { if ($v[$i] -ne $m[(4 + $i)]) { $c.err = 'server Finished'; return $false } }
            Tr-Add $c $m
            return (Tls-Finish $c (Tls-TrHash $c))
        }
        # EncryptedExtensions, Certificate, CertificateVerify: transcript only
        if ($mt -eq 8 -or $mt -eq 11 -or $mt -eq 15) { Tr-Add $c $m; return $true }
        $c.err = 'unexpected handshake message'
        return $false
    }
    function Tls-ServerHello($c, [byte[]]$m) {
        # legacy version, Random, session id echo, cipher suite, compression method
        $p = 38
        $p += 1 + [int]$m[$p]
        $p += 3
        $ver = 0; $grp = 0; $klen = 0; $koff = 0
        if ($p + 2 -le $m.Length) {
            $end = $p + 2 + [int](Rd16BE $m $p)
            $p += 2
            if ($end -gt $m.Length) { $c.err = 'ServerHello extensions'; return $false }
            while ($p + 4 -le $end) {
                $t = [int](Rd16BE $m $p)
                $l = [int](Rd16BE $m ($p + 2))
                $q = $p + 4
                if ($q + $l -gt $end) { break }
                if ($t -eq 43 -and $l -ge 2) { $ver = [int](Rd16BE $m $q) }
                if ($t -eq 51 -and $l -ge 4) { $grp = [int](Rd16BE $m $q); $klen = [int](Rd16BE $m ($q + 2)); $koff = $q + 4 }
                $p = $q + $l
            }
        }
        # TLS 1.3, secp256r1, an uncompressed point. (A HelloRetryRequest carries TLS 1.2
        # in supported_versions and fails here.)
        if ($ver -ne 0x0304 -or $grp -ne 23 -or $klen -ne 65 -or ($koff + 65) -gt $m.Length -or $m[$koff] -ne 4) { $c.err = 'ServerHello'; return $false }
        $ikm = New-Object 'byte[]' 32
        if (-not (Ec-Shared $c.priv $m $koff $ikm 0)) { $c.err = 'ECDH'; return $false }
        Tls-Phase $c $ikm (Tls-TrHash $c) 'hs' $true
        Tls-RecordKeys $c
        $c.hs = 1
        return $true
    }
    function Tls-Finish($c, [byte[]]$th) {
        # middlebox compatibility: a ChangeCipherSpec, then the client Finished under the
        # handshake key. Everything after it runs on the application keys, sequences reset.
        if (-not (Tls-SendRecord $c ([byte[]](1)) 0 1 20)) { return $false }
        $msg = Join-Bytes @(([byte[]](20, 0, 0, 32)), (Tls-Verify $c.hsSecret $th))
        if (-not (Tls-SendRecord $c $msg 0 $msg.Length 22)) { return $false }
        Tls-Phase $c (New-Object 'byte[]' 32) $th 'ap' $false
        Tls-RecordKeys $c
        $c.hs = 2
        # the pending handshake bytes stay: a NewSessionTicket may share this record
        $c.tr = $null; $c.priv = $null
        return $true
    }
    function Tls-ClientHello($c, [string]$hname) {
        $kp = Ec-GenKey
        $c.priv = $kp[0]
        $hb = U8 $hname
        $exts = New-Object 'System.Collections.ArrayList'
        # server_name: the extension over a ServerNameList of one host_name entry
        $e = New-Object 'byte[]' (9 + $hb.Length)
        Wr16BE $e 2 ([uint32]($hb.Length + 5))
        Wr16BE $e 4 ([uint32]($hb.Length + 3)); Wr16BE $e 7 ([uint32]$hb.Length)
        CopyBytes $hb 0 $e 9 $hb.Length
        $null = $exts.Add($e)
        # supported_groups: secp256r1
        $e = New-Object 'byte[]' 8
        Wr16BE $e 0 10; Wr16BE $e 2 4; Wr16BE $e 4 2; Wr16BE $e 6 23
        $null = $exts.Add($e)
        # supported_versions: TLS 1.3
        $e = New-Object 'byte[]' 7
        Wr16BE $e 0 43; Wr16BE $e 2 3; $e[4] = 2; $e[5] = 3; $e[6] = 4
        $null = $exts.Add($e)
        # signature_algorithms: PIA's list, ecdsa_secp256r1_sha256 first
        $e = New-Object 'byte[]' 28
        Wr16BE $e 0 13; Wr16BE $e 2 24; Wr16BE $e 4 22
        $sig = @(0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201)
        $i = 0
        while ($i -lt 11) { Wr16BE $e (6 + 2 * $i) ([uint32]$sig[$i]); $i++ }
        $null = $exts.Add($e)
        # key_share: one secp256r1 share, the uncompressed point
        $e = New-Object 'byte[]' 75
        Wr16BE $e 0 51; Wr16BE $e 2 71; Wr16BE $e 4 69; Wr16BE $e 6 23; Wr16BE $e 8 65
        CopyBytes $kp[1] 0 $e 10 65
        $null = $exts.Add($e)
        $ex = Join-Bytes $exts
        $el = New-Object 'byte[]' 2
        Wr16BE $el 0 ([uint32]$ex.Length)
        # legacy_version TLS 1.2 · Random · empty session id · the one suite · null compression
        $body = Join-Bytes @(([byte[]](3, 3)), (Rand-Bytes 32), ([byte[]](0, 0, 2, 19, 3, 1, 0)), $el, $ex)
        $hdr = New-Object 'byte[]' 4
        $hdr[0] = 1
        Wr24BE $hdr 1 ([uint32]$body.Length)
        $msg = Join-Bytes @($hdr, $body)
        Tr-Add $c $msg
        return (Tls-SendRecord $c $msg 0 $msg.Length 22)
    }
    function Tls-Start($c, [string]$hname) {
        if (-not $c.secure) { return $true }
        $c.hb = New-Object 'byte[]' 0
        if (-not (Tls-ClientHello $c $hname)) { return $false }
        while ($c.hs -lt 2) {
            if (-not (Tls-Record $c)) { return $false }
            if ($c.pend) { $c.err = 'early data'; return $false }
        }
        return $true
    }

    # ── the stream the layers above use ───────────────────────────────────────────
    # Conn-Open: socket + handshake. $null on failure.
    function Conn-Open($addr, [int]$port, [bool]$secure, [string]$hname, [int64]$rto) {
        $s = Sock-Create $addr $port
        if (-not $s) { return $null }
        $c = @{ s = $s; secure = $secure; hs = 0; cKey = $null; sKey = $null; cIv = $null; sIv = $null; cSeq = [uint64]0; sSeq = [uint64]0; tr = $null; hb = $null; priv = $null; raw = $null; hsSecret = $null; svSecret = $null; pend = $null; poff = 0; rto = $rto; err = '' }
        if ($secure) {
            $c.tr = New-Object 'System.Collections.ArrayList'
            if (-not (Tls-Start $c $hname)) { Conn-Close $c; return $null }
        }
        return $c
    }
    function Conn-Close($c) { if ($c -and $c.s) { Sock-Close $c.s; $c.s = $null } }
    # $len bytes → the stream, 2^14 to a record on the secure leg. $false = dead.
    function Tls-Write($c, [byte[]]$data, [int]$off, [int]$len) {
        if (-not $c.secure) { if (Sock-Send $c.s $data $off $len) { return $true }; $c.err = 'send'; return $false }
        if ($c.hs -lt 2) { $c.err = 'not ready'; return $false }
        while ($len -gt 0) {
            $n = $len
            if ($n -gt 16384) { $n = 16384 }
            if (-not (Tls-SendRecord $c $data $off $n 23)) { return $false }
            $off += $n; $len -= $n
        }
        return $true
    }
    # Some bytes (at least one) into $data at $off. Returns the count, 0 = orderly close,
    # -1 = broken ($c.err).
    function Tls-Read($c, [byte[]]$data, [int]$off, [int]$len) {
        if ($c.pend) {
            $n = $c.pend.Length - $c.poff
            if ($n -gt $len) { $n = $len }
            CopyBytes $c.pend $c.poff $data $off $n
            $c.poff += $n
            if ($c.poff -ge $c.pend.Length) { $c.pend = $null; $c.poff = 0 }
            return $n
        }
        if (-not $c.secure) {
            $n = Sock-Recv $c.s $data $off $len $c.rto
            if ($n -lt 0) { $c.err = 'recv'; return -1 }
            return $n
        }
        while (Tls-Record $c) {
            if ($c.pend) { return (Tls-Read $c $data $off $len) }
        }
        if ($c.err -eq 'eof' -or $c.err -eq 'closed') { return 0 }
        return -1
    }
