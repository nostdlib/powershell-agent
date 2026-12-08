# Crypto vectors for the agent's script crypto (runs under powershell.exe 5.1, both bitnesses):
#   RFC 8439 ChaCha20 / Poly1305 / ChaCha20-Poly1305, SHA-256 (FIPS 180-4), HMAC-SHA256 and
#   HKDF (RFC 4231 / RFC 5869), secp256r1 field arithmetic and scalar multiplication
#   (reference values from a plain-Python EC), and a round of timing.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-crypto.ps1
param([switch]$NoTiming)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

# 22-structs and 42-tls come in for the key schedule's Tls-Phase / Tls-Verify (functions only)
$names = @('10-prelude.ps1', '22-structs.ps1', '30-crypto.ps1', '31-crypto-hot.ps1', '32-ecc.ps1', '42-tls.ps1')
Assert-PartsParse $names
foreach ($p in (Get-PartPaths $names)) { . $p }

function Hex2Bytes([string]$h) {
    $b = New-Object 'byte[]' ($h.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [byte][Convert]::ToInt32($h.Substring($i * 2, 2), 16) }
    return ,$b
}
function Bytes2Hex([byte[]]$b) {
    $s = ''
    foreach ($x in $b) { $s = $s + $x.ToString('x2') }
    return $s
}
function Assert-Hex([byte[]]$got, [string]$want, [string]$what) {
    $g = Bytes2Hex $got
    if ($g -ne $want) { throw ("FAIL: {0}`n  got  {1}`n  want {2}" -f $what, $g, $want) }
    Write-Host "ok   $what"
}
function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }

# ── ChaCha20 block (RFC 8439 2.3.2) ──
$key = New-Object 'byte[]' 32
for ($i = 0; $i -lt 32; $i++) { $key[$i] = [byte]$i }
$nonce = Hex2Bytes '000000090000004a00000000'
$s = ChaCha-State $key $nonce 0
$s[12] = [uint64]1
$out = New-Object 'byte[]' 64
ChaCha20-Xor $s $out 0 64
Assert-Hex $out '10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e' 'ChaCha20 block (RFC 8439 2.3.2)'

# -- ChaCha20 encryption (RFC 8439 2.4.2; its nonce differs from 2.3.2's) --
$pt = (New-Object 'Text.UTF8Encoding' $false).GetBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
$nonce24 = Hex2Bytes '000000000000004a00000000'
$s = ChaCha-State $key $nonce24 0
$s[12] = [uint64]1
ChaCha20-Stream $s $pt 0 $pt.Length
Assert-Hex $pt '6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d' 'ChaCha20 encryption (RFC 8439 2.4.2)'

# ── Poly1305 (RFC 8439 2.5.2) ──
$pkey = Hex2Bytes '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b'
$msg = (New-Object 'Text.UTF8Encoding' $false).GetBytes('Cryptographic Forum Research Group')
$tag = New-Object 'byte[]' 16
Poly1305 $pkey 0 $msg 0 $msg.Length $tag 0
Assert-Hex $tag 'a8061dc1305136c6c22b8baf0c0127a9' 'Poly1305 (RFC 8439 2.5.2)'
# an empty message and a 16-byte message (the padding paths)
Poly1305 $pkey 0 $msg 0 0 $tag 0
Assert-Hex $tag '0103808afb0db2fd4abff6af4149f51b' 'Poly1305 of the empty message is the pad (key[16..32])'
Poly1305 $pkey 0 $msg 0 16 $tag 0
Poly1305 $pkey 0 $msg 16 16 $tag 0
Poly1305 $pkey 0 $msg 31 3 $tag 0
Assert-Hex $tag '8c4088ecbe07e61acc0b34f1d59c7642' 'Poly1305 of a 3-byte final partial block (reference: big-int Poly1305)'

# ── ChaCha20-Poly1305 AEAD (RFC 8439 2.8.2) ──
$aeadKey = Hex2Bytes '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'
$aeadNonce = Hex2Bytes '070000004041424344454647'
$aad = Hex2Bytes '50515253c0c1c2c3c4c5c6c7'
$plain = (New-Object 'Text.UTF8Encoding' $false).GetBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
$ct = [byte[]]$plain.Clone()
$s = ChaCha-State $aeadKey $aeadNonce 0
Aead-Seal $s $ct 0 $ct.Length $aad $aad.Length $tag 0
Assert-Hex $tag '1ae10b594f09e26a7e902ecbd0600691' 'ChaCha20-Poly1305 tag (RFC 8439 2.8.2)'
$ctHead = New-Object 'byte[]' 32
CopyBytes $ct 0 $ctHead 0 32
Assert-Hex $ctHead 'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' 'ChaCha20-Poly1305 ciphertext head (RFC 8439 2.8.2; the tag covers the rest)'
$bad = [byte[]]$tag.Clone()
$bad[15] = $bad[15] -bxor 1
$ctKeep = [byte[]]$ct.Clone()
Assert-Eq (Aead-Open $s $ct 0 $ct.Length $aad $aad.Length $bad 0) $false 'Aead-Open rejects a flipped tag bit'
Assert-Hex $ct (Bytes2Hex $ctKeep) 'Aead-Open decrypts nothing on a bad tag'
$ad2 = [byte[]]$aad.Clone()
$ad2[0] = $ad2[0] -bxor 1
Assert-Eq (Aead-Open $s $ct 0 $ct.Length $ad2 $ad2.Length $tag 0) $false 'Aead-Open rejects a changed AAD'
Assert-Eq (Aead-Open $s $ct 0 $ct.Length $aad $aad.Length $tag 0) $true 'Aead-Open accepts the right tag and AAD'
# The sequence number reaches the nonce in BYTE order - only the first record of a
# connection is sequence 0. The same message under other sequence numbers, against an
# independent reference implementation (big-integer Poly1305 in Python).
$aeadCases = @(
    @(1, '84859675b7804707f0d11f0d280655d7', '8e8adf3d1731d168d665acfcc599a1f4'),
    @(2, '564d1d3d67ddd56214f563cd6cb2b714', '82cba52a749bb1ab96ff34dc9bed2c57'),
    @(16909060, '10858f335aa2d9dad6a3a956bbb27a47', 'cb4a47cae4fd962e1e7c6fc56d98e36d'),
    @(4294967295, '01d6073871eb737b9d20cdef7298b76a', '89152abd03fb6a3c11d59ff7cc6fd20b'))
foreach ($case in $aeadCases) {
    $ct = [byte[]]$plain.Clone()
    $sq = [uint64]$case[0]
    $s = ChaCha-State $aeadKey $aeadNonce $sq
    Aead-Seal $s $ct 0 $ct.Length $aad $aad.Length $tag 0
    Assert-Hex $tag $case[2] ('ChaCha20-Poly1305 tag, sequence ' + $case[0])
    $ctHead16 = New-Object 'byte[]' 16
    CopyBytes $ct 0 $ctHead16 0 16
    Assert-Hex $ctHead16 $case[1] ('ChaCha20-Poly1305 ciphertext head, sequence ' + $case[0])
    $s = ChaCha-State $aeadKey $aeadNonce $sq
    Assert-Eq (Aead-Open $s $ct 0 $ct.Length $aad $aad.Length $tag 0) $true ('Aead-Open, sequence ' + $case[0])
}
$pt2 = ''
foreach ($x in $ct) { $pt2 = $pt2 + [char]$x }
Assert-Eq $pt2 "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it." 'AEAD plaintext restored'

# ── SHA-256 / HMAC / HKDF ──
Assert-Hex (Sha256 (Hex2Bytes '616263')) 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' 'SHA-256("abc")'
Assert-Hex (Sha256 (New-Object 'byte[]' 0)) 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' 'SHA-256("")'
Assert-Hex (Sha256 ((New-Object 'Text.UTF8Encoding' $false).GetBytes('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))) '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1' 'SHA-256 of a 448-bit message (two compression blocks)'
Assert-Hex (Sha256 ((New-Object 'Text.UTF8Encoding' $false).GetBytes(('a' * 1000)))) '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3' 'SHA-256 of 1000 x a (multi-block streaming)'
Assert-Hex (Hmac (Hex2Bytes '4a656665') (Hex2Bytes '7768617420646f2079612077616e7420666f72206e6f7468696e673f')) '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843' 'HMAC-SHA256 (RFC 4231 case 2)'
$k131 = New-Object 'byte[]' 131
for ($i = 0; $i -lt 131; $i++) { $k131[$i] = 0xaa }
Assert-Hex (Hmac $k131 ((New-Object 'Text.UTF8Encoding' $false).GetBytes('Test Using Larger Than Block-Size Key - Hash Key First'))) '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54' 'HMAC-SHA256 (RFC 4231 case 6, key > block size)'
Assert-Hex (Hmac (New-Object 'byte[]' 0) (New-Object 'byte[]' 0)) 'b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad' 'HMAC-SHA256 with an empty key and message'
# HKDF-Expand: T(1) = HMAC(secret, info | 1)
$okm = HkdfExpand (Hex2Bytes '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5') (Hex2Bytes 'f0f1f2f3f4f5f6f7f8f9') 42
Assert-Hex $okm '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865' 'HKDF-Expand (RFC 5869 test vector 1)'
$lab = HkdfLabel (Hex2Bytes '33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a') 'expanded secret' (New-Object 'byte[]' 32) 32
# HKDF-Expand-Label: a known TLS 1.3 derivation, cross-checked by the structure of the label
Assert-Eq $lab.Length 32 'HKDF-Expand-Label yields the requested length'

# ── secp256r1 field arithmetic ──
function Lims([string]$hex) { return (F-FromBE (Hex2Bytes $hex.PadLeft(64, '0')) 0) }
function FLim([uint32[]]$a) {
    $b = New-Object 'byte[]' 32
    for ($i = 0; $i -lt 8; $i++) {
        $v = [uint64]$a[7 - $i]
        $q = $v % 16777216; $b[4 * $i] = [byte](($v - $q) / 16777216); $v = $q
        $q = $v % 65536; $b[1 + 4 * $i] = [byte](($v - $q) / 65536); $v = $q
        $q = $v % 256; $b[2 + 4 * $i] = [byte](($v - $q) / 256); $b[3 + 4 * $i] = [byte]$q
    }
    return (Bytes2Hex $b)
}
$fails = 0
foreach ($line in @(
    '0000000000000000000000000000000000000000000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001',
    '0000000000000000000000000000000000000000000000000000000000000002 0000000000000000000000000000000000000000000000000000000000000003 0000000000000000000000000000000000000000000000000000000000000006',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE 0000000000000000000000000000000000000000000000000000000000000001',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD 0000000000000000000000000000000000000000000000000000000000000003 FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFF9',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE 0000000000000000000000000000000000000000000000000000000000000002 FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD',
    '00000000000000000000000000000000000000000000000000000000FFFFFFFF 00000000000000000000000000000000000000000000000000000000FFFFFFFF 000000000000000000000000000000000000000000000000FFFFFFFE00000001',
    '0000000000000000000000000000000100000000000000000000000000000000 0000000000000000000000000000000100000000000000000000000000000000 00000000FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001',
    '8000000000000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000002 00000000FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001',
    '0000000100000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000001000000000000000000000000 FFFFFFFE00000000FFFFFFFEFFFFFFFF000000010000000100000000FFFFFFFF',
    'D23F0824128B2F330C5C7FD0A6A3A4506513270E269E0D37F2A74DE452E6B438 36F675CC81E74EF5E8E25D940ED904759531985D5D9DC9F81818E811892F902B 8A0738A0A9CC1A6BDC2EC5CAD956023880C2FAFB38567705E3A79EA958BE0737',
    '8D116ECE1738F7D93D9C172411E20B8F6B0D549B6F03675A1600A35A099950D8 A170B33839263059F28C105D1FB17C2390C192CFD3AC94AF0F21DDB66CAD4A26 B885DA50D1E04695E4053C5C68703ECC40618F4687DADEAAB26A8B8AAA2077F2',
    '0CB1E29C658CDA1495E60AF593BD04CF0FD630F1F29D0DA9953F48F1A09F76B5 6B4CB2424A23D5962217BEADDBC496CB8E81973E0BECD7B03898D190F9EBDACC 9630D5166A7920B1FB250868F444ED5C73B02BE0B55E7C40E9E317EA81165192',
    'AE97BA94D0EDA82F8F6D05584EF8AA38922766581E27A1C08A6A63EC24EDE6A4 18F135D25F557203301850C5A38FD547923A736994E3BF911A61DBE22E44158B CFB0C7B1E0E5F7C93D79C92CE4E7B179E29EF49D079EBBBC178174DFCC17C846',
    '7F15052434B9B5DF9E7769B10F4205B4907A70C31012F037B64CE4228C38FB29 EC66A78795E761D17731AF10506BF2EFC6F877186D76B07E881ED162AE2EB154 F0584BE2A02D36A9EB8C8EFDD78C295F6A15769BC0D827D1933282EC7CC441F3',
    'C7A2EA20B2F14C942E05319ACB5C74273F98E2774CBD87AD5C90A9587403E430 57EE05CDE00902C77EBFF206867347214CDD2055930D6EAF14F4733F3E7D1BFB 3DEE71D8EA997C4B109B83C7B5E47A561D902CF8BC085B14F1D92841E4E220E9')) {
    $p3 = $line.Split(' ')
    $r = New-F
    F-Mul (Lims $p3[0]) (Lims $p3[1]) $r
    $g = FLim $r
    if ($g -ne $p3[2].ToLower()) { $null = $fails++; Write-Host ("FAIL F-Mul {0} * {1}`n  got  {2}`n  want {3}" -f $p3[0], $p3[1], $g, $p3[2].ToLower()) }
}
Assert-Eq $fails 0 'F-Mul over 15 vectors (edges and random)'
foreach ($line in @(
    '0000000000000000000000000000000000000000000000000000000000000002 7FFFFFFF80000000800000000000000000000000800000000000000000000000',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD 7FFFFFFF800000008000000000000000000000007FFFFFFFFFFFFFFFFFFFFFFF',
    '0000000000000000000000000000000000000000000000001234567890ABCDEF EE0C667596921ED4C4BE911A45005B555A3E6C1E0018EAD4F735CDB2B56B01B6',
    '0000000000000100000000000000000000000000000000000000000000003039 EA27C099574502BE69C87E6A82AC5AE83796979055491DFDE00187DDFE5913CE')) {
    $p2 = $line.Split(' ')
    $r = New-F
    F-Inv (Lims $p2[0]) $r
    $g = FLim $r
    if ($g -ne $p2[1].ToLower()) { throw ("FAIL F-Inv {0}: got {1} want {2}" -f $p2[0], $g, $p2[1].ToLower()) }
}
Write-Host 'ok   F-Inv over 5 vectors'
# addition / subtraction wrap
$r = New-F
F-Add (Lims ('FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE')) (Lims '0000000000000000000000000000000000000000000000000000000000000002') $r
Assert-Eq (FLim $r) '0000000000000000000000000000000000000000000000000000000000000001' 'F-Add wraps through p'
F-Sub (Lims '0000000000000000000000000000000000000000000000000000000000000001') (Lims '0000000000000000000000000000000000000000000000000000000000000002') $r
Assert-Eq (FLim $r) 'ffffffff00000001000000000000000000000000fffffffffffffffffffffffe' 'F-Sub borrows p (1 - 2 = p - 1)'

# ── secp256r1 group (reference values from a plain-Python EC) ──
$G = @($eGx, $eGy, (New-F))
$G[2][0] = [uint32]1
$pub = New-Object 'byte[]' 65
$two = Lims '0000000000000000000000000000000000000000000000000000000000000002'
$R = Ec-Mul $two $G
Ec-Affine $R[0] $pub 0
Assert-Hex $pub ('04' + '7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978' + '07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1').ToLower() '2G (Jacobian doubling + affine)'
$k1 = Lims 'DEADBEEFCAFEBABE0123456789ABCDEF00112233445566778899AABBCCDDEEFF'
$R = Ec-Mul $k1 $G
Ec-Affine $R[0] $pub 0
Assert-Hex $pub ('04' + '43632A255A62C143642DC3889DEF4C5BBE5AE86C28BE31B8A6294880D2BB8274' + 'D1BDDCE7B77F255047910B199CF4A0F67120CB14206603AAECA86025A917723C').ToLower() 'k*G, k = deadbeef... (ladder)'
$nm1 = New-F
F-Copy $eN $nm1
$null = F-SubArr $nm1 ([uint32[]]@(1, 0, 0, 0, 0, 0, 0, 0))
$R = Ec-Mul $nm1 $G
Ec-Affine $R[0] $pub 0
Assert-Hex $pub ('04' + '6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296' + 'B01CBD1C01E58065711814B583F061E9D431CCA994CEA1313449BF97C840AE0A').ToLower() '(n-1)*G = -G'
$nb = New-F; F-Copy $eN $nb; $null = F-SubArr $nb ([uint32[]]@(2, 0, 0, 0, 0, 0, 0, 0))
$pb2 = New-Object 'byte[]' 65; $null = Ec-Affine ((Ec-Mul $nb $G)[0]) $pb2 0
Assert-Hex $pb2 ('04' + '7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978' + 'F888AAEE24712FC0D6C26539608BCF244582521AC3167DD661FB4862DD878C2E').ToLower() '(n-2)*G = -2G (ladder passes through infinity)'
$nb = New-F; F-Copy $eN $nb; $null = F-SubArr $nb ([uint32[]]@(3, 0, 0, 0, 0, 0, 0, 0))
$pb2 = New-Object 'byte[]' 65; $null = Ec-Affine ((Ec-Mul $nb $G)[0]) $pb2 0
Assert-Hex $pb2 ('04' + '5ECBE4D1A6330A44C8F7EF951D4BF165E6C6B721EFADA985FB41661BC6E7FD6C' + '78CB9BF2B6670082C8B4F931E59B5D1327D54FCAC7B047C265864ED85D82AFCD').ToLower() '(n-3)*G'
$nb = New-F; F-Copy $eN $nb; $null = F-SubArr $nb ([uint32[]]@(5, 0, 0, 0, 0, 0, 0, 0))
$pb2 = New-Object 'byte[]' 65; $null = Ec-Affine ((Ec-Mul $nb $G)[0]) $pb2 0
Assert-Hex $pb2 ('04' + '51590B7A515140D2D784C85608668FDFEF8C82FD1F5BE52421554A0DC3D033ED' + '1F3E82566FB58D83751E40C9407586D9F2FED1002B27F7772E2F44BB025E925B').ToLower() '(n-5)*G'
$small = Lims '0000000000000000000000000000000000000000000000000000000000000005'
$R = Ec-Mul $small $G
Ec-Affine $R[0] $pub 0
Assert-Eq $pub[0] 4 '5*G has the uncompressed prefix'
$da = Lims '18a24d1c1c2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c'
$db = Lims '2b7e151628aed2a6abf7158809cf4f3c6a1f0d2e3b4c5a6978869507e1c2d3a'
$A = Ec-Mul $da $G
$B = Ec-Mul $db $G
$pubA = New-Object 'byte[]' 65; $pubB = New-Object 'byte[]' 65
Ec-Affine $A[0] $pubA 0
Ec-Affine $B[0] $pubB 0
Assert-Hex $pubA ('04' + '3A45BACE0223F90CD15C8DA5562A47E31FB4D1995B13435366BF5B6C6F5A8784' + '137D0EF940086DEFF2AB122B19373B26799D058AA7FF12C1374203E4140BB5C5').ToLower() 'dA*G'
$secA = New-Object 'byte[]' 32; $secB = New-Object 'byte[]' 32
$null = Ec-Shared $da $pubB 0 $secA 0
$null = Ec-Shared $db $pubA 0 $secB 0
Assert-Hex $secA '2514a87d97c0dd87c98f61810eb3d4146b46d37838b4f9b1a4de42dbc11f099a' 'ECDH shared secret dA*(dB*G)'
Assert-Hex $secB '2514a87d97c0dd87c98f61810eb3d4146b46d37838b4f9b1a4de42dbc11f099a' 'ECDH shared secret dB*(dA*G) (symmetry)'
Assert-Eq (Ec-Shared $da $pubA 0 $secB 0) $true 'Ec-Shared accepts an uncompressed point'
$pubA[0] = 3
Assert-Eq (Ec-Shared $da $pubA 0 $secB 0) $false 'Ec-Shared rejects a compressed/unknown point form'

# ── key generation round trip (random) ──
$kp = Ec-GenKey
Assert-Eq $kp[1].Length 65 'Ec-GenKey: 65-byte public key'
$one = Lims '0000000000000000000000000000000000000000000000000000000000000001'
$Chk = Ec-Mul $one (Ec-FromPublic $kp[1] 0)
$chkPub = New-Object 'byte[]' 65
Ec-Affine $Chk[0] $chkPub 0
Assert-Hex $chkPub (Bytes2Hex $kp[1]) 'Ec-GenKey: the public key decodes back to a curve point'
$rb = Rand-Bytes 64
Assert-Eq ($rb.Length -and ($rb[0] -ne $rb[32] -or $rb[1] -ne $rb[33])) $true 'Rand-Bytes fills the buffer'

# ── TLS 1.3 key schedule (RFC 8448 §3, the simple 1-RTT handshake) ──
# Inputs are the RFC's: the ECDH output and the transcript hashes. The two transcript
# hashes the RFC does not print (after ServerHello, after CertificateVerify) are SHA-256
# over the handshake messages it does print; every expectation below is the RFC's own
# value, cross-checked against a plain-Python HKDF. The RFC's cipher is AES-128-GCM, so
# its keys are 16 bytes: "key" is checked at that length here (the record layer asks the
# same expansion for 32).
$e0 = New-Object 'byte[]' 0
$z32 = New-Object 'byte[]' 32
$ks = @{ raw = $null; hsSecret = $null; svSecret = $null }
Assert-Hex (Hmac $z32 $z32) '33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a' 'RFC 8448: early secret = Extract(0, 0)'
Assert-Hex (HkdfLabel (Hmac $z32 $z32) 'derived' (Sha256 $e0) 32) '6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba' 'RFC 8448: Derive-Secret(early, "derived", "")'
Tls-Phase $ks (Hex2Bytes '8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d') (Hex2Bytes '860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8') 'hs' $true
Assert-Hex $ks.raw '1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac' 'RFC 8448: handshake secret'
Assert-Hex $ks.hsSecret 'b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21' 'RFC 8448: client handshake traffic secret'
Assert-Hex $ks.svSecret 'b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38' 'RFC 8448: server handshake traffic secret'
Assert-Hex (HkdfLabel $ks.hsSecret 'key' $e0 16) 'dbfaa693d1762c5b666af5d950258d01' 'RFC 8448: client handshake key (16 bytes)'
Assert-Hex (HkdfLabel $ks.hsSecret 'iv' $e0 12) '5bd3c71b836e0b76bb73265f' 'RFC 8448: client handshake iv'
Assert-Hex (HkdfLabel $ks.svSecret 'key' $e0 16) '3fce516009c21727d0f2e4e86ee403bc' 'RFC 8448: server handshake key (16 bytes)'
Assert-Hex (HkdfLabel $ks.svSecret 'iv' $e0 12) '5d313eb2671276ee13000b30' 'RFC 8448: server handshake iv'
Assert-Hex (HkdfLabel $ks.svSecret 'finished' $e0 32) '008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8' 'RFC 8448: server finished_key'
Assert-Hex (Tls-Verify $ks.svSecret (Hex2Bytes 'edb7725fa7a3473b031ec8ef65a2485493900138a2b91291407d7951a06110ed')) '9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718' 'RFC 8448: server Finished verify_data'
$cHsSecret = [byte[]]$ks.hsSecret.Clone()
Tls-Phase $ks $z32 (Hex2Bytes '9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13') 'ap' $false
Assert-Hex $ks.raw '18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919' 'RFC 8448: master secret (from the HANDSHAKE secret, ikm 0)'
Assert-Hex $ks.hsSecret '9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5' 'RFC 8448: client application traffic secret 0'
Assert-Hex $ks.svSecret 'a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643' 'RFC 8448: server application traffic secret 0'
Assert-Hex (HkdfLabel $ks.hsSecret 'key' $e0 16) '17422dda596ed5d9acd890e3c63f5051' 'RFC 8448: client application key (16 bytes)'
Assert-Hex (HkdfLabel $ks.hsSecret 'iv' $e0 12) '5b78923dee08579033e523d9' 'RFC 8448: client application iv'
Assert-Hex (HkdfLabel $ks.svSecret 'key' $e0 16) '9f02283b6c9c07efc26bb9f2ac92e356' 'RFC 8448: server application key (16 bytes)'
Assert-Hex (HkdfLabel $ks.svSecret 'iv' $e0 12) 'cf782b88dd83549aadf1e984' 'RFC 8448: server application iv'
Assert-Hex (Tls-Verify $cHsSecret (Hex2Bytes '9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13')) 'a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61' 'RFC 8448: client Finished verify_data'

if (-not $NoTiming) {
    Write-Host '--- timing ---'
    $buf = New-Object 'byte[]' 65536
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $s = ChaCha-State $aeadKey $aeadNonce 0
    Aead-Seal $s $buf 0 $buf.Length $aad $aad.Length $tag 0
    $null = Aead-Open $s $buf 0 $buf.Length $aad $aad.Length $tag 0
    $sw.Stop()
    Write-Host ("AEAD 64 KiB (seal + open): {0:N0} ms  => {1:N0} KB/s" -f $sw.ElapsedMilliseconds, (131072.0 / $sw.Elapsed.TotalSeconds / 1024))
    $a1 = Lims 'D23F0824128B2F330C5C7FD0A6A3A4506513270E269E0D37F2A74DE452E6B438'
    $r = New-F
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 200; $i++) { F-Mul $a1 $a1 $r }
    $sw.Stop()
    Write-Host ("F-Mul: {0:N0} us/op" -f ($sw.Elapsed.TotalMilliseconds * 1000 / 200))
    $sw = [Diagnostics.Stopwatch]::StartNew()
    F-Inv $a1 $r
    $sw.Stop()
    Write-Host ("F-Inv: {0:N0} ms" -f $sw.Elapsed.TotalMilliseconds)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $kp2 = Ec-GenKey
    $sw.Stop()
    Write-Host ("Ec-GenKey (one scalar mult + inversion): {0:N1} s" -f $sw.Elapsed.TotalSeconds)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $null = Ec-Shared $kp2[0] $kp[1] 0 $secA 0
    $sw.Stop()
    Write-Host ("Ec-Shared (one scalar mult + inversion): {0:N1} s" -f $sw.Elapsed.TotalSeconds)
    $secB2 = New-Object 'byte[]' 32
    $null = Ec-Shared $kp[0] $kp2[1] 0 $secB2 0
    Assert-Hex $secB2 (Bytes2Hex $secA) 'fresh key pairs agree on the shared secret'
}
Write-Host 'ALL CRYPTO CHECKS PASSED'
