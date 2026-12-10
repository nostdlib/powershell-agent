# Kernel probe: the C# agent's PEB chain from PowerShell, on the real host.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-kernel.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1')
Assert-PartsParse $names

function Read-WStr([IntPtr]$p, [int]$max) {
    $b = New-Object 'byte[]' $max
    MemRdBytes $p $b $max
    $n = 0
    while ($n -lt $max -and ($b[$n] -ne 0 -or $b[$n + 1] -ne 0)) { $n = $n + 2 }
    return (S16 $b 0 $n)
}
# Test-side stand-ins for two helpers the agent itself no longer carries (a function nothing
# in a flavor calls does not ship): a NUL-terminated UTF-16LE string in unmanaged memory, and
# a committed+reserved block through NtAllocateVirtualMemory - the shape the 0x0C arm stages
# its image with, which Nt-Free then releases.
function Test-WStr([string]$s) {
    $b = U16 $s
    $p = MemAlloc ($b.Length + 2)
    MemWrBytes $p 0 $b
    MemWr16 $p $b.Length 0
    return $p
}
function Test-VirtualAlloc([uint64]$size, [uint32]$prot) {
    $base = New-Object 'byte[]' $ptrSize
    $sz = New-Object 'byte[]' $ptrSize
    CopyBytes (U64Bytes $size) 0 $sz 0 $ptrSize
    $st = [int](Nc $K.avm @([IntPtr](-1), [byte[]]$base, [IntPtr]::Zero, [byte[]]$sz, [uint32]12288, [uint32]$prot))
    if ($st -lt 0) { return [IntPtr]::Zero }
    return (RdPtr $base 0)
}
# One NtFreeVirtualMemory call in one shape - the raw syscall, not the agent's Nt-Free:
# without the ZeroBits slot ($noZero), or with it.
function Test-FreeShape([IntPtr]$p, [bool]$noZero) {
    $base = New-Object 'byte[]' $ptrSize
    $sz = New-Object 'byte[]' $ptrSize
    CopyBytes (U64Bytes (PtrToU64 $p)) 0 $base 0 $ptrSize
    if ($noZero) { return [int](Nc $K.fvm4 @([IntPtr](-1), [byte[]]$base, [byte[]]$sz, [uint32]32768)) }
    return [int](Nc $K.fvm5 @([IntPtr](-1), [byte[]]$base, [IntPtr]::Zero, [byte[]]$sz, [uint32]32768))
}
# The State word NtQueryVirtualMemory reports for an address (MEM_COMMIT = 0x1000, MEM_FREE = 0x10000).
function Test-MemState([IntPtr]$p) {
    $mbi = New-Object 'byte[]' 64
    $oRegion = 24; $oState = 32; $oProtect = 36; $oType = 40
    if (-not $is64) {
        $oRegion = 12; $oState = 16; $oProtect = 20; $oType = 24
        $st0 = [int](Nc $K.qvm @([IntPtr](-1), [IntPtr]65536, 0, [byte[]]$mbi, [uint32]64, [IntPtr]::Zero))
        if ($st0 -ge 0) {
            $sb = RdU32 $mbi 20
            if ($sb -eq [uint32]4096 -or $sb -eq [uint32]8192 -or $sb -eq [uint32]65536) { $oRegion = 16; $oState = 20; $oProtect = 24; $oType = 28 }
        }
    }
    $st = [int](Nc $K.qvm @([IntPtr](-1), [IntPtr]$p, 0, [byte[]]$mbi, [uint32]64, [IntPtr]::Zero))
    if ($st -lt 0) { return 0 }
    return (RdU32 $mbi $oState)
}
foreach ($p in (Get-PartPaths $names)) { . $p }

$sw = [Diagnostics.Stopwatch]::StartNew()
Assert-True (Init-Ntdll) 'Init-Ntdll (seed, exports, RWX scan, TEB stub, PEB)'
$tInit = $sw.ElapsedMilliseconds
Init-Ntbind
Write-Host ("init {0} ms, bind {1} ms; exports hashed: {2}" -f $tInit, ($sw.ElapsedMilliseconds - $tInit), $exports.Count)

# ── the module list the honest way, for cross-checks ──
$mods = [Diagnostics.Process]::GetCurrentProcess().Modules
$nt = $null; $k32 = $null
foreach ($m in $mods) {
    if ($m.ModuleName -ieq 'ntdll.dll') { $nt = $m }
    if ($m.ModuleName -ieq 'kernel32.dll') { $k32 = $m }
}
Write-Host ("ntdll 0x{0:X} (Process.Modules 0x{1:X})  rwx 0x{2:X}  teb 0x{3:X}  peb 0x{4:X}" -f $script:ntdll.ToInt64(), $nt.BaseAddress.ToInt64(), $script:rwx.ToInt64(), $script:teb.ToInt64(), $script:peb.ToInt64())
Assert-True ($script:ntdll -eq $nt.BaseAddress) 'ntdll base from the PEB walk equals Process.Modules'
$k32b = Get-ModuleBaseFromPeb (Hash-Str 'kernel32.dll')
Assert-True ($k32b -eq $k32.BaseAddress) 'loader walk finds kernel32.dll by name hash'

# ── the TEB stub against NtQueryInformationProcess(ProcessBasicInformation) ──
$pbi = New-Object 'byte[]' (6 * $ptrSize)
$st = [int](Nc $K.qip @([IntPtr](-1), 0, [byte[]]$pbi, [uint32]$pbi.Length, [IntPtr]::Zero))
Assert-True ($st -ge 0) 'NtQueryInformationProcess(ProcessBasicInformation) succeeds'
$peb2 = RdPtr $pbi $ptrSize
Assert-True ($peb2 -eq $script:peb) 'PEB from the TEB stub equals PebBaseAddress'
Write-Host ("PEB OS version {0}.{1} build {2}" -f (MemRd32 $script:peb (Off-Peb 280 164)), (MemRd32 $script:peb (Off-Peb 284 168)), (MemRd16 $script:peb (Off-Peb 288 172)))

# ── a real syscall through an emitted delegate ──
$spi = New-Object 'byte[]' 16
$st = [int](Nc $K.qsi @(1, [byte[]]$spi, [uint32]16, [IntPtr]::Zero))
Assert-True ($st -ge 0) 'NtQuerySystemInformation(SystemProcessorInformation) through a delegate'
Write-Host ("SystemProcessorInformation: arch {0} (9 x64, 0 x86, 12 arm64), level {1}" -f (RdU16 $spi 0), (RdU16 $spi 2))
$imgBase = MemRdPtr $script:peb (Off-Peb 16 8)
$lfOff = MemRd32 $imgBase 60
Write-Host ("host image 0x{0:X}: machine 0x{1:X4}" -f $imgBase.ToInt64(), (MemRdU16 (PtrAdd $imgBase ($lfOff + 4)) 0))
$rootPtr = [IntPtr](Nc $K.root @())
Write-Host ("RtlGetNtSystemRoot -> {0}" -f (Read-WStr $rootPtr 64))

# ── registry through ntdll: the console code page (OBJECT_ATTRIBUTES/UNICODE_STRING in
#    one unmanaged block; the registry probe lives in the identity part, this is the raw path)
$oaSize = 48; $usSize = 16
if (-not $is64) { $oaSize = 24; $usSize = 8 }
$oRoot = 8; $oName = 16; $oAttrs = 24
if (-not $is64) { $oRoot = 4; $oName = 8; $oAttrs = 12 }
$blk = MemAlloc ($oaSize + $usSize + $usSize + 8)
try {
    $oa = $blk
    $name = PtrAdd $blk $oaSize
    $keyPath = '\Registry\Machine\SYSTEM\CurrentControlSet\Control\Nls\CodePage'
    $np = Test-WStr $keyPath
    $vp = [IntPtr]::Zero
    try {
        $nl = (U16 $keyPath).Length
        MemWr16 $name 0 $nl
        MemWr16 $name 2 ($nl + 2)
        MemWrPtr $name $ptrSize $np
        MemWr32 $oa 0 $oaSize
        MemWrPtr $oa $oName $name
        MemWr32 $oa $oAttrs 64
        $hk = New-Object 'byte[]' $ptrSize
        $st = [int](Nc $K.okey @([byte[]]$hk, [uint32]131097, [IntPtr]$oa))
        Assert-True ($st -ge 0) ('NtOpenKey(CodePage) succeeds (status 0x{0:X8})' -f $st)
        $key = RdPtr $hk 0
        $vname = PtrAdd $blk ($oaSize + $usSize)
        $vp = Test-WStr 'OEMCP'
        MemWr16 $vname 0 10
        MemWr16 $vname 2 12
        MemWrPtr $vname $ptrSize $vp
        $kvi = New-Object 'byte[]' 128
        $rl = PtrAdd $blk ($oaSize + $usSize + $usSize)   # ResultLength is probed - never NULL
        $st = [int](Nc $K.qvkey @([IntPtr]$key, [IntPtr]$vname, 2, [byte[]]$kvi, [uint32]$kvi.Length, [IntPtr]$rl))
        Assert-True ($st -ge 0) ('NtQueryValueKey(OEMCP) succeeds (status 0x{0:X8})' -f $st)
        # class 2 = KeyValuePartialInformation: TitleIndex, Type, DataLength, then the data
        $dLen = [int](RdU32 $kvi 8)
        Assert-True ($dLen -ge 4 -and $dLen -le 16) 'OEMCP value is a short UTF-16 string'
        Write-Host ("OEMCP = '{0}'" -f (S16 $kvi 12 ($dLen - 2)))
        Nt-Close $key
    } finally { MemFree $np; if ($vp -ne [IntPtr]::Zero) { MemFree $vp } }
} finally { MemFree $blk }

# ── RWX + unmanaged alloc round trip ──
$blk2 = Test-VirtualAlloc 4096 64
Assert-True ($blk2 -ne [IntPtr]::Zero) 'NtAllocateVirtualMemory (commit + reserve, PAGE_EXECUTE_READWRITE)'
Assert-True ((Test-MemState $blk2) -eq 4096) 'the block is committed before the release'
MemWrBytes $blk2 0 ([byte[]](1, 2, 3, 4))
$rb = New-Object 'byte[]' 4
MemRdBytes $blk2 $rb 4
Assert-True ($rb[0] -eq 1 -and $rb[3] -eq 4) 'write/read through Marshal on allocated memory'
# NtFreeVirtualMemory takes two shapes by build - (handle, &base, &size, MEM_RELEASE) and, with
# a ZeroBits slot before the size, (handle, &base, 0, &size, MEM_RELEASE). Which one a build
# takes is observed here, never assumed from its number: on a fresh block the shape the agent
# tries first is called, and when the build does not take it, it must answer an error and leave
# the block committed - which is what lets Nt-Free go on to the other one. (64-bit tries the
# shape without ZeroBits first; 32-bit the one with it unless the build is known to take the
# other - on 32-bit only that wrong call is known to be harmless, so it is the only one made.)
$build = MemRdU16 $script:peb (Off-Peb 288 172)
$probe = Test-VirtualAlloc 4096 64
$noZeroFirst = $is64
if (-not $is64) { $noZeroFirst = $build -ge 20348 }
$usedNoZero = $noZeroFirst
$st = Test-FreeShape $probe $noZeroFirst
if ($st -lt 0) {
    Assert-True ((Test-MemState $probe) -eq 4096) ('the shape this build does not take answers an error and leaves the block committed (0x{0:X8})' -f $st)
    $usedNoZero = -not $noZeroFirst
    $st = Test-FreeShape $probe $usedNoZero
}
Assert-True ($st -ge 0) ('NtFreeVirtualMemory releases the block (0x{0:X8})' -f $st)
Assert-True ((Test-MemState $probe) -eq 65536) 'the address reads MEM_FREE afterwards'
$bits = '32'; if ($is64) { $bits = '64' }
$shape = 'with'; if ($usedNoZero) { $shape = 'without' }
Write-Host ("NtFreeVirtualMemory on build {0} ({1}-bit): the shape {2} ZeroBits" -f $build, $bits, $shape)
if ($is64) {
    # A wrong shape is harmless on both sides on 64-bit: the shape this build does not take,
    # on a fresh block - an error, nothing released.
    $other = Test-VirtualAlloc 4096 64
    $stOther = Test-FreeShape $other (-not $usedNoZero)
    Assert-True ($stOther -lt 0 -and (Test-MemState $other) -eq 4096) ('the other shape answers an error and leaves the block committed (0x{0:X8})' -f $stOther)
}
$stFree = Nt-Free $blk2
Assert-True ($stFree -ge 0) ('Nt-Free answers a success status (0x{0:X8})' -f $stFree)
Assert-True ((Test-MemState $blk2) -eq 65536) 'Nt-Free releases the block (the address reads MEM_FREE afterwards)'
Write-Host 'ALL KERNEL CHECKS PASSED'
