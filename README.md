# powershell-agent

The standalone PowerShell agent for the [C2](https://github.com/mrzaxaryan/C2) platform: a single
`.ps1` file, built from the layered source under [`src/`](src/), that turns its host process
(Windows PowerShell) into a complete implant on its own. It is PIA — the Position-Independent
Agent — transliterated into script: the same bootstrap, the same wire protocol, the same network
posture, with none of PIA's binary. Nothing else is needed on the target: no C# stage, no PIC
stage, no payload download.

It targets **Windows PowerShell 2.0 through 5.1** (the in-box host on Win7–Win11), in both
bitnesses. Every construct is .NET 2.0-safe: no shift operators, no `::new()`, no
`$PSScriptRoot`. PowerShell 7+ is not a target (the 0x0B arm needs `BinaryFormatter`, which
.NET Core blocks; the rest of the agent is unverified there).

## What runs where

| Layer | How |
|---|---|
| Native calls | ntdll exports bound to delegate types **emitted at runtime** — no `DllImport`, no `Add-Type`, no compiler. ntdll's base comes from `Process.Modules`, its exports are found by name hash, and the PEB is reached through the C# agent's chain (a `gs:[0x30]` stub on an RWX page). |
| Bootstrap | `AppBootstrapper`-free: the agent initializes itself — exports table, RWX scan, TEB, PEB — inside `Invoke-Agent`. |
| TCP | `\Device\Afd\Endpoint` opened with `NtCreateFile`, driven by `NtDeviceIoControlFile`. No Winsock. |
| TLS 1.3 | Written in script: `TLS_CHACHA20_POLY1305_SHA256`, secp256r1, the RFC 8446 key schedule. **The server certificate is not verified** (PIA's posture). |
| Name resolution | A name is **dialed by address first**: through five Cloudflare edge addresses, the name riding each dial as SNI and `Host` (the edge serves the listener or refuses the name). Only a name none of them serves is resolved — DNS over HTTPS, against public resolvers reached by IP literal (AAAA, then A). The operating system is never asked for a name. |
| WebSocket | RFC 6455 client in script, `ws://` or `wss://`. |
| Identity | The SMBIOS system UUID, the registry (`MachineGuid`), the PEB's environment and version fields — through ntdll. No WMI, no COM. |
| File manager | `NtQueryDirectoryFile`, `NtReadFile`, `NtWriteFile`, delete-on-close, a streamed SHA-256. Logical drives only; a directory too big for one reply is listed page by page. A drive whose root cannot be opened — an empty optical drive, a card slot with no card — is listed with the serial 0. |
| Screen | PIA's two commands on the bare Win32 surface: `EnumDisplayDevicesW` / `EnumDisplaySettingsW` name the displays, `BitBlt` copies one into a DIB section, the Windows Imaging Component — COM, called on its vtables — encodes the JPEG. The Win32 and COM entry points are bound like ntdll's; a module the process lacks is loaded with `LdrLoadDll`. |
| Shell | A `cmd.exe` on named pipes, started with `NtCreateUserProcess` over a console that has no window; only its two pipe ends are inherited. |
| Crypto | ChaCha20-Poly1305, SHA-256, HMAC, HKDF and secp256r1 in script (SHA-256 and the CSPRNG from mscorlib). The curve work is Jacobian points and a scalar multiplication by 4-bit sliding windows — short, and not constant-time. The TLS key share is made before the connection, so only the shared secret runs while the server waits. |
| Exit | `RtlExitUserProcess(0)` — the process ends inside the agent. |

The source is layered — `src/header.ps1`, then one file per layer under
[`src/parts/`](src/parts/) — and [`build.ps1`](build.ps1) concatenates the fragments **inside**
the one top-level symbol. [`tools/gen_crypto_hot.py`](tools/gen_crypto_hot.py) generates the two
unrolled hot loops (`31-crypto-hot.ps1`): edit the generator, never the generated file.
[`src/legacy-beacon-agent.ps1`](src/legacy-beacon-agent.ps1) is the HTTP-beacon agent this one
replaces, kept as the reference for the 0x0B arm and its field notes; `build.ps1` does not
build it.

## Environment contract

The agent carries **no baked configuration**. Its single input is the process environment:

| Variable | Meaning |
|---|---|
| `W_URL` | The WebSocket listener — the panel's ws-tagged origin (`wss://<listener>/`, with the delivery's identity segment as the path when there is one). Empty or unset ⇒ the agent returns `'fail'`. |

Everything else (identity, machine architecture, OS version) is derived on the target at runtime.
`X-Client-Features` always ships `1f00000000000000` — Shell, FileSystem, Display,
ExploitInsecureDeserialization and UpgradeNative. `X-Client-Id` is `3`
(breed: PowerShell Agent).

**How a name is dialed.** `W_URL`'s host decides the path — nothing is ever asked of the
operating system's resolver:

| The host is | The agent |
|---|---|
| an address literal, or `localhost` / `*.localhost` | dials it: no address list, no lookup |
| any other name | dials it through the **edge addresses first**: `172.66.147.243`, `104.16.6.189`, `162.159.137.1`, `188.114.96.1`, `108.162.192.1`, in that order (`$script:edgeAddrText` in [`src/parts/46-ws.ps1`](src/parts/46-ws.ps1), the one source of the list). Each gets 3 s to accept the connection; the dial is the agent's usual one, with the name as SNI and as `Host`. |
| …and none of them served it | resolves the name over DoH (AAAA, then A) and dials the answer |

A content network's edge answers on any of its addresses and routes by the name: an address
that serves the listener answers the upgrade's `101`; one that does not serve it aborts the TLS
handshake or answers anything but `101` — and a connection that is refused or times out moves
the dial on just the same. Either way the next address is tried, and **only when no address
took the dial** does the resolver run. A listener behind Cloudflare is therefore reached with
**no DNS lookup at all**, on a network that blocks the public DoH resolvers too; a listener
anywhere else pays the five attempts before the resolver runs (the cost table below has both).

What the process remembers, per name:

- an address that took the dial is dialed **first** on every later dial of that name, the rest
  of the list behind it if it stops answering;
- once **every** address has **answered** a name — a complete HTTP reply from each, none the
  upgrade's `101` — the edge demonstrably does not serve it: the list is skipped on that name's
  later dials and the resolver is used directly;
- a dial that falls short of an answer — a connection refused or timed out, a failed handshake,
  no reply — proves nothing about the name (the network may simply not be up yet), so the list
  is tried again on the next dial. A `wss://` listener that is not on Cloudflare is refused at
  the handshake, which is such a case: it pays the five attempts on every dial of the process;
- an address literal or a localhost name touches neither.

**The listener's TLS must offer ChaCha20-Poly1305.** The agent offers the one suite, so a
`wss://` listener needs its TLS terminated by a stack that has it: a CDN edge or reverse
proxy in front of the panel, or the panel on Linux. Kestrel on Windows speaks SChannel, whose
TLS 1.3 has no ChaCha suite — a `wss://` listener terminated directly on a Windows host
refuses this agent's handshake. `ws://` to such a listener works.

## Host contract

`Invoke-Agent` is designed to be **nested inside a host master** — a wrapper script that owns all
window and process manipulation. The agent itself performs none. Concretely:

- It defines exactly one top-level symbol: `function Invoke-Agent { ... }`. Everything else is
  nested inside; nested functions write shared state through `$script:` prefixes.
- The release build prints nothing. Its return value is the one word `'fail'` — the endpoint is
  unset, the native layer could not come up, the first dial failed, or the one re-dial failed.
  The host decides what to do with it.
- The operator's Exit does not return: the agent acknowledges it, tears its shells down and
  ends the process.
- It reads `W_URL` from the process environment, so the host must set it (`$env:W_URL = ...`)
  **before** calling `Invoke-Agent`.

The C2 panel is the reference host — its Windows-Delivery PowerShell generator and its
Persistence Manager both emit `$env:W_URL = '...'`, the agent text verbatim, then
`$null = Invoke-Agent`. The generator's `.ps1` master rides a delivery container like any
other launcher artifact; the Persistence Manager stages it in the registry and re-launches it
at logon.

## Wire contract

Spoken over one WebSocket connection (API 1):

- **The upgrade carries the identity** — `X-Api-Version: 1`, `X-Device-Id` (the machine GUID in
  its dashed lowercase form; omitted when the machine has none), `X-Session-Id` (a fresh GUID per
  process, the same on every re-dial), `X-Device-Name`, `X-User-Id`, `X-Device-Arch`,
  `X-App-Arch`, `X-Platform: Windows`, `X-OS-Version`, `X-OS-Build`, `X-Client-Commit` (when the
  build stamped one), `X-Client-Id: 3`, `X-Client-Features: 1f00000000000000`. Every value is
  HTTP-safe: a control byte or DEL becomes `?`; non-ASCII rides as UTF-8 (a Cyrillic user or
  computer name reaches the C2 verbatim). There is no Hello frame.
- **Commands** arrive as binary messages: `[opcode][corrId u32le][payload]`.
- **Replies** go back as binary messages: `[status u32le][corrId u32le][body]`; id `0` =
  unmatched.
- Ping is answered with Pong; a Close frame is echoed and ends the session.

### Commands

| Opcode | Command | Behavior |
|---|---|---|
| `0x01` | OpenShell | Starts a hidden-console `cmd.exe`; the agent assigns the id (its slot, 0–255). Reply `[status][shellId u64]`. |
| `0x02` | WriteShell | `[shellId u64][UTF-8 input]`. The text is transcoded to the console's OEM code page. Status 1 for an id that was never opened or has died. |
| `0x03` | ReadShell | Everything `cmd.exe` wrote since the last read, UTF-8. An idle shell reads as an empty success; a dead one as status 1 (the panel opens a fresh shell). |
| `0x04` | CloseShell | Terminates the shell and frees its slot. |
| `0x05` | ListDirectory | `[path UTF-16LE, NUL][block]`; an empty path lists the roots. The block is PIA's paging: OPEN `[1][maxEntries u32]`, NEXT `[2][cursor u64]`, CLOSE `[3][cursor u64]`. A directory that fits one page — the roots always do — answers `[status][count u32][format u32 = 3][entries]`, the compact listing the panel parses; a larger one arrives page by page, `[status][count][format 4][cursor u64][flags u32][entries]` (flags bit 0 = more follow), each page cut at the entry count asked for (never above 65536), 1 MiB of entries or 5 s of reading, and every NEXT hands the cursor back. At most four listings are open at once (the one read longest ago gives up its slot); CLOSE answers the bare status word, a listing closes with its last page, and the session's end closes them all — so one too big for a reply never has to fit one, and a slow directory never outruns the panel's reply budget. A failure answers `[status 1][cause u32]` with PIA's platform-independent codes (67 access denied · 68 path not found · 69 device gone · 59 path too long · 66 malformed command). |
| `0x06` | ReadFile | `[count u64][offset u64][path]`. Reply `[status][bytesRead u64][data]`; at most 16 MiB a command. |
| `0x07` | HashFile | `[count u64][offset u64][path]`. Reply `[status][SHA-256 32 bytes]` of `count` bytes from `offset` — the whole file when count is 0. |
| `0x0D` | WriteFile | `[size u64][offset u64][mode u8][path][data]` — one chunk of an upload, PIA's wire. `mode` carries the open flags Write `0x02`, Append `0x04`, Create `0x08`, Truncate `0x10` (every other bit is dropped); the file is opened per chunk (`NtCreateFile`), written by `NtWriteFile` at the absolute `offset` unless appending, and a chunk of no data is how an empty file is made. Reply `[status][bytesWritten u64]`. Causes: 66 malformed (a mode without Write or Append, a truncate without Write, with Append or at a non-zero offset, a size that differs from the data present or is above 16 MiB, an empty or unterminated path), 59 path too long, 50 open failed, 53 write failed, 67, 68, 69. |
| `0x0E` | CreateDirectory | `[path]`. The one directory named — a missing parent is not made; one already there is a success. The bare status word, or `[status 1][cause]` with 66, 59, 54 not created, 67, 68, 69. |
| `0x0F` | DeleteDirectory | `[path][flags u8]`; flags bit 0 takes the whole tree, otherwise only an empty directory goes. A filesystem root, a drive-relative path and any path with a `.`/`..` component are refused whole (66). Removal is `NtCreateFile` with `FILE_DELETE_ON_CLOSE` — the close is the deletion — and a directory is listed first: the close carries no status, so an empty-only remove answers 88 from the listing, never a silent stay. Links are opened as the reparse point so a junction goes as the link, and a tree is walked 16 levels down. Reply `[status][entriesDeleted u32][failedEntries u32]`; a root left standing answers `[status 1][cause][entriesDeleted][failedEntries]` — 88 not empty, 55 not removed, 59, 66, 67, 68, 69. |
| `0x10` | DeleteFile | `[path]`. A link goes as the link; a directory is refused unread; a read-only file is refused, its attribute untouched. The bare status word, or `[status 1][cause]` with 89 the path is a directory, 51 not deleted, 59, 66, 67, 68, 69. |
| `0x08` | GetDisplays | The active displays, in the order `EnumDisplayDevicesW` numbers them (at most 16): `[status][count u32]`, then 17 bytes each — left i32, top i32, width u32, height u32, primary u8 (PIA's `ScreenDevice`). The list is what screenshots are indexed by; no active display answers status 1. The first screen command makes the process DPI-aware (per monitor where Windows has it, else system-wide): a PowerShell host is not, and an unaware process is shown a scaled display at 96 dots an inch. |
| `0x09` | GetScreenshot | `[displayIndex u32][quality u32][full u32]` → `[status][count u32]`, then `count` sections `[x u32][y u32][jpegLen u32][JPEG]`. A full request answers one section covering the display; an incremental one answers the rectangles that changed since the reply before it, in 64-pixel tiles, and `count 0` on a screen that stands still. Every display holds two frames — one is the comparison base, the picture the panel has, and the capture lands in the other — and each section is encoded straight out of the new frame's memory. A reply past 3 MiB is encoded again at half the quality until it fits. A request short of its three words, or for a display not in the list, answers `[status 1][cause 66]`; a display that cannot be captured answers status 1. |
| `0x0A` | Exit | Acknowledged with status 0, then the process ends. |
| `0x0B` | UpgradeNetFramework | Re-arms the process in place with the C# HTTP-beacon agent. Payload (latin-1 text after the opcode): `!d=`/`!e=` control lines, `NAME=value` env-var lines, a blank line, then `stage1b64\nblobB64`. The agent pins `COMPLUS_Version` itself first (v2.0.50727 on Win7, else v4.0.30319 — the same OS rule the other agents use), applies the env lines, optionally deserializes the stage-1 blob, then deserializes the main gadget blob (plain drive, or script-driven delegate chain when `!d=1` + entry via `!e=`; the delegate's null argument is a one-element `object[]` — the marshaling of the JScript arm's `undefined`). Replies `0` = chain returned, `1` = failed. When the successor takes the thread for good, nothing after the chain runs and no reply is sent. |
| `0x0C` | UpgradeNative | Re-arms the process in place with the PIC WebSocket agent. Payload: `[binLen u32le][PIC][NAME=value lines]` — the bytes ride the command. The agent sets the variables (`W_URL` among them), copies the image into RWX memory, writes the injector's parameter block to the TEB, **replies status 0 first**, then hands the thread to the image's entry (`int entry(ulong injectorVersion)`). While the injected agent lives the call never returns; if it returns, the staged image is released and this process goes on being the PowerShell agent. `1` = nothing was staged (no or short payload, an unusable image size, a variable that could not be set). |
| other | unknown | Replies `2`. |

## Lifecycle

- The first dial that fails ends the agent (`'fail'`).
- A session that drops is **re-dialed once, immediately**: the same session id, the same device
  id, the shells gone — through the edge address that took the first dial, or the address the
  resolver already returned. When that dial fails too, the agent ends (`'fail'`).
- One thread runs everything, PIA-style: a command is handled to completion before the next
  message is read.

## Build, flavors, debug

PowerShell has no preprocessor, so the flavor split is a **line tag**: any source line ending in a
`#dbg` comment exists only in the debug build. The tag is debug-only **by the line**: it takes
the whole line with it, so outside the debug voices' own part (`12-debug.ps1`) a tagged line holds
nothing but a `Dbg` / `Con` call — live code sharing the tag would leave the release build
without it. [`build.ps1`](build.ps1) assembles the fragments, splits the flavors and gates the
result (the build fails loudly otherwise):

- both flavors parse, carry the fetch-contract needle exactly once and keep `W_URL`;
- a tagged line outside the debug voices' part is a comment or a bare voice call (`if` may wrap it);
- every function a flavor defines is called in that flavor — `Invoke-Agent`, which the host master
  calls, is the one exception; a function nothing calls does not ship, and one only the debug flavor
  calls is live code a tagged line took from the release;
- the release flavor carries zero debug surface and none of the surfaces this agent exists to drop.

```
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 [-Commit <revision>]
# → dist/powershell-agent.ps1        release: every #dbg line REMOVED (zero diagnostics)
# → dist-debug/powershell-agent.ps1  debug:   #dbg lines kept, tag suffix dropped
```

The debug build has two voices. A **topmost MessageBox per milestone** (the csharp-agent
`Diag.Show` contract — WScript.Shell `Popup`, caption `ps-agent dbg <step>`): `[1] start`
(pid + PS version), `[3] identity`, `[5] session dropped`, `[0x0C] injected`, `[exit] …` on the
fatal branches. And the same lines on **stdout**, plus one per command (`[cmd] 0x… corrId … ->
status …`, never for a ReadShell poll) and one per dial (`[dial] <address> took the dial`, or
`refused: …` naming why it did not serve the name) — PIA's `Console.Write`, straight through
`NtWriteFile`. Hand-debugging only: popups are operator-visible and every one costs a click.

CI publishes two rolling pre-releases from `main` with the same asset filename — **the tag is
the flavor** (the csharp-agent contract): `release` = release flavor, `debug` = debug flavor.
Never deliver the `debug` flavor to an operational target.

## Verification

Everything below runs on real Windows PowerShell 5.1, 64- and 32-bit (`tests/`):

```
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-kernel.ps1      # the ntdll bootstrap, against Process.Modules / NtQueryInformationProcess
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-crypto.ps1      # RFC 8439 / 4231 / 5869 / 8446-§3; secp256r1: vectors, a reference ladder, what a multiplication costs
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-identity.ps1    # the identity, against the registry, WMI and the environment
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-fs.ps1          # list / read / write / create / remove / hash, against the OS and the panel's own parser; the drive list with a drive that cannot be opened
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-shell.ps1       # the hidden-console shell, its windows, its teardown
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-screen.ps1      # the screen: the encoder's layout, the change detection, the real displays
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-net.ps1         # sockets, DoH, TLS 1.3, WebSocket, the dial order, the key share's place in it (-NoNetwork keeps it offline)
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-agent.ps1       # the BUILT agent end to end, against tests/hubpeer.py and tests/dialpeer.py
```

`hubpeer.py` is a loopback stand-in for the panel's agent hub (stdlib Python): it checks the
upgrade and the identity headers, drives the command battery — listings whole and page by
page (OPEN, NEXT, CLOSE, a malformed request, a 3000-file directory), read, hash, shell, and
the screen (the displays, a full capture read the way the panel reads it, an incremental one,
every display) — closes the socket twice (one re-dial — the listing the first session left
open must be gone — then `'fail'`), sends Exit, refuses an upgrade, and sends one
UpgradeNative whose image is two bytes that loop forever — the agent must answer status 0 and
then nothing: the hand-off to the staged image is what the test proves, in both bitnesses.

**Windows PowerShell 2.0.** The same eight files run on the in-box host of Windows 7, in
both bitnesses, on a stock Windows 7 machine (no .NET 4): no CI runner has that engine, so it
is a machine kept for the purpose. `test-net.ps1` and `test-agent.ps1` want their Python
peers on that machine's PATH, and a portable interpreter beside the tree is enough — the
embeddable package of Python 3.7 with the Universal C Runtime's redistributable DLLs next to
it (a stock Windows 7 has neither; Python 3.8 and newer load no extension module there
without update KB2533623).

The 2.0 engine has three habits the source keeps to, and the suites hold it to them:

- **A function's result is wrapped in a PSObject**, and the binder behind a reflection call
  refuses a wrapped argument (a cast at the call site covers a variable, not a result passed
  straight in). `Bare-Args` strips the wrappers inside the three reflection helpers, switched on
  by the engine's version — on 3.0+ nothing is wrapped and nothing runs. `test-kernel.ps1`
  reproduces the refusal with a hand-wrapped value and shows the switch letting it through.
- **Passing an array to a function costs by the array's size** (tens of nanoseconds an element,
  nothing on 3.0+). No helper is called per element of a large buffer: the export table reads
  its 60 KB buffer in place (a helper per name over that buffer is half a minute before the
  first dial).
- **`-band` / `-bor` / `-bxor` are signed 64-bit only** and throw on an operand of 2^63 or more
  (there are no `-shl` / `-shr` at all). The multiply takes its product words by remainder,
  never by mask; `test-crypto.ps1` holds the generated file to it. The remainder costs the
  same as the mask on 5.1.

Every ntdll export the agent binds has to exist on every supported Windows **and be called**:
a missing one throws and ends the agent before its first dial. `RtlGetNtSystemRoot`, for one,
is Windows 8 and newer, so it is not bound — the Windows directory is read from the PEB's
environment. `test-kernel.ps1` checks each binding against both, and the volume serial is
read with the listing's own rights, so a user who may only read a drive still gets it.

`test-crypto.ps1` pins the curve arithmetic three ways: the field add and subtract against a
loop-based reference in every aliasing; the scalar multiplication against published values,
against a plain-Python curve for scalars that exercise every window shape, and against a
reference ladder the test keeps; and — because a slow multiplication is the one failure no
vector shows — a count of the field multiplications one multiplication costs (8 per doubling,
16 per addition: no scalar costs more than 3168, a ladder's doublings and additions would
need 6144). `test-net.ps1` checks that the key share is made before the socket is opened.

`dialpeer.py` stands in for a content network's edge and for the listener behind it (stdlib
Python, loopback only): one port on six loopback addresses, five of them playing the edge
addresses the agent tries first — each refusing in its own way, every one answering a complete
`404`, or the first one taking the dial — and the sixth the address a resolver would hand out.
Every connection is logged as it
arrives, so the tests read the order the agent dialed in. `test-net.ps1` swaps the agent's edge
list for those addresses and replaces the resolver with a stand-in that records every ask:

- every address refuses → the resolver is asked **once, after the last of them**, and the dial
  goes through the address it returned (a connection refused counts as a refusal);
- the first address takes the dial → the resolver is **never** asked, and that address leads
  the next dial of the name wherever the list would put it;
- a complete answer other than `101` from **every** address marks the name as not on the
  edge: the next dial resolves it directly;
- an address that falls short of an answer — a connection refused, a failed handshake, no
  reply — marks nothing: with even one such address the list is dialed again in full next
  time, whether the other addresses answered or not;
- an address literal and a localhost name touch neither.

`test-agent.ps1` runs the same order through the BUILT agent: its text is patched onto the
peer's addresses with the resolver replaced by a marker (`New-EdgeAgentText` in
`tests/lib.ps1`), so the marker file shows whether the resolver was asked. An obfuscated
master cannot be patched — build it from the patched text and pass `-EdgeReady`.
`test-fs.ps1` drives the same listing requests through the agent's own dispatch against
directories it builds, and the write-side requests (0x0D–0x10) the same way: the shapes refused
unread, the roots a recursive remove refuses, then chunked, empty, truncating and appending
writes, single-level creates, empty-only and tree removal (a junction removed as the link) and
file deletion, each read back through the managed APIs. `test-screen.ps1` checks on synthetic pixels what a real screen cannot
pin down — a JPEG's channel order, its pixel offsets and a rectangle taken at any place of a
frame, and the change detection (every rectangle drawn over the frame before must reproduce
the one captured, byte for byte) — and then the real displays: their list against
`Screen.AllScreens`, and a capture against `CopyFromScreen`'s own, channel by channel. A
session that shows no display must be refused by both commands. With `W_URL` unset the release
agent prints exactly `result: fail`:

```
powershell -NoProfile -Command "& { `$env:W_URL = `$null; . .\dist\powershell-agent.ps1; Invoke-Agent }"
```

## Cost of doing it in script

Measured on one development box (Windows 11, PowerShell 5.1 x64) with the process held to one
performance core; the 32-bit host measures about a tenth more. On a hybrid processor the same
script is about three times slower on an efficiency core, and an unpinned process is moved
between the two — a target's figures are those of whatever core it lands on. The curve
arithmetic is what costs, and a server does not wait for it: **Cloudflare's edge gives a silent
client about fifteen seconds per handshake message, then drops the connection.** That is a
measured property of someone else's network, not a rule of the protocol — measure it again
before trusting a margin. So the agent makes its key share before it opens the connection, and
the one curve step that runs with the server waiting, the shared secret, costs about **0.9 s**,
with about **1.3 s** of silence at the edge in all. A machine about eight times slower per core
(this box under a CPU cap calibrated on a loop the slow lab machines had timed) still completes
that handshake, with one to five seconds to spare; one half again slower is dropped three times
in four; one about thirty times slower never completes it. A whole TLS 1.3 handshake is about
**2.2 s** (two such steps and the key schedule), a DoH lookup about **2.3 s** (one handshake),
and an edge address that refuses the name about **1.0 s** — the edge's alert ends the handshake
after the first of the two. What the first dial of a named `wss://` listener costs depends on
where the listener is:

| The listener | The first dial | About |
|---|---|---|
| behind Cloudflare | one edge address: the connection, the handshake, the upgrade's `101` — no lookup | **2.6 s** |
| anywhere else | five refusals, the AAAA lookup, the A lookup, the handshake | **13 s** |

5 × 1.0 s + 2.3 s + 2.3 s + 2.6 s; the five refusals in a row measure 4.9 s. The resolver's own
path (the two lookups and the handshake) is about 7 s of that — a listener not on Cloudflare
pays the refusals on top of it, and its own time to answer the upgrade on top of that. An edge
address that does not answer costs its 3 s connect limit
and the dial moves on. Every later connection costs about 2.6 s — through the edge address that
took the dial, or the resolved address, both remembered — with one exception: a `wss://`
listener that is not on Cloudflare pays the five attempts again on its re-dial, because a
refused handshake proves nothing and the list is never skipped for it. Record traffic runs near
**200 KB/s** in each direction. The agent itself comes up in about 1.5 s; a directory listing
takes tens of milliseconds and a 5 MiB SHA-256 about 30 ms. A directory too big for one reply
costs about **650 entries a second**, page by page — a page is cut at 5 s of reading, so it
holds about 3000 entries and the folder reaches the panel a few seconds at a time, where one
reply holding all of it could not arrive inside the panel's reply budget. A loopback `ws://`
listener skips all of it: no address list, no lookup, no handshake.

**Windows PowerShell 2.0 is slower still** — about two and a half to three times 5.1 on the
same processor: a whole TLS 1.3 handshake about **6.3 s** against about 2.2 s, and about
**3.2 s** of silence at the edge against about 1.3 s, the same in both bitnesses. Measured on a
stock Windows 7 VM (unpinned, on this box's processor), where the agent comes up in about
**1 s** and the first dial of a named `wss://` listener takes about **56 s** where every edge
address refuses the name (five handshakes, the two lookups, the one that connects). Against the
edge's fifteen seconds that lets a Windows 7 target be at most about four times slower than
this machine; an old one is not. The screen layer is not the problem there: the difference of a
still full-size frame costs **2 ms** on 2.0 as on 5.1.

A screenshot of a 2560×1440 display costs about **25 ms** to capture and **20 ms** to encode
at quality 75 (150–600 KB; up to about 3 MB at the maximum quality on busy content). The
first screen command pays about half a second more: the Win32 and COM entry points are bound
then. A screen that stands still is one compare — about **2 ms** — and an 8-byte reply; a
window that moved costs about **160 ms** of compare and sends only its rectangles. Over a
loopback `ws://` the panel's live stream holds about **7 fps** there. On the sealed leg the
same full frame is about **2 s** on the wire, so the stream runs at the panel's default
2 fps on a quiet display and about 1 fps on one that keeps changing: a higher frame rate
asked of a changing screen only queues requests until one outruns the panel's 8 s stream
budget and the chain resynchronizes.

## For defenders

[DEFENSE.md](DEFENSE.md) is the detection guide for this agent: network and host indicators
derived from the source, detection opportunities, and a MITRE ATT&CK mapping.

## License

MIT — see [LICENSE](LICENSE). Usage is governed by [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) and
[SECURITY.md](SECURITY.md).
