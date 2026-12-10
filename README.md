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
| Name resolution | DNS over HTTPS only, against public resolvers reached by IP literal (AAAA, then A). The operating system is never asked for a name. |
| WebSocket | RFC 6455 client in script, `ws://` or `wss://`. |
| Identity | The registry (`MachineGuid`), the SMBIOS system UUID, the PEB's environment and version fields — through ntdll. No WMI, no COM. |
| File manager | `NtQueryDirectoryFile`, `NtReadFile`, a streamed SHA-256. Logical drives only; a directory too big for one reply is listed page by page. |
| Shell | A `cmd.exe` on named pipes, started with `NtCreateUserProcess` over a console that has no window; only its two pipe ends are inherited. |
| Crypto | ChaCha20-Poly1305, SHA-256, HMAC, HKDF and secp256r1 in script (SHA-256 and the CSPRNG from mscorlib). |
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
`X-Client-Features` always ships `1b00000000000000` — Shell, FileSystem,
ExploitInsecureDeserialization and UpgradeNative; Display is not supported. `X-Client-Id` is `3`
(breed: PowerShell Agent).

**Names are resolved over DoH.** A listener whose name the public resolvers cannot answer is
unreachable to this agent; an address literal in `W_URL` needs no resolution.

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
  build stamped one), `X-Client-Id: 3`, `X-Client-Features: 1b00000000000000`. Every value is
  HTTP-safe: a byte outside the printable ASCII range becomes `?`. There is no Hello frame.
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
| `0x08` `0x09` | GetDisplays / GetScreenshot | Not supported: status 2. |
| `0x0A` | Exit | Acknowledged with status 0, then the process ends. |
| `0x0B` | UpgradeNetFramework | Re-arms the process in place with the C# HTTP-beacon agent. Payload (latin-1 text after the opcode): `!d=`/`!e=` control lines, `NAME=value` env-var lines, a blank line, then `stage1b64\nblobB64`. The agent pins `COMPLUS_Version` itself first (v2.0.50727 on Win7, else v4.0.30319 — the same OS rule the other agents use), applies the env lines, optionally deserializes the stage-1 blob, then deserializes the main gadget blob (plain drive, or script-driven delegate chain when `!d=1` + entry via `!e=`; the delegate's null argument is a one-element `object[]` — the marshaling of the JScript arm's `undefined`). Replies `0` = chain returned, `1` = failed. When the successor takes the thread for good, nothing after the chain runs and no reply is sent. |
| `0x0C` | UpgradeNative | Re-arms the process in place with the PIC WebSocket agent. Payload: `[binLen u32le][PIC][NAME=value lines]` — the bytes ride the command. The agent sets the variables (`W_URL` among them), copies the image into RWX memory, writes the injector's parameter block to the TEB, **replies status 0 first**, then hands the thread to the image's entry (`int entry(ulong injectorVersion)`). While the injected agent lives the call never returns; if it returns, the staged image is released and this process goes on being the PowerShell agent. `1` = nothing was staged (no or short payload, an unusable image size, a variable that could not be set). |
| other | unknown | Replies `2`. |

## Lifecycle

- The first dial that fails ends the agent (`'fail'`).
- A session that drops is **re-dialed once, immediately**: the same session id, the same device
  id, the shells gone. When that dial fails too, the agent ends (`'fail'`).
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
status …`, never for a ReadShell poll) — PIA's `Console.Write`, straight through `NtWriteFile`.
Hand-debugging only: popups are operator-visible and every one costs a click.

CI publishes two rolling pre-releases from `main` with the same asset filename — **the tag is
the flavor** (the csharp-agent contract): `release` = release flavor, `debug` = debug flavor.
Never deliver the `debug` flavor to an operational target.

## Verification

Everything below runs on real Windows PowerShell 5.1, 64- and 32-bit (`tests/`):

```
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-kernel.ps1      # the ntdll bootstrap, against Process.Modules / NtQueryInformationProcess
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-crypto.ps1      # RFC 8439 / 4231 / 5869 / 8446-§3 and secp256r1 vectors
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-identity.ps1    # the identity, against the registry, WMI and the environment
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-fs.ps1          # list / read / hash, against the OS and the panel's own parser
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-shell.ps1       # the hidden-console shell, its windows, its teardown
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-net.ps1         # sockets, DoH, TLS 1.3, WebSocket (-NoNetwork keeps it offline)
powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-agent.ps1       # the BUILT agent end to end, against tests/hubpeer.py
```

`hubpeer.py` is a loopback stand-in for the panel's agent hub (stdlib Python): it checks the
upgrade and the identity headers, drives the command battery — listings whole and page by
page (OPEN, NEXT, CLOSE, a malformed request, a 3000-file directory), read, hash, shell —
closes the socket twice (one re-dial — the listing the first session left open must be gone —
then `'fail'`), sends Exit, refuses an upgrade, and sends one UpgradeNative whose image
is two bytes that loop forever — the agent must answer status 0 and then nothing: the hand-off
to the staged image is what the test proves, in both bitnesses. `test-fs.ps1` drives the same
listing requests through the agent's own dispatch against directories it builds. With `W_URL` unset the release
agent prints exactly `result: fail`:

```
powershell -NoProfile -Command "& { `$env:W_URL = `$null; . .\dist\powershell-agent.ps1; Invoke-Agent }"
```

## Cost of doing it in script

Measured on one development box (Windows 11, PowerShell 5.1 x64); the 32-bit host measures the
same. A TLS 1.3 handshake costs about **9 s** (two P-256 scalar multiplications) and a DoH lookup
about **9 s** (one handshake). The first connection to a named `wss://` listener therefore takes
about **18 s** where the AAAA answer is usable and about **30 s** where it is not — the failed
IPv6 attempt costs a second lookup before the A one; every later connection (the address is
remembered) about 9. Record traffic runs near
**200 KB/s** in each direction. The agent itself comes up in about 1.5 s; a directory listing
takes tens of milliseconds and a 5 MiB SHA-256 about 30 ms. A directory too big for one reply
costs about **650 entries a second**, page by page — a page is cut at 5 s of reading, so it
holds about 3000 entries and the folder reaches the panel a few seconds at a time, where one
reply holding all of it could not arrive inside the panel's reply budget. A loopback `ws://`
listener skips both handshakes.

## For defenders

[DEFENSE.md](DEFENSE.md) is the detection guide for this agent: network and host indicators
derived from the source, detection opportunities, and a MITRE ATT&CK mapping.

## License

MIT — see [LICENSE](LICENSE). Usage is governed by [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) and
[SECURITY.md](SECURITY.md).
