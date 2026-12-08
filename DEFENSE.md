# Defense Guide: powershell-agent

Detection guidance for defenders facing this agent, derived from its source
([`src/`](src/) — the fragments `build.ps1` concatenates into the one `Invoke-Agent`
function). Everything below is observable; nothing here is a bypass technique.

The agent is one long-lived process with its own network stack: a `powershell.exe` that opens
its own sockets, speaks its own TLS and resolves names its own way. That independence is
exactly what makes it visible — every layer it owns leaves a trace a script host normally
does not.

## Network indicators

- **Transport**: one WebSocket connection to a single listener (`W_URL`: `wss://` or `ws://`),
  held open for the life of the session and re-dialed once when it drops. The opening request
  is an HTTP/1.1 upgrade carrying the full identity header set (API 1): `X-Device-Id`,
  `X-Session-Id`, `X-Device-Name`, `X-User-Id`, `X-Device-Arch`, `X-App-Arch`,
  `X-Platform: Windows`, `X-OS-Version`, `X-OS-Build`, `X-Client-Id: 3`,
  `X-Client-Features: 1b00000000000000` — a header cluster no legitimate software emits
  (detection-derived members are omitted when undetectable). **Any one of these on an upgrade
  is a high-confidence signature**; `X-Client-Features` on an `Upgrade: websocket` request
  covers the agent family, and `X-Client-Id: 3` names this breed. The identity — machine GUID,
  hostname, username, OS build — rides the request in clear text of the TLS layer only when the
  leg is `ws://`; see below for what a `wss://` leg still gives away.
- **The TLS 1.3 client is its own**: a ClientHello with exactly one cipher suite
  (`TLS_CHACHA20_POLY1305_SHA256`), one group (secp256r1), one key share, no ALPN, no
  pre-shared-key, no early-data, no renegotiation_info, and a fixed signature-algorithms list —
  a fingerprint (`JA3`/`JA4`) that no browser, `System.Net` or `curl` produces, followed by the
  middlebox-compatibility ChangeCipherSpec record before the client's Finished. **It does not
  validate the server certificate.** A TLS-terminating interception stack is therefore
  accepted as the listener: sinkholing the listener's name or IP to any endpoint that
  completes a TLS 1.3 handshake with ChaCha20-Poly1305 captures the upgrade — and with it the
  whole identity header block — without the server's key.
- **Name resolution never touches the OS resolver**: before a named listener can be dialed, the
  process opens its own TLS connections to public DoH resolvers and sends
  `POST /dns-query` (`Content-Type: application/dns-message`,
  `Accept: application/dns-message`) to `one.one.one.one` (1.1.1.1, 1.0.0.1) and then
  `dns.google` (8.8.8.8, 8.8.4.4) — by IP literal, over 443. **A `powershell.exe` connecting
  straight to 1.1.1.1 or 8.8.8.8 on 443** is rare and cheap to alert on; the DoH lookup
  repeats only once per process (the answer is remembered).
- **No proxy, no PAC, no Winsock**: the sockets are opened on `\Device\Afd\Endpoint` through
  `NtCreateFile`. The traffic bypasses system proxy settings and leaves no Winsock/WinHTTP/
  WinINet API or ETW activity — a `powershell.exe` with established TCP connections and no
  corresponding network-API telemetry.
- **Frame shape**: binary WebSocket frames in both directions. A command from the server
  starts with a low opcode byte (`01`–`0C`) and a little-endian correlation id; a successful
  reply starts with `00 00 00 00` followed by the echoed id. Small request bodies (0–20 bytes
  for a shell poll) alternating with larger replies.
- **Leg**: a `ws://` listener exposes everything above in clear text; a `wss://` listener
  hides the frames but not the TLS fingerprint, the DoH lookups or the connection shape.

A Suricata rule keyed on the upgrade (`http.header; content:"X-Client-Features"`, paired with
`X-Client-Id: 3`) covers the `ws://` leg and any terminated `wss://` leg of the whole agent
family with breed disambiguation for free; the TLS fingerprint covers the rest.

## Host indicators

- **Host process**: always `powershell.exe` (2.0–5.1). Delivery one-liners to hunt:
  `irm <url> | iex`, `(New-Object Net.WebClient).DownloadString`, `-EncodedCommand` in a
  relaunching host, `-WindowStyle Hidden`.
- **ScriptBlock Logging (Event ID 4104)**: the agent core is pure script — `Invoke-Agent`,
  `DispatchCommand`, `BuildIdentity`, the identity header names, and the
  `System.Runtime.Serialization.Formatters.Binary.BinaryFormatter` instantiation all appear in
  script-block text when logging is enabled, along with the strings of its own stack:
  `AfdOpenPacketXX`, `\Device\Afd\Endpoint`, `\Device\NamedPipe\`, the HKDF labels
  (`tls13 `, `c hs traffic`), `tls_chacha20`'s constants. Module logging and transcription
  capture the same. **Obfuscated builds** (the C2 panel's shipped form) change what text is
  observable: names are randomized, comments stripped, and every string literal — the .NET
  type and member names, the header names, the device paths — is rewritten as runtime-assembled
  data, so those tokens never exist in the file, in the AMSI buffer, or in the 4104 text. What
  remains observable is a thinner structural layer: the `Type.InvokeMember` helper shapes,
  `New-Object`, PS cmdlets, and the arithmetic idiom of the hand-written crypto (a 3,800-line
  function dominated by uint64 multiply/divide) — structure-anchored hunts still land; text
  hunts don't.
- **AMSI**: the agent text and its host master pass through AMSI on Windows 10+ — an AMSI-aware
  EDR sees the full source before execution.
- **A runtime-emitted delegate assembly**: the native calls are bound through
  `System.Reflection.Emit` — a dynamic assembly of delegate types built inside
  `powershell.exe`, then `Marshal.GetDelegateForFunctionPointer` for each ntdll export. A
  script host that emits its own delegate types and then executes them is not normal
  PowerShell; .NET runtime ETW and managed-hooking telemetry see the dynamic assembly and the
  `Nt*` calls arriving from JIT-thunk frames.
- **The bootstrap writes to an RWX page**: to reach the PEB the agent finds the first committed
  non-image `PAGE_EXECUTE_READWRITE` region in its own address space, writes a 12-byte stub
  there, calls it and restores the bytes. A `powershell.exe` executing out of a non-image RWX
  region — even briefly — is what exploit mitigation telemetry (ACG, dynamic-code policy)
  exists to flag; the 0x0C arm follows it with a fresh RWX allocation that then runs as code.
- **Environment**: the listener is the process env var `W_URL`; the re-arm arms set
  `COMPLUS_Version` (`v2.0.50727`/`v4.0.30319`) and arbitrary `NAME=value` process env vars.
- **Identity reads**: `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (through the native
  registry API, the 64-bit view first), the SMBIOS firmware table
  (`NtQuerySystemInformation`, the `RSMB` provider) for the system UUID, the OEM code page out
  of `...\Nls\CodePage` — with no WMI and no COM. The old WMI-query cluster is gone: a
  PowerShell process that reads MachineGuid and the SMBIOS table **without** touching
  `root\cimv2` is the newer shape.
- **The shell**: a `cmd.exe` child of the `powershell.exe`, started with a hidden console (its
  `conhost.exe` runs with no window), its standard handles two named pipes
  (`\Device\NamedPipe\<16 hex digits>`), only those two handles inherited. `cmd.exe` parented
  directly by an unrelated `powershell.exe` whose console has no window is the thing to hunt;
  process-tree and handle-inheritance telemetry both show it.
- **In-process deserialization** (UpgradeNetFramework): `BinaryFormatter.Deserialize` on a
  `MemoryStream` inside powershell.exe — watch for .NET serialization ETW/events and
  `COMPLUS_Version` being set.
- **Exit** is `RtlExitUserProcess(0)` from inside the script host: the process ends while a
  PowerShell pipeline is still running.

## MITRE ATT&CK mapping

| Technique | How it appears here |
|---|---|
| T1059.001 Command & Scripting Interpreter: PowerShell | The agent is PowerShell script, hosted in powershell.exe |
| T1071.001 Application Layer Protocol: Web | A long-lived WebSocket with binary frames |
| T1041 Exfiltration over C2 Channel | Reply frames on the same socket (listings, file content, shell output) |
| T1105 Ingress Tool Transfer | The 0x0B / 0x0C arms load the successor agent out of the command itself, in-process |
| T1547 / T1053 (host-side) | The C2 host master is commonly delivered by on-logon persistence; the agent itself persists nothing |

The identity headers mimic telemetry-client vocabulary (`X-Device-Id` et al.); the fixed set
and its constants remain a trivially correlatable signature — by design.

## Why publish this?

The agent is deliberately detectable: fixed header names, fixed capabilities string, fixed
framing, its own TLS fingerprint, its own resolver traffic, a script-block-visible source, and
a process shape no benign PowerShell has. Publishing the detection surface alongside the source
keeps the research usable for both sides.
