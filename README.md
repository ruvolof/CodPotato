# CodPotato

A native (C, no .NET) re-implementation of the **GodPotato**
`SeImpersonatePrivilege → NT AUTHORITY\SYSTEM` escalation for 64-bit Windows.

Useful on hosts where the usual potatoes are blocked (e.g. .NET assemblies
flagged by Defender/AMSI).

## Credits

All credit for the original research and the GodPotato technique goes to
**[BeichenDream](https://github.com/BeichenDream)**:

- Original project (C#/.NET): <https://github.com/BeichenDream/GodPotato>

This repository is only a C port of that technique. If you use it, please
credit the original author.

## Files

| File | Description |
|---|---|
| `codpotato.c` | Full source (single translation unit, C). |
| `Makefile` | `make` / `make clean` wrapper around the mingw-w64 build. |

## How it works (same 4 stages as GodPotato)

1. **Hook ORCB inside `combase.dll`.**
   Scans the loaded `combase.dll` image for the ORCB `RPC_SERVER_INTERFACE`
   (IID `18f70770-8e64-11cf-9af1-0020af6e72f4`). From the matching
   `MIDL_SERVER_INFO` it reads `DispatchTable`, `ProcString` and
   `FmtStringOffset`, decodes the parameter count of the `UseProtseq` callback
   out of the MIDL format string, then overwrites `DispatchTable[0]` with a
   runtime-generated x64 trampoline that forwards the last two arguments to
   our `HookUseProtseq`. The hook returns a dual-string-array advertising a
   **named pipe we control**.

2. **Mint an OBJREF for a local fake `IUnknown`.**
   A minimal in-process `IUnknown` is marshaled with `CoMarshalInterface`
   (first `MSHCTX_LOCAL`, with `MSHCTX_DIFFERENTMACHINE` as a fallback) to
   obtain a valid standard OBJREF and extract our own OXID / OID / IPID. The
   OBJREF is then rebuilt by hand with a dual-string-array pointing at
   `ncacn_ip_tcp 127.0.0.1`, so the resolver has to go through RPCSS.

3. **Trigger RPCSS via `CoUnmarshalInterface`.**
   Unmarshaling the forged OBJREF makes RPCSS (running as
   `NT AUTHORITY\NETWORK SERVICE`) try to reach the exporter. Walking the
   string-array it hits the hooked `UseProtseq`, which hands it the binding of
   our named pipe, so RPCSS **connects to
   `\\.\pipe\CodPotato\pipe\epmapper`**. The server thread then calls
   `ImpersonateNamedPipeClient` on that connection, picking up a
   `NETWORK SERVICE` (S-1-5-20) impersonation token — not SYSTEM yet, but
   enough to walk on in the next step.

4. **Steal a SYSTEM token and spawn.**
   Still impersonating, the tool opens its own thread token, best-effort
   enables `SeDebugPrivilege`, and enumerates the system handle table via
   `NtQuerySystemInformation(SystemExtendedHandleInformation = 64)`. For every
   token handle in another process it calls `DuplicateHandle` and keeps the
   first one whose `TokenUser` SID is `S-1-5-18` and `TokenIntegrityLevel` ≥
   `SECURITY_MANDATORY_SYSTEM_RID` (0x4000). That SYSTEM token is promoted to
   a primary token with `DuplicateTokenEx(..., TokenPrimary)`, the thread
   reverts to self, and the user's command is launched with
   `CreateProcessAsUserW` (falling back to `CreateProcessWithTokenW`). On
   exit, the ORCB dispatch pointer is restored.

## Requirements

- 64-bit (x86-64) Windows; the generated trampoline and the OBJREF code assume x64.
- The calling token has **`SeImpersonatePrivilege`** enabled
  (typical for service accounts: `NETWORK SERVICE`, SQL Server service account,
  IIS app pool, etc.).
- `combase.dll` loaded in the process (any normal desktop/server process).
- At least one SYSTEM token reachable in the handle table (always true on a
  running Windows box).

The binary is fully static (no libgcc/libstdc++ DLL dependency; imports only
`ADVAPI32`, `KERNEL32`, `msvcrt`, `ole32`).

## Build

Cross-compile from Linux with mingw-w64:

```bash
# either via the Makefile
make

# or directly
x86_64-w64-mingw32-gcc -O2 \
    -o codpotato.exe codpotato.c \
    -lole32 -ladvapi32 -lrpcrt4 -static
```

- `-lole32` for `CoInitializeEx` / `CoMarshalInterface` / `CoUnmarshalInterface`.
- `-ladvapi32` for `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
  `ImpersonateNamedPipeClient`, `DuplicateTokenEx`, `CreateProcessAsUserW`, etc.
- `-lrpcrt4` is not strictly required by the code but harmless.
- `-static` is important: without it the exe depends on `libgcc_s_seh-1.dll` /
  `libwinpthread-1.dll` which are not present on a stock Windows host.

MSVC also works (`cl /O2 codpotato.c advapi32.lib ole32.lib`), but mingw-w64 is
the primary toolchain.

## Usage

```
codpotato.exe [--] <command to run as SYSTEM ...>
```

or set the environment variable `CODP_CMD` and run with no arguments:

```
set CODP_CMD=cmd.exe /c whoami > C:\Windows\Temp\sys.txt 2>&1
codpotato.exe
```

Command precedence: **argv** (all arguments joined with spaces) → **`CODP_CMD`** →
default `cmd.exe /c whoami > C:\Windows\Temp\codp_whoami.txt`.

Examples:

```cmd
:: whoami proof
codpotato.exe cmd.exe /c whoami > C:\Windows\Temp\sys.txt 2>&1

:: an interactive cmd as SYSTEM in the current console
codpotato.exe "cmd.exe /k"

:: spawn a reverse shell binary (any EXE: netcat, a custom shell, ...)
codpotato.exe "C:\Users\Public\shell.exe"

:: via environment variable (handy when the command contains many quotes)
set "CODP_CMD=powershell.exe -NoP -Command whoami > C:\Windows\Temp\sys.txt"
codpotato.exe
```

Notes:

- Both the command and its arguments are passed to the child as one command line —
  quote the whole string if it includes arguments with spaces.
- The child is created with `CREATE_NO_WINDOW` and **does not inherit handles**
  (`bInheritHandles = FALSE`), so shell redirections (`> file`) inside the command
  run in the child's own hidden console. Redirect **to a file from inside** the
  command (as in the examples) or capture via a reverse shell; do not rely on the
  parent console's stdout.
- If the child is a reverse-shell EXE (e.g. a `cmd.exe`-piping shell), point it at
  your listener — it connects as `nt authority\system`.

## Cleanup

Nothing is persisted: the ORCB dispatch pointer is restored before exit, the
named pipe is closed and the token handles closed. After the run, delete the exe
(if you put it on disk) and any output file the SYSTEM command created. If you
launched a SYSTEM reverse shell, kill its process when done.

## Disclaimer

For authorized security testing, red-team engagements and research only. Do not
use against systems you do not own or do not have explicit written permission to
test.
