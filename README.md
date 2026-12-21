# vad-swap

Atomic VAD placeholder injection for remote shellcode execution.

## Mechanism

Chains three under-documented behaviors into a single injection primitive:

1. **MEM_RESERVE_PLACEHOLDER** -- reserves a placeholder VAD in the target process
   via `VirtualAlloc2`.  No pages are committed (MEM_RESERVE only), so the kernel
   does not generate an `ALLOCVM_REMOTE` ETW-TI event.

2. **Local section write** -- creates a pagefile-backed shared section, maps an RW
   view into the caller's own process, writes shellcode, and unmaps.  The write is a
   local memory operation; `NtWriteVirtualMemory` is never called.

3. **MEM_REPLACE_PLACEHOLDER** -- atomically replaces the placeholder VAD with an RX
   section view via `MapViewOfFile3`.  The kernel's internal pipeline
   (`MiFindPlaceholderVadToReplace` -> `MiPreparePlaceholderVadReplacement` ->
   `MiFinishPlaceholderVadReplacement`) performs the swap with no intermediate state
   observable to the target, eliminating the TOCTOU race present in classic
   `VirtualFreeEx` + `VirtualAllocEx` patterns.

## ETW-TI Event Profile

| Event | Fired? | Notes |
|---|---|---|
| `ALLOCVM_REMOTE` | No | MEM_RESERVE only, no commit |
| `WRITEVM_REMOTE` | No | Write to local RW view, not NtWriteVirtualMemory |
| `PROTECTEXECVM` | No | View mapped directly as RX, no protection change |
| `MapViewRemote` | Yes | Unavoidable for remote section mapping (low priority) |
| `NtCreateThreadEx` | Yes | Thread creation event |

## Kernel Callbacks / Handle Access

- `ObRegisterCallbacks`: sees `PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD` (0x000A)
- No `PROCESS_VM_WRITE` requested (high signal avoided)
- Thread handle opened with `THREAD_QUERY_LIMITED_INFORMATION` and closed immediately

## Minifilter IRPs

None generated.  No file I/O involved (pagefile-backed section).

## User-Mode Hook Evasion

- All NT APIs resolved via PEB walk + DJB2 hash (zero string residue)
- Indirect syscalls via Hell's Hall SSN resolution + ntdll `syscall;ret` gadget
- Return-address spoofing on all calls up to 10 parameters

## Build

```
make            # -> vad_swap.x64.o
make verify     # check for DFR symbols, CRT helpers, sensitive strings
make test       # standalone test exe (link ntdll)
make clean
```

## Usage

```
inline-execute vad_swap.x64.o <pid:int> <shellcode:binary>
```

## Arguments

| # | Type | Description |
|---|---|---|
| 1 | int | Target process PID |
| 2 | binary | Raw x64 shellcode (max 64 KB) |

## OPSEC Notes

- Section MaximumProtection is `PAGE_EXECUTE_READWRITE` (required for dual RW/RX
  views of the same section).  Observable in kernel telemetry but unavoidable.
- `MapViewRemote` ETW-TI event fires on the section mapping.  This is the lowest
  monitoring priority event per standard EDR correlation rules.
- `NtCreateThreadEx` fires a thread creation event.  For maximum stealth, substitute
  TP_WORK tampering (modify target's thread pool work item callback).
- Strict W^X maintained throughout: local view is RW, remote view is RX.
- Placeholder is MEM_RESERVE only with PAGE_NOACCESS -- no committed pages in target
  until the atomic swap.

## Requirements

- Windows 10 version 1803+ or Windows 11 (`VirtualAlloc2` / `MapViewOfFile3`)
- x64 only
- Target process must be accessible with `PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD`
- Target must be a standard Win32 process.  Windows 11 Store/packaged apps (e.g.
  the modern notepad.exe) have process protection policies that reject remote
  `MEM_RESERVE_PLACEHOLDER` with `ERROR_ACCESS_DENIED` (5), regardless of the
  handle's access mask.  Confirmed on Windows 11 Build 26300.

## Sigma / Detection Mapping

- Thread creation from mapped view in remote process (MEM_MAPPED + RX start address)
- Pagefile-backed section with RWX MaximumProtection
- `MapViewOfFile3` with `MEM_REPLACE_PLACEHOLDER` flag in cross-process context


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
