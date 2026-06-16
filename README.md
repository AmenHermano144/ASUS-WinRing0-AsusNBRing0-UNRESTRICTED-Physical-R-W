# ASUS WinRing0 (AsusNBRing0) — UNRESTRICTED Physical R/W
## Driver already reported to Microsoft by me
# Using they security intelligence platform: https://www.microsoft.com/en-us/wdsi/driversubmission?msockid=2d6f4554c27067aa38605262c36566aa
## This post is intended purely for educational purposes.

Full arbitrary physical memory read AND write. No address validation, no restrictions. CR3 scanning, page table walking, process memory access — everything works.

---

## Overview

| Field | Value |
|-------|-------|
| **File** | `WinRing0 (5).sys` |
| **Real Identity** | ASUS Notebook WinRing0 fork (`AsusNBRing0`) |
| **PDB** | `E:\My\OldSrc\ASUS-WTP\AsusWTP\WinRing0\Driver\Win8.1Release\AsusNBRing0x64.pdb` |
| **Framework** | Pure WDM (no WDF) |
| **Base Driver** | WinRing0 v1.2.0 build 5 (`0x01020005`) |
| **Device Name** | `\Device\WinRing0_1_2_0` |
| **Symbolic Link** | `\DosDevices\WinRing0_1_2_0` |
| **Usermode Path** | `\\.\WinRing0_1_2_0` |
| **Device Type** | `0x9C40` |
| **Access** | Default kernel device security (admin required) |
| **Origin** | Ships with ASUS AI Suite, ASUS System Control Interface, Armoury Crate, etc. |

## Why This Driver Is Special

Unlike the Teramind/LibreHardwareMonitor WinRing0 fork (which restricts physical memory to `0xC0000`-`0xFFFFF`) and RTCore64 (which limits to GPU BARs), the ASUS fork has **zero address validation** on physical memory IOCTLs.

The critical function `sub_14000132C` (READ_MEMORY):
```c
// NO range check — MmMapIoSpace called directly with user-supplied address
v10 = MmMapIoSpace(*a1, totalSize, MmNonCached);
// copies to output buffer
MmUnmapIoSpace(v10, totalSize);
```

And `sub_1400014D0` (WRITE_MEMORY):
```c
// NO range check — maps any physical address, writes user data to it
v7 = MmMapIoSpace(*a1, totalSize, MmNonCached);
// copies from input buffer to mapped physical memory
MmUnmapIoSpace(v7, totalSize);
```

## Capability Comparison (All 3 Analyzed Drivers)

| Capability | ASUS WinRing0 | Teramind WinRing0 | RTCore64 |
|------------|:------------:|:-----------------:|:--------:|
| Physical Mem Read | **ANY ADDRESS** | 0xC0000-0xFFFFF only | GPU BAR only |
| Physical Mem Write | **ANY ADDRESS** | DISABLED | GPU BAR only |
| CR3 Scanning | **YES** | No | No |
| Page Table Walk | **YES** | No | No |
| Process Memory R/W | **YES** | No | No |
| MSR Read | Unrestricted | Unrestricted | Blocked: SYSENTER/EFER/LSTAR |
| MSR Write | Unrestricted | Unrestricted | Blocked: SYSENTER/EFER/LSTAR |
| IO Port Read | Unrestricted | Unrestricted | Unrestricted |
| IO Port Write | Unrestricted | Unrestricted | BAR write protection on 0xCFC |
| PCI Config | **Not available** | Via HAL (unrestricted) | Via HAL (BAR write protected) |
| Game Memory Viable? | **YES** | No | No |

## IOCTL Table

### Information

| IOCTL | Code | Buffer | Description |
|-------|------|--------|-------------|
| GET_DRIVER_VERSION | `0x9C402000` | 4 bytes out | Returns `0x01020005` (1.2.0.5) |
| GET_REFCOUNT | `0x9C402004` | 4 bytes out | Open handle count |

### Physical Memory (UNRESTRICTED)

| IOCTL | Code | Input | Output | Handler |
|-------|------|-------|--------|---------|
| READ_MEMORY | `0x9C406104` | 16 bytes | `UnitSize*Count` bytes | `sub_14000132C` |
| WRITE_MEMORY | `0x9C40A108` | 16 bytes + data | 0 | `sub_1400014D0` |

#### Read Structure (16 bytes)
```
+0x00  UINT64  PhysicalAddress    // any address, no validation
+0x08  DWORD   UnitSize           // 1 (byte), 2 (word), or 4 (dword)
+0x0C  DWORD   Count              // number of units to read
```
Output buffer receives `UnitSize * Count` bytes.

#### Write Structure (16 bytes header + data)
```
+0x00  UINT64  PhysicalAddress
+0x08  DWORD   UnitSize           // 1, 2, or 4
+0x0C  DWORD   Count
+0x10  BYTE[]  Data               // UnitSize * Count bytes to write
```
InputBufferLength must be >= `16 + UnitSize * Count`.

Note: After writing, the driver issues `_InterlockedOr` (memory fence) to ensure the write is visible before unmapping.

### MSR / PMC

| IOCTL | Code | Buffer | Handler |
|-------|------|--------|---------|
| READ_MSR | `0x9C402084` | 12 bytes `{DWORD reg, UINT64 value}` | `sub_1400013EC` — `__readmsr` |
| WRITE_MSR | `0x9C402088` | 12 bytes | `sub_140001594` — `__writemsr` |
| READ_PMC | `0x9C40208C` | 12 bytes | `sub_140001418` — `__readpmc` |
| HLT | `0x9C402090` | 0 | `__halt()` |

No MSR blocklist — SYSENTER, EFER, LSTAR all readable/writable.

### IO Ports

| IOCTL | Code | Buffer | Handler |
|-------|------|--------|---------|
| READ_IO_PORT (generic) | `0x9C4060C4` | 8 bytes | `sub_1400012DC` |
| READ_IO_PORT_BYTE | `0x9C4060CC` | 8 bytes | `__inbyte` |
| READ_IO_PORT_WORD | `0x9C4060D0` | 8 bytes | `__inword` |
| READ_IO_PORT_DWORD | `0x9C4060D4` | 8 bytes | `__indword` |
| WRITE_IO_PORT (generic) | `0x9C40A0C8` | 8 bytes | `sub_14000148C` |
| WRITE_IO_PORT_BYTE | `0x9C40A0D8` | 8 bytes | `__outbyte` |
| WRITE_IO_PORT_WORD | `0x9C40A0DC` | 8 bytes | `__outword` |
| WRITE_IO_PORT_DWORD | `0x9C40A0E0` | 8 bytes | `__outdword` |

No restrictions on any port.

### Not Available

| Feature | Notes |
|---------|-------|
| PCI Config via HAL | No `HalGetBusDataByOffset`/`HalSetBusDataByOffset` imports |
| PCI Config via IO ports | Use IO port IOCTLs with CF8/CFC ports as workaround |

## Function Map

| Address | Name | Description |
|---------|------|-------------|
| `0x140005000` | `DriverEntry` | Calls `sub_140001000` |
| `0x140001000` | Device init | `IoCreateDevice(\Device\WinRing0_1_2_0)` + symlink + dispatch setup |
| `0x1400010D0` | IOCTL dispatch | Main `IRP_MJ_DEVICE_CONTROL` handler |
| `0x1400012DC` | IO port read | `__inbyte`/`__inword`/`__indword` switch |
| `0x14000132C` | **Phys mem read** | `MmMapIoSpace` → copy → `MmUnmapIoSpace` — **NO VALIDATION** |
| `0x1400013EC` | MSR read | `__readmsr` |
| `0x140001418` | PMC read | `__readpmc` |
| `0x140001450` | Unload | Delete symlink + device |
| `0x14000148C` | IO port write | `__outbyte`/`__outword`/`__outdword` switch |
| `0x1400014D0` | **Phys mem write** | `MmMapIoSpace` → copy from input → fence → `MmUnmapIoSpace` — **NO VALIDATION** |
| `0x140001594` | MSR write | `__writemsr` |

## Usage

### Build
- Visual Studio 2022, Release x64, C++17
- No extra libraries

### Load Driver
```batch
sc create WinRing0 type= kernel binpath= "C:\path\to\WinRing0 (5).sys"
sc start WinRing0
```

Or install any ASUS utility (AI Suite, Armoury Crate) which loads it automatically.

### Run POC
```
AsusWinRing0Client.exe
```
Requires Administrator.

### Game Memory Reading Example
```cpp
#include "AsusWinRing0Client.h"

CAsusWinRing0 drv;
drv.Open();

// find kernel page tables
uint64_t cr3 = drv.FindKernelCR3();

// read KUSER_SHARED_DATA to verify
DWORD ntVersion = 0;
drv.ReadVirtual(cr3, 0xFFFFF78000000000 + 0x26C, &ntVersion, 4);

// to read a specific process:
// 1. find the EPROCESS list via kernel CR3
// 2. walk ActiveProcessLinks to find your target
// 3. read DirectoryTableBase (CR3) from EPROCESS
// 4. use ReadVirtual with the process CR3
```

## Security Notes

1. **No SDDL** — uses `IoCreateDevice` (not secure variant), default kernel device ACL
2. **Signed by ASUS** — loads on Secure Boot systems (unless specifically blocklisted)
3. **No Spectre mitigations** — unlike the Teramind fork, no `_mm_lfence` before buffer access
4. **Memory fence on write** — `_InterlockedOr` after `MmMapIoSpace` write ensures cache coherency
5. **Same device name** — conflicts with other WinRing0 instances. Only one can be loaded at a time
6. **BYOVD candidate** — legitimately signed, unrestricted primitives, perfect for Bring Your Own Vulnerable Driver
"# ASUS-WinRing0-AsusNBRing0-UNRESTRICTED-Physical-R-W" 
