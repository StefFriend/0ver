# 0ver - Forensic Disk Verification & Wiping Tool

<div align="center">
  <p><em>Pronounced "zero ver(ification)" or simply "Over"</em></p>

  ![0ver Banner](https://img.shields.io/badge/0ver-Forensic%20Disk%20Verification%20%26%20Wiping%20Tool-blue)
  [![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
  [![Release](https://img.shields.io/github/v/release/StefFriend/0ver?include_prereleases)](https://github.com/StefFriend/0ver/releases)
  [![Tests](https://github.com/StefFriend/0ver/actions/workflows/ci.yml/badge.svg)](https://github.com/StefFriend/0ver/actions/workflows/ci.yml)

  **Author:** Stefano Antonio Amico - Copyright (C) 2025-2026
  </div>

## Overview

0ver is a powerful forensic utility designed for digital investigators, security professionals, and system administrators to verify and securely wipe hard drives. It scans storage devices at the sector level to detect non-zero data and provides the option to selectively zero out these sectors, ensuring complete data elimination for forensic purposes.

<p align="center"><img src="docs/screenshot.png" alt="0ver desktop interface" width="820"></p>

## Key Features

- **Desktop interface**: drive cards with model, serial number and drive letters, a live map of the whole drive coloured as it is read, wiped and verified, speed and remaining time. The console interface is still available

- **Full sector-level scan**: every sector of the physical drive is read and checked, with multi-threaded reading
- **No false "all zero"**: a drive is reported as zero only if every sector was actually read. Unreadable sectors, interrupted scans and disconnected drives are stated as such
- **Selective wiping**: only sectors containing data (and unreadable ones) are overwritten, not the entire drive
- **Verified wiping**: the rewritten sectors (the whole drive, if it had volumes) are read back, and the outcome is logged
- **Detailed logging**: drive model, serial number, interface, exact size, start/end times with time zone, ranges of non-zero, unreadable and rewritten sectors. An existing log is never overwritten
- **Safeguards**: the system disk is never wiped, read-only drives are recognised, the drive name must be typed to confirm, volumes in use block the operation
- **Multilingual**: English and Italian

## System Requirements

- Windows 10/11 (x64)
- Administrative privileges
- Python 3.10 or higher, with PyQt6 for the desktop interface (only to run from source)

0ver uses the Windows disk API: there is no macOS or Linux version.

## Installation

### Option 1: Standalone Executable

1. Open the [Releases](https://github.com/StefFriend/0ver/releases/latest) page
2. Download `0ver-vX.X.X.exe` (desktop interface) or `0ver-cli-vX.X.X.exe` (console interface)
3. Start it and accept the administrator prompt

Nothing has to be installed. From version 0.2.0 the executables are digitally signed by the author (*Properties → Digital Signatures*); `SHA256SUMS.txt` contains their SHA-256 checksums. To check both in PowerShell:

```powershell
Get-AuthenticodeSignature .\0ver-v0.2.0.exe | Format-List Status, SignerCertificate
Get-FileHash .\0ver-v0.2.0.exe
```

### Option 2: Python Script

```bash
git clone https://github.com/StefFriend/0ver.git
cd 0ver
pip install -r requirements.txt
```

## Usage

### Important Warning

⚠️ **CAUTION**: This tool directly accesses physical drives at the sector level. Improper use can result in permanent data loss. Always run 0ver on drives that you intend to wipe, never on drives containing data you wish to keep.

### Running the Tool

Run the script with administrative privileges:

```bash
# Right-click on PowerShell or Command Prompt and select "Run as Administrator"
cd path\to\0ver
python 0ver.py          # desktop interface
python 0ver.py --cli    # console interface
```

### Desktop interface

1. Select the drive in the list (the language can be changed at the top right)
2. Check the log file and mode, then click **Start scan**: the map shows zero areas, data and unreadable sectors as they are found
3. If the drive contains data, **Wipe … sectors** opens a confirmation where the drive name (e.g. `PhysicalDrive2`) must be typed. The map then shows the rewritten sectors and their read-back
4. **Open log** shows the log; **New scan** goes back to the drive list

The wipe button is disabled, with the reason shown next to it, for the system disk and for read-only drives.

### Console interface

1. Select your preferred language (English or Italian)
2. The tool lists the physical drives, with model, serial number and drive letters
3. Select the drive to verify
4. Choose a log file name or accept the default (the log cannot be on the drive under examination)
5. Select log mode (detailed or summary)
6. Confirm to start the scanning process
7. After scanning completes, review findings and decide whether to zero out non-zero sectors
8. To wipe, type the name of the drive (e.g. `PhysicalDrive2`). Its volumes are locked and dismounted, the sectors are overwritten and then read back

Ctrl+C interrupts any phase; the log records how far it got.

## Understanding the Results

| Outcome in the log | Meaning |
| --- | --- |
| `ALL SECTORS OF THE DRIVE ARE ZERO` | Every sector was read and is zero |
| `THE DRIVE CONTAINS NON-ZERO SECTORS` | At least one sector contains data |
| `NOT CERTIFIABLE` | No data found, but some sectors could not be read |
| `INCOMPLETE SCAN` | Interrupted, or the drive was disconnected: the results do not cover the rest |
| `WIPE VERIFIED` | The rewritten sectors were read back and are zero |
| `WIPE FAILED` / `INCOMPLETE WIPE` / `INCOMPLETE VERIFICATION` | The drive may still contain data |

In detailed mode the log lists the data found as ranges, with the first and last byte offset, e.g. `Offset 1048576 - 1052671 NON ZERO (8 sectors)`. Unreadable and unwritten sectors are listed in both modes.

### Limitations

- 0ver works on the sectors that the drive exposes to Windows. Areas hidden by HPA/DCO, sectors reallocated by the firmware and the over-provisioned area of SSDs and flash drives cannot be read or wiped this way: for those, use the drive's own secure erase function.
- For examinations that must not alter the evidence, use a hardware write blocker: scanning does not write to the drive, but Windows may.

## Safety Considerations

- **Run in a Controlled Environment**: Never run on production systems unless you intend to wipe them
- **Drive selection**: Always check model and serial number before confirming operations
- **Backup**: Critical data should be backed up before using this tool
- **Legal Implications**: Ensure you have proper authorization to wipe the target drives
- **Chain of Custody**: For forensic purposes, maintain proper documentation of all operations

## Technical Details

0ver works directly with physical drives at the hardware level:

- Detects hardware sector size (typically 512 or 4096 bytes)
- Uses Windows API for direct drive access
- Reads and writes 1 MB blocks, unbuffered and aligned to the sectors; a block that fails is retried down to the single sector
- Locks and dismounts the volumes of the drive while it is being wiped, because Windows refuses direct writes to mounted volumes
- If the drive had volumes, reads it entirely again after wiping: a running file system may have written to it after the scan

### Tests

```bash
pip install -r requirements.txt pytest
pytest
```

On GitHub the tests also run on Windows against a real virtual disk (VHD) that is created, formatted, scanned, wiped and verified: from source, through the desktop interface, and with the standalone console executable.

### Building and releasing

`pyinstaller packaging/0ver.spec` creates both executables. The *Release* workflow builds, tests, signs and publishes it: set the version in `zerover/__init__.py`, describe it in `CHANGELOG.md`, then use *Actions → Release → Run workflow* with *Publish* ticked. The signing job needs the author's self-hosted runner labelled `codesign`.

## Contributing

Contributions to 0ver are welcome. Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the GNU General Public License v3.0 (GNU GPLv3) - see the LICENSE file for details.

If you use this software please cite this repo: [0ver - Forensic Disk Verification & Wiping Tool (https://github.com/StefFriend/0ver)](https://github.com/StefFriend/0ver)

## Disclaimer

This software is provided "as is", without warranty of any kind. The authors are not responsible for any data loss or damage resulting from the use of this tool. Use at your own risk and only on systems you are authorized to access.
