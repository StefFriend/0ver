# Changelog

## [0.2.0] - 2026-12-21

### Fixed
- **Drives reported as "all zero" when they were not fully read.** Read errors, an undetected drive size and
  reads that returned less data than expected all ended with "ALL SECTORS ARE ZERO" in the log. A drive is now
  reported as zero only if every sector was read. **Logs of earlier versions that contain "Chunks with errors",
  or a disk size of 0 B, do not certify the drive.**
- Wiping sectors inside a mounted volume failed, because Windows refuses such writes. The volumes of the drive are
  now locked and dismounted first; if one is in use nothing is written.
- Memory and log size grew with the data found (about 80 GB of RAM for each TB of non-zero data), and wiping a long
  run of sectors tried to allocate it all at once. Results are now kept, and logged, as ranges.
- One bad sector caused the whole 1 MB block to be skipped. The block is now read again down to the single sector.
- After a write error the following writes could fail too.
- "Bytes processed" was rounded up to whole blocks.
- An existing log with the same name was overwritten.
- The drive model was always "Unknown".
- The console window of the standalone program closed before the result could be read.
- `languages.json` was not found when starting the program from another folder.
- Missing drive number in the "insufficient permissions" message.

### Added
- **Desktop interface** (`0ver-vX.Y.Z.exe`): drive cards with model, serial number, interface and drive letters;
  a live map of the whole drive showing zero areas, data, unreadable, rewritten and verified sectors; speed,
  remaining time and counters; verdict panel; wipe confirmation by typing the drive name; Italian and English.
  The console interface is still available as `0ver-cli-vX.Y.Z.exe` (or `python 0ver.py --cli`).
- Read-back verification of the rewritten sectors, with the outcome in the log. If the drive had volumes the whole
  drive is read again, because the file system may have written to it after the scan.
- Safeguards: the system disk is never wiped; the name of the drive must be typed to confirm; the drive is identified
  again before writing; read-only drives are recognised; the log cannot be on the drive under examination.
- Serial number, interface, drive letters and exact size of the drives; start and end times with time zone in the log.
- Executables digitally signed by the author, with an RFC 3161 timestamp, version information and icon. It asks for
  administrator rights when started.
- `--version` option; `--language it|en` for the desktop interface.
- Automated tests, including a real virtual disk on Windows.

### Changed
- In detailed mode contiguous sectors are logged as one line with first and last offset, in order of position.
- Unreadable sectors are included in the wipe.
- Code organised as the `zerover` package; `python 0ver.py` opens the desktop interface. The `wmi` module is no longer needed.
- Requires Windows 10/11 x64, and Python 3.10+ to run from source.

## [0.1.6] - 2025-04-03
- Fixed translations.
