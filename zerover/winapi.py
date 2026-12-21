"""Windows disk and volume access through ctypes (no third-party modules)."""
import ctypes
import os
import struct
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass, field

IS_WINDOWS = sys.platform == "win32"
MAX_DRIVES = 64
DEFAULT_SECTOR_SIZE = 512

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ_WRITE = 0x00000003
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_WRITE_PROTECT = 19
ERROR_MORE_DATA = 234

IOCTL_DISK_GET_DRIVE_GEOMETRY = 0x00070000
IOCTL_DISK_IS_WRITABLE = 0x00070024
IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
IOCTL_DISK_UPDATE_PROPERTIES = 0x00070140
IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000
FSCTL_LOCK_VOLUME = 0x00090018
FSCTL_DISMOUNT_VOLUME = 0x00090020

BUS_TYPES = {
    1: "SCSI", 2: "ATAPI", 3: "ATA", 4: "IEEE 1394", 5: "SSA", 6: "Fibre Channel", 7: "USB",
    8: "RAID", 9: "iSCSI", 10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 14: "Virtual",
    15: "File-backed virtual", 16: "Storage Spaces", 17: "NVMe", 18: "SCM", 19: "UFS",
}

if IS_WINDOWS:
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                     wintypes.LPVOID, wintypes.DWORD, wintypes.LPDWORD, wintypes.LPVOID]
    _k32.FindFirstVolumeW.argtypes = [wintypes.LPWSTR, wintypes.DWORD]
    _k32.FindFirstVolumeW.restype = wintypes.HANDLE
    _k32.FindNextVolumeW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD]
    _k32.FindVolumeClose.argtypes = [wintypes.HANDLE]
    _k32.GetVolumePathNamesForVolumeNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR,
                                                      wintypes.DWORD, wintypes.LPDWORD]
    _k32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _k32.GetVolumeNameForVolumeMountPointW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _k32.GetWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    _k32.GetStdHandle.argtypes = [wintypes.DWORD]
    _k32.GetStdHandle.restype = wintypes.HANDLE
    _k32.GetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.LPDWORD]
    _k32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]


class VolumeBusy(OSError):
    """A volume of the drive is in use and could not be locked."""

    def __init__(self, volume, cause):
        super().__init__(f"{volume}: {cause}")
        self.volume = volume


@dataclass
class Volume:
    name: str                                       # \\?\Volume{...}\
    disks: tuple = ()                               # indexes of the drives it lies on
    mount_points: list = field(default_factory=list)

    @property
    def label(self):
        return ", ".join(p.rstrip("\\") for p in self.mount_points) or self.name


@dataclass
class Drive:
    index: int
    size: int
    sector_size: int = DEFAULT_SECTOR_SIZE
    model: str = ""
    serial: str = ""
    bus: str = ""
    writable: bool = True
    system: bool = False
    mount_points: list = field(default_factory=list)

    @property
    def path(self):
        return drive_path(self.index)

    @property
    def identity(self):
        return self.size, self.model, self.serial


def drive_path(index):
    return rf"\\.\PhysicalDrive{index}"


class Handle:
    """CreateFileW handle, usable as a context manager."""

    def __init__(self, path, access=0):
        self.value = _k32.CreateFileW(path, access, FILE_SHARE_READ_WRITE, None, OPEN_EXISTING, 0, None)
        if self.value in (None, INVALID_HANDLE_VALUE):
            self.value = None
            raise ctypes.WinError(ctypes.get_last_error())

    def ioctl(self, code, data=b"", out_size=0):
        inp = ctypes.create_string_buffer(data, len(data)) if data else None
        out = ctypes.create_string_buffer(out_size) if out_size else None
        returned = wintypes.DWORD(0)
        if not _k32.DeviceIoControl(self.value, code, inp, len(data), out, out_size,
                                    ctypes.byref(returned), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return out.raw[:returned.value] if out else b""

    def close(self):
        if self.value is not None:
            _k32.CloseHandle(self.value)
            self.value = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# --- Parsing of the structures returned by the drivers -----------------------

def parse_geometry(raw):
    """DISK_GEOMETRY -> bytes per sector."""
    return struct.unpack_from("<qIIII", raw)[4]


def parse_descriptor(raw):
    """STORAGE_DEVICE_DESCRIPTOR -> (model, serial, bus)."""
    vendor, product, _revision, serial, bus = struct.unpack_from("<IIIII", raw, 12)

    def text(offset):
        if not 0 < offset < len(raw):
            return ""
        chunk = raw[offset:].split(b"\0", 1)[0].decode("ascii", "replace")
        return " ".join("".join(c for c in chunk if c.isprintable()).split())

    model = " ".join(part for part in (text(vendor), text(product)) if part)
    return model, text(serial), BUS_TYPES.get(bus, "")


def parse_extents(raw):
    """VOLUME_DISK_EXTENTS -> indexes of the drives."""
    count = struct.unpack_from("<I", raw)[0]
    return tuple(sorted({struct.unpack_from("<I", raw, 8 + 24 * i)[0] for i in range(count)}))


# --- Volumes -----------------------------------------------------------------

def _disks_of(device):
    with Handle(device) as h:
        return parse_extents(h.ioctl(IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, out_size=8 + 24 * 128))


def _mount_points(volume_name):
    size = wintypes.DWORD(1024)
    for _ in range(2):
        buf = ctypes.create_unicode_buffer(size.value)
        if _k32.GetVolumePathNamesForVolumeNameW(volume_name, buf, size.value, ctypes.byref(size)):
            return [p for p in buf[:size.value].split("\0") if p]
        if ctypes.get_last_error() != ERROR_MORE_DATA:
            break
    return []


def list_volumes():
    """Every volume lying on a disk, including those without a drive letter."""
    names = []
    buf = ctypes.create_unicode_buffer(256)
    search = _k32.FindFirstVolumeW(buf, len(buf))
    if search in (None, INVALID_HANDLE_VALUE):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        names.append(buf.value)
        while _k32.FindNextVolumeW(search, buf, len(buf)):
            names.append(buf.value)
    finally:
        _k32.FindVolumeClose(search)
    volumes = []
    for name in names:
        try:
            disks = _disks_of(name.rstrip("\\"))
        except OSError:
            continue  # optical drives and empty card readers have no extents
        volumes.append(Volume(name, disks, _mount_points(name)))
    return volumes


def disks_of_path(path):
    """Indexes of the drives holding `path` (empty for network locations)."""
    root = ctypes.create_unicode_buffer(1024)
    name = ctypes.create_unicode_buffer(64)
    if not _k32.GetVolumePathNameW(os.path.abspath(path), root, len(root)):
        return ()
    if not _k32.GetVolumeNameForVolumeMountPointW(root.value, name, len(name)):
        return ()
    try:
        return _disks_of(name.value.rstrip("\\"))
    except OSError:
        return ()


def system_disks():
    """Drives holding Windows and its boot partition; empty if they cannot be determined."""
    folder = windows_directory()
    disks = set(disks_of_path(folder)) if folder else set()
    if not disks:
        return set()
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\Setup") as key:
            partition = winreg.QueryValueEx(key, "SystemPartition")[0]
        disks.update(_disks_of("\\\\?\\GLOBALROOT" + partition))
    except OSError:
        pass
    return disks


def windows_directory():
    buf = ctypes.create_unicode_buffer(260)
    return buf.value if _k32.GetWindowsDirectoryW(buf, len(buf)) else ""


class LockedVolumes:
    """
    Lock and dismount every volume of a drive for the duration of the block.
    Windows refuses direct writes inside a mounted volume, and a mounted file
    system could write its own data back while the drive is being wiped.
    """

    def __init__(self, index, attempts=6, delay=0.5):
        self.index = index
        self.attempts = attempts
        self.delay = delay
        self._handles = []

    def __enter__(self):
        try:
            for volume in list_volumes():
                if self.index in volume.disks:
                    self._lock(volume)
        except BaseException:
            self._release()
            raise
        return self

    @property
    def count(self):
        return len(self._handles)

    def _lock(self, volume):
        try:
            handle = Handle(volume.name.rstrip("\\"), GENERIC_READ | GENERIC_WRITE)
        except OSError as exc:
            raise VolumeBusy(volume.label, exc) from exc
        self._handles.append(handle)
        for attempt in range(self.attempts):
            try:
                handle.ioctl(FSCTL_LOCK_VOLUME)
                break
            except OSError as exc:
                if attempt == self.attempts - 1:
                    raise VolumeBusy(volume.label, exc) from exc
                time.sleep(self.delay)
        handle.ioctl(FSCTL_DISMOUNT_VOLUME)

    def _release(self):
        while self._handles:
            self._handles.pop().close()

    def __exit__(self, *_):
        self._release()
        try:
            # Let Windows notice that the partition table has changed
            with Handle(drive_path(self.index), GENERIC_READ | GENERIC_WRITE) as h:
                h.ioctl(IOCTL_DISK_UPDATE_PROPERTIES)
        except OSError:
            pass


# --- Drives ------------------------------------------------------------------

def read_drive(index):
    """Details of a physical drive. Raises OSError if it cannot be opened."""
    with Handle(drive_path(index), GENERIC_READ) as h:
        try:
            size = struct.unpack("<q", h.ioctl(IOCTL_DISK_GET_LENGTH_INFO, out_size=8))[0]
        except OSError:
            size = 0
        drive = Drive(index, size)
        try:
            drive.sector_size = parse_geometry(
                h.ioctl(IOCTL_DISK_GET_DRIVE_GEOMETRY, out_size=24)) or DEFAULT_SECTOR_SIZE
        except OSError:
            pass
        try:
            # STORAGE_PROPERTY_QUERY: StorageDeviceProperty, PropertyStandardQuery
            drive.model, drive.serial, drive.bus = parse_descriptor(
                h.ioctl(IOCTL_STORAGE_QUERY_PROPERTY, struct.pack("<III", 0, 0, 0), 4096))
        except (OSError, struct.error):
            pass
        try:
            h.ioctl(IOCTL_DISK_IS_WRITABLE)
        except OSError as exc:
            drive.writable = exc.winerror != ERROR_WRITE_PROTECT
    return drive


def list_drives():
    """Return (drives, problems): problems are (path, OSError or None if empty)."""
    drives, problems = [], []
    try:
        volumes = list_volumes()
    except OSError:
        volumes = []
    system = system_disks()
    for index in range(MAX_DRIVES):
        try:
            drive = read_drive(index)
        except OSError as exc:
            if exc.winerror != ERROR_FILE_NOT_FOUND:
                problems.append((drive_path(index), exc))
            continue
        if drive.size <= 0:
            problems.append((drive.path, None))
            continue
        drive.system = index in system
        drive.mount_points = [p.rstrip("\\") for v in volumes if index in v.disks for p in v.mount_points]
        drives.append(drive)
    return drives, problems


def same_drive(drive):
    """True if the selected drive is still connected under the same number."""
    try:
        return read_drive(drive.index).identity == drive.identity
    except OSError:
        return False


# --- Process and console -----------------------------------------------------

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def disable_quickedit():
    """Without this, a click in the console window would pause the program."""
    handle = _k32.GetStdHandle(wintypes.DWORD(-10).value)  # STD_INPUT_HANDLE
    mode = wintypes.DWORD()
    if _k32.GetConsoleMode(handle, ctypes.byref(mode)):
        _k32.SetConsoleMode(handle, (mode.value & ~0x0040) | 0x0080)
